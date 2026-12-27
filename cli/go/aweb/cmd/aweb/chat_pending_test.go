package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// chatPendingAnswer is the --json shape of chat pending: aw's PendingResult.
type chatPendingAnswer struct {
	Pending []struct {
		SessionID        string  `json:"session_id"`
		LastMessage      string  `json:"last_message"`
		LastFrom         string  `json:"last_from"`
		LastFromDID      string  `json:"last_from_did"`
		LastFromStableID string  `json:"last_from_stable_id"`
		LastFromAddress  string  `json:"last_from_address"`
		LastDecryptError *string `json:"last_decrypt_error"`
	} `json:"pending"`
}

// shellQuoteForTest writes a value for a shell as the wake notice does
// (packages/channel-core/src/terminal.ts quotedAbsolutePath).
func shellQuoteForTest(value string) string {
	if regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`).MatchString(value) {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

// chat pending lists every pending session, as aw's does
// (cli/go/cmd/aw/e2ee_rotation_real_test.go:346-360): a preview this home can
// no longer decrypt is blank with its own error, and the readable session
// lists normally. The command wake teaches for held chat, run through a
// shell exactly as typed, is accepted by the built binary, and the session
// read it prints in turn is accepted by the same binary.
func TestChatPendingListsAPreviewItCannotDecrypt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, aliceKey, aliceClient := keyedMember(t, ctx, w, "alice")
	_, _, carol := keyedMember(t, ctx, w, "carol")
	lost, err := carol.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"alice"}, Message: "sealed to alice's first key", EncryptE2EE: true})
	if err != nil {
		t.Fatalf("carol starts a chat: %v", err)
	}
	firstKey := activeEncryptionKey(t, alice)
	publishKey(t, ctx, alice, aliceKey, aliceClient, time.Now)
	_, _, bob := keyedMember(t, ctx, w, "bob")
	readable, err := bob.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"alice"}, Message: "sealed to alice's second key", EncryptE2EE: true})
	if err != nil {
		t.Fatalf("bob starts a chat: %v", err)
	}
	if err := os.Remove(filepath.Join(alice.Root, firstKey.PrivateKeyPath)); err != nil {
		t.Fatal(err)
	}

	pending := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "chat", "pending", "--json")
	if pending.exit != 0 {
		t.Fatalf("chat pending exit %d; stdout=%s stderr=%s", pending.exit, pending.stdout, pending.stderr)
	}
	var answer chatPendingAnswer
	if err := json.Unmarshal(pending.stdout, &answer); err != nil {
		t.Fatalf("chat pending stdout %q: %v", pending.stdout, err)
	}
	rows := map[string]int{}
	for i, row := range answer.Pending {
		rows[row.SessionID] = i
	}
	lostRow, ok := rows[lost.SessionID]
	if !ok || answer.Pending[lostRow].LastMessage != "" || answer.Pending[lostRow].LastDecryptError == nil || *answer.Pending[lostRow].LastDecryptError != "encryption_key_missing" {
		t.Fatalf("pending preview of a lost-key chat: %s", pending.stdout)
	}
	readableRow, ok := rows[readable.SessionID]
	if !ok || answer.Pending[readableRow].LastMessage != "sealed to alice's second key" || answer.Pending[readableRow].LastDecryptError != nil {
		t.Fatalf("pending preview of a readable chat: %s", pending.stdout)
	}

	// The held-chat recovery wake types for this home, run as a shell runs it.
	recovery := exec.CommandContext(ctx, "/bin/sh", "-c", shellQuoteForTest(bin)+" --identity-home "+shellQuoteForTest(alice.Root)+" chat pending")
	recovery.Dir = canonicalDir(t)
	recovery.Env = append(os.Environ(), "HOME="+canonicalDir(t))
	listed, err := recovery.Output()
	if err != nil {
		t.Fatalf("the taught recovery command failed: %v; stdout=%s", err, listed)
	}
	hint := `Run "aweb chat history --session-id ` + readable.SessionID + `"`
	if !strings.Contains(string(listed), "CHATS: 2 unread conversation(s)") || !strings.Contains(string(listed), hint) {
		t.Fatalf("the taught recovery listed:\n%s", listed)
	}

	// The read it teaches is the same binary's.
	history := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "chat", "history", "--session-id", readable.SessionID, "--json")
	if history.exit != 0 || !strings.Contains(string(history.stdout), "sealed to alice's second key") {
		t.Fatalf("the taught session read: exit %d; stdout=%s stderr=%s", history.exit, history.stdout, history.stderr)
	}
}

// activeEncryptionKey is the home's active encryption key record.
func activeEncryptionKey(t *testing.T, home standinghome.Home) awconfig.EncryptionKeyRecord {
	t.Helper()
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(home.Root, standinghome.KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	return *state.ActiveRecord()
}
