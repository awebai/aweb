package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// An encrypted continuation of a conversation that began in plaintext, with
// a local teammate, encrypts to the key the team's agent list holds for the
// teammate's exact did:key, as the alias send and a conversation that began
// encrypted do (e2eeMailRecipient, localTeammateByDIDKey). Before, the
// conversation target dropped the teammate's did:key and fell back to an
// address, which the registry resolves with no key, so the send failed.
func TestMailSendEncryptsAContinuationOfAPlaintextConversationWithALocalTeammate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bob, _, _ := member(t, ctx, w, "bob")
	run := func(home standinghome.Home, args ...string) awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", home.Root, "--team", w.teamID}, args...)...)
	}
	for _, home := range []standinghome.Home{alice, bob} {
		if r := run(home, "id", "encryption-key", "setup", "--json"); r.exit != 0 {
			t.Fatalf("key setup: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
		}
	}
	source := decodeSend(t, run(bob, "mail", "send", "--to", "alice", "--subject", "open", "--body-file", bodyFile(t, "start"), "--json"))
	r := run(bob, "mail", "send", "--conversation-id", source.ConversationID, "--e2ee", "--body-file", bodyFile(t, "now sealed"), "--json")
	if r.exit != 0 {
		t.Fatalf("an encrypted continuation of a plaintext conversation: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if got := readBy(t, run, alice, decodeSend(t, r).MessageID); got.Body != "now sealed" || got.ContentMode != awid.ContentModeEncryptedV2 || got.VerificationStatus != "verified" {
		t.Fatalf("alice read %+v", got)
	}
}

type readMessage struct {
	Body               string `json:"body"`
	ContentMode        string `json:"content_mode"`
	VerificationStatus string `json:"verification_status"`
}

// readBy is the one message `mail show --message-id` gives home.
func readBy(t *testing.T, run func(standinghome.Home, ...string) awebRun, home standinghome.Home, id string) readMessage {
	t.Helper()
	shown := run(home, "mail", "show", "--message-id", id, "--json")
	var read struct {
		Messages []readMessage `json:"messages"`
	}
	if shown.exit != 0 || json.Unmarshal(shown.stdout, &read) != nil || len(read.Messages) != 1 {
		t.Fatalf("read %s: exit %d; stdout=%s stderr=%s", id, shown.exit, shown.stdout, strings.TrimSpace(string(shown.stderr)))
	}
	return read.Messages[0]
}

// The neighbouring case is unchanged: a participant with a stable ID and an
// address, a registered identity, is resolved through the registry, whose
// verified key the continuation encrypts to.
func TestMailSendEncryptsAContinuationToARegisteredIdentityThroughTheRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	bob, _, _ := member(t, ctx, w, "bob")
	rae, raeKey, _ := registeredMember(t, ctx, w, "rae", "agent")
	publishAtRegistry(t, ctx, w, rae, raeKey)
	run := func(home standinghome.Home, args ...string) awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", home.Root, "--team", w.teamID}, args...)...)
	}
	if r := run(bob, "id", "encryption-key", "setup", "--json"); r.exit != 0 {
		t.Fatalf("key setup: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	source := decodeSend(t, run(bob, "mail", "send", "--to", "rae", "--subject", "open", "--body-file", bodyFile(t, "start"), "--json"))
	r := run(bob, "mail", "send", "--conversation-id", source.ConversationID, "--e2ee", "--body-file", bodyFile(t, "sealed for rae"), "--json")
	if r.exit != 0 {
		t.Fatalf("an encrypted continuation to a registered identity: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if got := readBy(t, run, rae, decodeSend(t, r).MessageID); got.Body != "sealed for rae" || got.ContentMode != awid.ContentModeEncryptedV2 || got.VerificationStatus != "verified" {
		t.Fatalf("rae read %+v", got)
	}
}
