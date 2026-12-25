package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// On the real service, mail and chat to a teammate with a permanent ID and no
// address can start encrypted: for the key that the ID's home says, which the
// teammate then opens.
func TestAThreadStartsEncryptedToATeammateWithoutAnAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	homes, keys := map[string]standinghome.Home{}, map[string]ed25519.PrivateKey{}
	for alias, is := range map[string]struct{ kind, custody string }{
		"ada": {"agent", string(awid.AddressClaimCustodySelf)}, "paul": {"human", ""}, "abe": {"agent", ""},
	} {
		home, key, _ := registeredMemberAt(t, ctx, w, alias, is.kind, nil, is.custody)
		publishAtRegistry(t, ctx, w, home, key)
		homes[alias], keys[alias] = home, key
	}
	run := func(alias string, args ...string) commandRun {
		return runCommandLine(t, w.stack.TXTResolver(), homes[alias].Root, append([]string{"--team", w.teamID}, args...)...)
	}
	sealedTo := func(envelope *awid.E2EEMessageEnvelope, alias string) bool {
		return envelope != nil && len(envelope.Recipients) == 1 && envelope.Recipients[0].DID == didOf(keys[alias]) &&
			envelope.Recipients[0].StableID == awid.ComputeStableID(keys[alias].Public().(ed25519.PublicKey))
	}
	for _, to := range []string{"abe", "paul"} {
		sent := run("ada", "mail", "send", "--to", to, "--subject", "Plan", "--e2ee", "--body", "sealed")
		var mail awid.SendMessageResponse
		if err := json.Unmarshal(sent.stdout, &mail); err != nil || sent.exit != 0 {
			t.Fatalf("mail to %s: exit %d; %s %s", to, sent.exit, sent.stdout, sent.stderr)
		}
		read := run(to, "mail", "show", "--message-id", mail.MessageID)
		var shown awid.InboxResponse
		if err := json.Unmarshal(read.stdout, &shown); err != nil || len(shown.Messages) != 1 {
			t.Fatalf("%s reads: %v; %s %s", to, err, read.stdout, read.stderr)
		}
		if got := shown.Messages[0]; got.Body != "sealed" || got.VerificationStatus != awid.Verified || !sealedTo(got.Encrypted, to) {
			t.Fatalf("%s reads %q, %s, for %+v", to, got.Body, got.VerificationStatus, got.Encrypted)
		}
	}
	sent := run("ada", "chat", "send-and-leave", "abe", "sealed chat", "--start-conversation", "--e2ee")
	var chat struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(sent.stdout, &chat); err != nil || sent.exit != 0 {
		t.Fatalf("chat to abe: exit %d; %s %s", sent.exit, sent.stdout, sent.stderr)
	}
	read := run("abe", "chat", "history", "--session-id", chat.SessionID)
	var history awid.ChatHistoryResponse
	if err := json.Unmarshal(read.stdout, &history); err != nil || len(history.Messages) != 1 {
		t.Fatalf("abe reads: %v; %s %s", err, read.stdout, read.stderr)
	}
	if got := history.Messages[0]; got.Body != "sealed chat" || got.VerificationStatus != awid.Verified || !sealedTo(got.Encrypted, "abe") {
		t.Fatalf("abe reads %q, %s, for %+v", got.Body, got.VerificationStatus, got.Encrypted)
	}
}
