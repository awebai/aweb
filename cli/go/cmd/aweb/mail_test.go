package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
)

// mailShowAnswer is what channel-core reads from `mail show --message-id
// --json` (packages/channel-core/src/local_aw.ts:72): messages[] with the
// message's id, subject and body.
type mailShowAnswer struct {
	Messages []struct {
		MessageID          string `json:"message_id"`
		Subject            string `json:"subject"`
		Body               string `json:"body"`
		VerificationStatus string `json:"verification_status"`
	} `json:"messages"`
}

// A team message on the real service is read by the built binary with
// channel-core's exact argv. An inherited AWEB_URL names a counting server,
// which no request reaches: the read goes to the home's checked binding.
func TestMailShowReadsAMessageFromTheRealService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	decoy, decoyRequests := countingServer(t)

	aliceKey, bobKey := newKey(t), newKey(t)
	aliceCert, bobCert := w.admit(t, ctx, "alice", aliceKey), w.admit(t, ctx, "bob", bobKey)
	connectMember(t, ctx, w.stack.ServerURL, aliceKey, aliceCert)
	connectMember(t, ctx, w.stack.ServerURL, bobKey, bobCert)
	alice := boundMember(t, w, "alice", aliceKey, aliceCert, w.stack.ServerURL)

	bob, err := awid.NewWithCertificate(w.stack.ServerURL, bobKey, bobCert)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "standing-mail", Body: "from bob, read by aweb"})
	if err != nil {
		t.Fatalf("bob sends: %v", err)
	}

	show := runAweb(t, ctx, bin, canonicalDir(t), decoy.URL, nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", sent.MessageID, "--json")
	if show.exit != 0 {
		t.Fatalf("mail show exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
	var answer mailShowAnswer
	if err := json.Unmarshal(show.stdout, &answer); err != nil {
		t.Fatalf("mail show stdout %q: %v", show.stdout, err)
	}
	if len(answer.Messages) != 1 || answer.Messages[0].MessageID != sent.MessageID ||
		answer.Messages[0].Subject != "standing-mail" || answer.Messages[0].Body != "from bob, read by aweb" {
		t.Fatalf("answer %+v", answer)
	}
	if got := decoyRequests.Load(); got != 0 {
		t.Fatalf("%d requests went to the inherited AWEB_URL", got)
	}
}

// Without --message-id there is nothing to show: a usage refusal with one
// error envelope and no request.
func TestMailShowNeedsAMessageID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)
	show := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, "mail", "show", "--json")
	if show.exit != 2 || !strings.Contains(string(show.stdout), "--message-id") {
		t.Fatalf("exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}

// sentTo sets up a recipient and a sender on the real stack, has the sender
// send the recipient one plaintext team message, and returns the recipient's
// bound home, key and the message id.
func sentTo(t *testing.T, ctx context.Context, w *teamWorld, recipient, sender string) (standinghome.Home, ed25519.PrivateKey, string) {
	t.Helper()
	aliceKey, bobKey := newKey(t), newKey(t)
	aliceCert, bobCert := w.admit(t, ctx, recipient, aliceKey), w.admit(t, ctx, sender, bobKey)
	connectMember(t, ctx, w.stack.ServerURL, aliceKey, aliceCert)
	connectMember(t, ctx, w.stack.ServerURL, bobKey, bobCert)
	alice := boundMember(t, w, recipient, aliceKey, aliceCert, w.stack.ServerURL)
	bob, err := awid.NewWithCertificate(w.stack.ServerURL, bobKey, bobCert)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: recipient, Subject: "keyed", Body: "to a home with keys"})
	if err != nil {
		t.Fatalf("bob sends: %v", err)
	}
	return alice, aliceKey, sent.MessageID
}

// A home with its own keyring reads with its keys configured; a keyring
// signed for another identity is refused before the read.
func TestMailShowUsesTheHomesOwnKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)

	alice, aliceKey, messageID := sentTo(t, ctx, w, "alice", "bob")
	if _, err := standinghome.AddEncryptionKey(ctx, alice.Root, aliceKey, standinghome.Bound{DIDKey: didOf(aliceKey)}, time.Now); err != nil {
		t.Fatal(err)
	}
	show := runAweb(t, ctx, bin, canonicalDir(t), w.stack.ServerURL, nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", messageID, "--json")
	if show.exit != 0 {
		t.Fatalf("mail show with the home's keys: exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}

	other, _, otherMessage := sentTo(t, ctx, w, "carol", "dave")
	stranger := newKey(t)
	if _, err := standinghome.AddEncryptionKey(ctx, other.Root, stranger, standinghome.Bound{DIDKey: didOf(stranger)}, time.Now); err != nil {
		t.Fatal(err)
	}
	refused := runAweb(t, ctx, bin, canonicalDir(t), w.stack.ServerURL, nil,
		"--identity-home", other.Root, "--team", w.teamID, "mail", "show", "--message-id", otherMessage, "--json")
	if refused.exit != 2 || !strings.Contains(string(refused.stdout), "encryption key") {
		t.Fatalf("a keyring for another identity: exit %d; stdout=%s stderr=%s", refused.exit, refused.stdout, refused.stderr)
	}
}
