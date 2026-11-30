package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
)

// bodyFile writes body to a file for --body-file.
func bodyFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "body.md")
	if err := os.WriteFile(path, []byte(body+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// received is the one message with id in client's inbox.
func received(t *testing.T, ctx context.Context, client *awid.Client, id string) awid.InboxMessage {
	t.Helper()
	inbox, err := client.Inbox(ctx, awid.InboxParams{Limit: 1, MessageID: id})
	if err != nil {
		t.Fatalf("read %s: %v", id, err)
	}
	if len(inbox.Messages) != 1 {
		t.Fatalf("message %s not received: %+v", id, inbox)
	}
	return inbox.Messages[0]
}

// shownMessage is the one message `mail show --message-id` gives home.
func shownMessage(t *testing.T, ctx context.Context, bin string, home standinghome.Home, team, id string) struct {
	MessageID, Subject, Body, VerificationStatus string
} {
	t.Helper()
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", team, "mail", "show", "--message-id", id, "--json")
	var answer mailShowAnswer
	if show.exit != 0 || json.Unmarshal(show.stdout, &answer) != nil || len(answer.Messages) != 1 {
		t.Fatalf("mail show %s: exit %d; stdout=%s stderr=%s", id, show.exit, show.stdout, show.stderr)
	}
	m := answer.Messages[0]
	return struct{ MessageID, Subject, Body, VerificationStatus string }{m.MessageID, m.Subject, m.Body, m.VerificationStatus}
}

// sendAnswer is aw's SendMessageResponse as the JSON answer.
type sendAnswer struct {
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
}

func decodeSend(t *testing.T, r awebRun) sendAnswer {
	t.Helper()
	if r.exit != 0 {
		t.Fatalf("exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	var answer sendAnswer
	if err := json.Unmarshal(r.stdout, &answer); err != nil || answer.MessageID == "" {
		t.Fatalf("stdout %q: %v", r.stdout, err)
	}
	return answer
}

// A reply from a home with no keyring continues a plaintext conversation: the
// sender receives it, verified, as "Re: <title>" in the same conversation,
// and the source is acknowledged.
func TestMailReplyContinuesAPlaintextConversation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := member(t, ctx, w, "alice")
	bobHome, _, bob := member(t, ctx, w, "bob")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "plans", Body: "what next?"})
	if err != nil {
		t.Fatal(err)
	}

	reply := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", source.MessageID, "--body-file", bodyFile(t, "the reply"), "--json"))
	if reply.ConversationID != source.ConversationID {
		t.Fatalf("reply went to conversation %s, not %s", reply.ConversationID, source.ConversationID)
	}
	// bob reads the reply as a standing home does, verifying its sender.
	got := shownMessage(t, ctx, bin, bobHome, w.teamID, reply.MessageID)
	if got.Subject != "Re: plans" || got.Body != "the reply" || got.VerificationStatus != "verified" {
		t.Fatalf("bob received %+v", got)
	}
	if src := received(t, ctx, aliceClient, source.MessageID); src.ReadAt == nil {
		t.Fatal("the replied message was not acknowledged")
	}
}

// A reply to encrypted mail, from a home whose keyring can send, is encrypted
// to the source's sender, who opens it.
func TestMailReplyEncryptsAnEncryptedConversation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "secret", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}

	reply := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", source.MessageID, "--body-file", bodyFile(t, "sealed reply"), "--json"))
	got := received(t, ctx, bob, reply.MessageID)
	if got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "sealed reply" || got.DecryptError != "" {
		t.Fatalf("bob received %+v", got)
	}
}

// --e2ee from a home with no keyring is refused before any request: this
// client does not yet set up or publish encryption keys.
func TestMailReplyRefusesE2EEWithoutAKeyringBeforeAnyRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, _, requests := unconfirmedHome(t, ctx, w)
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "reply", "m-1", "--e2ee", "--body-file", bodyFile(t, "x"), "--json")
	if r.exit != 2 || !strings.Contains(string(r.stdout), "--plaintext") || requests() != 0 {
		t.Fatalf("--e2ee without a keyring: exit %d, %d requests; stdout=%s", r.exit, requests(), r.stdout)
	}
}

// Replying to mail this identity sent is refused with aw's guidance to
// continue the conversation instead; a subject is refused before any request.
func TestMailReplyRefusesOwnMailAndASubject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := member(t, ctx, w, "alice")
	member(t, ctx, w, "bob")
	sent, err := aliceClient.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "bob", Subject: "mine", Body: "from alice"})
	if err != nil {
		t.Fatal(err)
	}
	own := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", sent.MessageID, "--body-file", bodyFile(t, "x"), "--json")
	if own.exit != 2 || !strings.Contains(string(own.stdout), "--conversation-id "+sent.ConversationID) {
		t.Fatalf("a reply to own mail: exit %d; stdout=%s", own.exit, own.stdout)
	}
	subject := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "mail", "reply", sent.MessageID, "--subject", "new", "--body-file", bodyFile(t, "x"), "--json")
	if subject.exit != 2 || !strings.Contains(string(subject.stdout), "title is fixed") {
		t.Fatalf("a reply with a subject: exit %d; stdout=%s", subject.exit, subject.stdout)
	}
}
