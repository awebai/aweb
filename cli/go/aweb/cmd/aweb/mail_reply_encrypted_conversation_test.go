package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A reply takes its encryption from its conversation, as `mail send
// --conversation-id` does, not only from the mail it answers: a plaintext
// mail in a conversation that holds an encrypted one is answered encrypted.
// Under --draft-message-id that reply is refused before anything is sent,
// since live drafts are plaintext, and the refusal says nothing was sent. A
// reply in a plaintext conversation stays plaintext.
func TestMailReplyInAnEncryptedConversationIsEncrypted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")
	reply := func(source string, args ...string) awebRun {
		t.Helper()
		full := append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", source, "--json"}, args...)
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, full...)
	}

	sealed, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "secret", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: sealed.ConversationID, Body: "and this?", Priority: awid.PriorityNormal})
	if err != nil {
		t.Fatal(err)
	}
	if got := received(t, ctx, aliceClient, plain.MessageID); got.ContentMode == awid.ContentModeEncryptedV2 {
		t.Fatalf("the setup's second mail should be plaintext: %+v", got)
	}

	// Under the drafts' message ID it is refused, and nothing is sent.
	draftID := newMessageID(t)
	r := reply(plain.MessageID, "--body-file", bodyFile(t, "under the drafts' ID"), "--draft-message-id", draftID)
	if r.exit == 0 || !strings.Contains(string(r.stderr), "nothing was sent") || !strings.Contains(string(r.stderr), "--draft-message-id") {
		t.Fatalf("a reply under a drafts' ID in an encrypted conversation: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if inbox, err := bob.Inbox(ctx, awid.InboxParams{Limit: 1, MessageID: draftID}); err != nil || len(inbox.Messages) != 0 {
		t.Fatalf("the refused reply reached bob: %+v %v", inbox, err)
	}

	// Without it, the reply to the plaintext mail is encrypted.
	r = reply(plain.MessageID, "--body-file", bodyFile(t, "also secret"))
	if r.exit != 0 {
		t.Fatalf("reply: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if got := received(t, ctx, bob, decodeSend(t, r).MessageID); got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "also secret" {
		t.Fatalf("the reply in an encrypted conversation reached bob as %+v", got)
	}

	// A plaintext conversation's reply stays plaintext.
	open, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "open", Body: "hello"})
	if err != nil {
		t.Fatal(err)
	}
	r = reply(open.MessageID, "--body-file", bodyFile(t, "hello back"))
	if r.exit != 0 {
		t.Fatalf("reply: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if got := received(t, ctx, bob, decodeSend(t, r).MessageID); got.ContentMode == awid.ContentModeEncryptedV2 || got.Body != "hello back" {
		t.Fatalf("the reply in a plaintext conversation reached bob as %+v", got)
	}
}

// A conversation longer than the widest page the server returns is read
// whole, from the server's `encrypted` field: a reply in a plaintext one is
// plaintext with no notice, and a reply in one whose only encrypted mail is
// older than the latest 500 is encrypted.
func TestMailReplyReadsTheWholeConversationsEncryption(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")
	long := func(first *awid.SendMessageRequest) string {
		t.Helper()
		started, err := bob.SendMessage(ctx, first)
		if err != nil {
			t.Fatal(err)
		}
		var last string
		for i := 0; i < 500; i++ {
			sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: started.ConversationID, Body: "more", Priority: awid.PriorityNormal})
			if err != nil {
				t.Fatalf("mail %d of the long conversation: %v", i, err)
			}
			last = sent.MessageID
		}
		return last
	}
	reply := func(source, body string) awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", source, "--body-file", bodyFile(t, body), "--json")
	}

	plain := reply(long(&awid.SendMessageRequest{ToAlias: "alice", Subject: "long", Body: "first"}), "plain reply")
	if plain.exit != 0 || strings.Contains(string(plain.stderr), "cannot tell") {
		t.Fatalf("reply in a long plaintext conversation: exit %d; stdout=%s stderr=%s", plain.exit, plain.stdout, plain.stderr)
	}
	if got := received(t, ctx, bob, decodeSend(t, plain).MessageID); got.ContentMode == awid.ContentModeEncryptedV2 || got.Body != "plain reply" {
		t.Fatalf("the reply in a long plaintext conversation reached bob as %+v", got)
	}

	sealed := reply(long(&awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed long ago", Body: "secret", EncryptE2EE: true}), "sealed reply")
	if sealed.exit != 0 {
		t.Fatalf("reply in a long conversation with an old encrypted mail: exit %d; stdout=%s stderr=%s", sealed.exit, sealed.stdout, sealed.stderr)
	}
	if got := received(t, ctx, bob, decodeSend(t, sealed).MessageID); got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "sealed reply" {
		t.Fatalf("the reply in a conversation whose encrypted mail is older than the latest 500 reached bob as %+v", got)
	}
}
