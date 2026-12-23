package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A reply, a send into a thread, a state line, a draft and a resolve read one
// time whether their conversation is end-to-end encrypted, in one row. A seat
// with no encryption key reads it too, to refuse a mail that it cannot encrypt
// (TestASeatWithNoEncryptionKeyIsRefusedInAnEncryptedConversation), and says
// nothing about it in a plaintext conversation.
func TestAMailReadsItsConversationsEncryptionOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	keyless, _, _ := member(t, ctx, w.teamWorld, "alice")
	keyed, _, _ := keyedMember(t, ctx, w.teamWorld, "carol")
	_, _, bob := keyedMember(t, ctx, w.teamWorld, "bob")

	var thread, question string
	for _, seat := range []struct {
		alias string
		home  standinghome.Home
	}{{"carol", keyed}, {"alice", keyless}} {
		asked, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: seat.alias, Subject: "plain", Body: "how?"})
		if err != nil {
			t.Fatal(err)
		}
		thread, question = asked.ConversationID, asked.MessageID
		w.proxy.readsOfEncryption()
		for _, command := range []struct {
			args []string
			body string
		}{
			{[]string{"reply", question, "--body-file", bodyFile(t, "thinking: I look.")}, "thinking: I look."},
			{bridgeReply(question, bodyFile(t, "the answer"), newMessageID(t)), "the answer"},
			{[]string{"send", "--conversation-id", thread, "--body-file", bodyFile(t, "one more")}, "one more"},
			{[]string{"send", "--conversation-id", thread, "--plaintext", "--body-file", bodyFile(t, "and plain")}, "and plain"},
			{[]string{"state", "working", "--conversation-id", thread}, "state: working"},
		} {
			run := w.mail(t, seat.home, command.args...)
			reads := w.proxy.readsOfEncryption()
			if run.exit != 0 || strings.Contains(string(run.stderr), "end-to-end encrypted") {
				t.Fatalf("%s, %v: exit %d; stdout=%s stderr=%s", seat.alias, command.args, run.exit, run.stdout, run.stderr)
			}
			if reads != 1 {
				t.Errorf("%s, %v: %d reads of the conversation's encryption, want 1", seat.alias, command.args, reads)
			}
			if got := received(t, ctx, bob, decodeSend(t, awebRun(run)).MessageID); got.ContentMode == awid.ContentModeEncryptedV2 || got.Body != command.body {
				t.Errorf("%s, %v reached bob as %+v", seat.alias, command.args, got)
			}
		}
		for _, args := range [][]string{
			{"draft", "--conversation-id", thread, "--message-id", newMessageID(t), "--in-reply-to", question, "--seq", "1", "--body", "so far"},
			{"resolve", thread, "--dropped", "not needed"},
		} {
			run := w.mail(t, seat.home, args...)
			if reads := w.proxy.readsOfEncryption(); run.exit != 0 || reads != 1 {
				t.Errorf("%s, %v: exit %d, %d reads of the conversation's encryption, want 1; stderr=%s", seat.alias, args, run.exit, reads, run.stderr)
			}
		}
	}

	// --e2ee makes the seat's key and encrypts. The seat has a key from then
	// on, so its next mail in the conversation goes encrypted.
	for _, args := range [][]string{{"--e2ee"}, nil} {
		run := w.mail(t, keyless, append([]string{"send", "--conversation-id", thread, "--body-file", bodyFile(t, "for bob alone")}, args...)...)
		if reads := w.proxy.readsOfEncryption(); run.exit != 0 || reads != 1 {
			t.Fatalf("send %v: exit %d, %d reads; stdout=%s stderr=%s", args, run.exit, reads, run.stdout, run.stderr)
		}
		if got := received(t, ctx, bob, decodeSend(t, awebRun(run)).MessageID); got.ContentMode != awid.ContentModeEncryptedV2 {
			t.Fatalf("send %v reached bob as %+v", args, got)
		}
	}
}

// On a service that predates the conversation's `encrypted` field, a seat with
// no key does not read the wide page before each mail: it could send nothing
// but plaintext, so the mail goes, with no notice.
func TestASeatWithNoKeyReadsOneRowOnAnOlderService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := member(t, ctx, w.teamWorld, "alice")
	_, _, bob := member(t, ctx, w.teamWorld, "bob")
	asked, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "plain", Body: "how?"})
	if err != nil {
		t.Fatal(err)
	}
	w.proxy.mu.Lock()
	w.proxy.long, w.proxy.pages = true, nil
	w.proxy.mu.Unlock()
	run := w.mail(t, alice, "reply", asked.MessageID, "--body-file", bodyFile(t, "thinking: I look."))
	w.proxy.mu.Lock()
	w.proxy.long = false
	pages := w.proxy.pages
	w.proxy.mu.Unlock()
	if run.exit != 0 || strings.Contains(string(run.stderr), "Note:") {
		t.Fatalf("exit %d; stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	if !slices.Equal(pages, []string{"order=desc&limit=1"}) {
		t.Fatalf("the reply read the pages %q of its conversation; want one row", pages)
	}
	if got := received(t, ctx, bob, decodeSend(t, awebRun(run)).MessageID); got.Body != "thinking: I look." {
		t.Fatalf("the reply reached bob as %+v", got)
	}
}

// A seat with no key at all cannot open an encrypted mail, and its reply to it
// is refused with nothing sent.
func TestASeatWithNoKeyCannotAnswerAnEncryptedMail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w.teamWorld, "alice")
	_, _, bob := keyedMember(t, ctx, w.teamWorld, "bob")
	sealed, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "a secret", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(alice.Root, standinghome.KeyringFile)); err != nil {
		t.Fatal(err)
	}
	sends := len(w.proxy.sent())
	if run := w.mail(t, alice, "reply", sealed.MessageID, "--body-file", bodyFile(t, "the answer")); run.exit == 0 || !strings.Contains(string(run.stdout), "encryption_key_missing") || len(w.proxy.sent()) != sends {
		t.Fatalf("exit %d; stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
}
