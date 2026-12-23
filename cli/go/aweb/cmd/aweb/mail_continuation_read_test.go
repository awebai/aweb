package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A seat with no encryption key sends plaintext whatever its conversation
// is, so a reply, a send into a thread and a state line of it read no
// conversation's encryption. A seat with a key reads it before each. The
// draft gate and a command that loads no keys read it for both.
func TestOnlyASeatWithAKeyReadsAConversationsEncryptionBeforeItSends(t *testing.T) {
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
		reads int
	}{{"carol", keyed, 1}, {"alice", keyless, 0}} {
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
			if reads != seat.reads {
				t.Errorf("%s, %v: %d reads of the conversation's encryption, want %d", seat.alias, command.args, reads, seat.reads)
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
	// on, so its next mail reads the conversation and goes encrypted.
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

// A reply to an encrypted mail needs no read of its conversation. A seat that
// keeps an old key and has none active opens that mail, and is told that it
// answers in plaintext; in reply to a plaintext mail of the same conversation
// it is not told, and sends the same plaintext. A seat with no key at all
// cannot open the encrypted mail, and its reply to it is refused.
func TestASeatWithNoActiveKeyIsToldThatTheMailItAnswersIsEncrypted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w.teamWorld, "alice")
	_, _, bob := keyedMember(t, ctx, w.teamWorld, "bob")
	sealed, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "a secret", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: sealed.ConversationID, Body: "in the open", Priority: awid.PriorityNormal})
	if err != nil {
		t.Fatal(err)
	}
	keyring := filepath.Join(alice.Root, standinghome.KeyringFile)
	state, err := awconfig.LoadEncryptionKeyStateFrom(keyring)
	if err != nil {
		t.Fatal(err)
	}
	state.ActiveKeyID = ""
	if err := awconfig.SaveEncryptionKeyStateTo(keyring, state); err != nil {
		t.Fatal(err)
	}
	for _, source := range []struct {
		id   string
		told bool
	}{{sealed.MessageID, true}, {plain.MessageID, false}} {
		run := w.mail(t, alice, "reply", source.id, "--body-file", bodyFile(t, "the answer"))
		if told := strings.Contains(string(run.stderr), "this conversation is end-to-end encrypted, but this identity has no local encryption key"); run.exit != 0 || told != source.told {
			t.Fatalf("exit %d, told %v, want %v; stdout=%s stderr=%s", run.exit, told, source.told, run.stdout, run.stderr)
		}
		if got := received(t, ctx, bob, decodeSend(t, awebRun(run)).MessageID); got.ContentMode == awid.ContentModeEncryptedV2 || got.Body != "the answer" {
			t.Fatalf("the reply reached bob as %+v", got)
		}
	}
	if err := os.Remove(keyring); err != nil {
		t.Fatal(err)
	}
	sends := len(w.proxy.sent())
	if run := w.mail(t, alice, "reply", sealed.MessageID, "--body-file", bodyFile(t, "the answer")); run.exit == 0 || !strings.Contains(string(run.stdout), "encryption_key_missing") || len(w.proxy.sent()) != sends {
		t.Fatalf("exit %d; stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	if reads := w.proxy.readsOfEncryption(); reads != 0 {
		t.Fatalf("the conversation's encryption was read %d times", reads)
	}
}
