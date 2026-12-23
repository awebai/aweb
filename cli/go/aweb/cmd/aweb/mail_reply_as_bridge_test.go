package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// The stream bridge (framework/oats-package/capabilities/aweb-messaging/lib/
// stream-bridge.mjs, sendReply) sends a turn's reply with the drafts' ID as
// both --draft-message-id and --message-id. It runs the same command again
// when the outcome is unknown, and when the drafts' ID is refused for a reply
// that would be encrypted, it sends the reply under --message-id alone.
func bridgeReply(source, file, id string) []string {
	return []string{"reply", source, "--body-file", file, "--draft-message-id", id, "--message-id", id}
}

// The first try arrived and its answer was lost; then an encrypted mail
// arrived in the conversation. The second try is refused before it is sent,
// and the reply under its message ID alone finds the first one: the reader
// has one reply.
func TestTheBridgesReplyStaysOneMailWhenItsConversationTurnsEncryptedBetweenTwoTries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w.teamWorld, "alice")
	bobHome, _, bob := keyedMember(t, ctx, w.teamWorld, "bob")
	question, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "question", Body: "how?"})
	if err != nil {
		t.Fatal(err)
	}
	id, file := newMessageID(t), bodyFile(t, "the answer")

	// Every answer: the transport sends once more on a connection it reused.
	w.proxy.set(func(p *idProxy) { p.lose = 100 })
	failure(t, w.mail(t, alice, bridgeReply(question.MessageID, file, id)...), resultUnknown, id)
	w.proxy.set(func(p *idProxy) { p.lose = 0 })
	if run := w.mail(t, bobHome, "send", "--conversation-id", question.ConversationID, "--e2ee", "--body", "a secret"); run.exit != 0 {
		t.Fatalf("bob's encrypted mail: exit %d; stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	sends := len(w.proxy.sent())
	// The bridge runs it without --json, and reads the refusal on stderr.
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	var stdout, stderr bytes.Buffer
	exit := runCLI(append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail"}, bridgeReply(question.MessageID, file, id)...), &stdout, &stderr)
	teamServiceResolver = previous
	if exit == 0 || exit == exitUnknownOutcome || !strings.Contains(stderr.String(), "Live drafts are plaintext") || !strings.Contains(stderr.String(), "nothing was sent") {
		t.Fatalf("the second try: exit %d; stdout=%s stderr=%s", exit, stdout.String(), stderr.String())
	}
	if got := len(w.proxy.sent()); got != sends {
		t.Fatalf("the refused reply made %d sends", got-sends)
	}
	result(t, w.mail(t, alice, "reply", question.MessageID, "--body-file", file, "--message-id", id), awid.SendResultSentBefore, id)
	holdsOnce(t, ctx, bob, question.ConversationID, id, 3)
}

// A seat with no encryption key, as an agent's seat has none, answers in a
// conversation that is too long to tell whether it is encrypted (a long
// thread with a person). Its reply, under the drafts' ID, and its thinking
<<<<<<< HEAD
// line are sent, in plaintext: never refused. The seat can send nothing but
// plaintext, so the client does not ask how the conversation is encrypted,
// and has no notice that it could not tell.
=======
// line are sent, in plaintext, with the notice on stderr: never refused.
>>>>>>> origin/one-organisation
func TestTheBridgesReplyInALongConversationIsSentInPlaintext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := member(t, ctx, w.teamWorld, "alice")
	_, _, bob := member(t, ctx, w.teamWorld, "bob")
	question, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "long", Body: "how?"})
	if err != nil {
		t.Fatal(err)
	}
	w.proxy.set(func(p *idProxy) { p.long = true })
	id := newMessageID(t)
	line := w.mail(t, alice, "reply", question.MessageID, "--body-file", bodyFile(t, "thinking: I look."))
	reply := w.mail(t, alice, bridgeReply(question.MessageID, bodyFile(t, "the answer"), id)...)
	for _, run := range []commandRun{line, reply} {
<<<<<<< HEAD
		if run.exit != 0 || strings.Contains(string(run.stderr), "end-to-end encrypted") {
			t.Fatalf("exit %d; stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
		}
	}
	if reads := w.proxy.readsOfEncryption(); reads != 0 {
		t.Fatalf("the conversation's encryption was read %d times", reads)
	}
=======
		if run.exit != 0 || !strings.Contains(string(run.stderr), "cannot tell whether this conversation is end-to-end encrypted") {
			t.Fatalf("exit %d; stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
		}
	}
>>>>>>> origin/one-organisation
	result(t, reply, awid.SendResultSent, id)
	for messageID, body := range map[string]string{decodeSend(t, awebRun(line)).MessageID: "thinking: I look.", id: "the answer"} {
		if got := received(t, ctx, bob, messageID); got.ContentMode == awid.ContentModeEncryptedV2 || got.Body != body {
			t.Fatalf("%s reached bob as %+v", messageID, got)
		}
	}
}
