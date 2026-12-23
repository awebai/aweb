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

// A live draft is plaintext to the server, so `mail draft` sends one only
// into a conversation that reads as plaintext: the same reading `mail send`
// takes for a continuation. An end-to-end encrypted conversation gets none,
<<<<<<< HEAD
// and so does one whose encryption cannot be read: here a plaintext
// conversation longer than the widest page the server returns, which reads
// as unknown. Both refusals come before the draft's request, in the gate's
// own words, single and with --stdin.
=======
// before the draft's request, in the gate's own words, single and with
// --stdin. A plaintext conversation longer than the widest page the server
// returns reads as plaintext, from the server's `encrypted` field, and takes
// drafts.
>>>>>>> origin/one-organisation
func TestMailDraftGoesOnlyIntoAConversationThatReadsAsPlaintext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := keyedMember(t, ctx, w, "alice")
	bob, _, _ := keyedMember(t, ctx, w, "bob")
	run := func(home standinghome.Home, input string, args ...string) awebRun {
		t.Helper()
		full := append([]string{"--identity-home", home.Root, "--team", w.teamID}, args...)
		return runAwebWithInput(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, input, full...)
	}
	started := func(args ...string) sendAnswer {
		t.Helper()
		return decodeSend(t, run(bob, "", append([]string{"mail", "send", "--to", "alice", "--body-file", bodyFile(t, "start"), "--json"}, args...)...))
	}
	draft := func(conversation, inReplyTo string) []string {
		return []string{"mail", "draft", "--conversation-id", conversation, "--message-id", newMessageID(t), "--in-reply-to", inReplyTo, "--seq", "1", "--body", "so far", "--json"}
	}
	line := func(conversation, inReplyTo string) string {
		raw, err := json.Marshal(map[string]any{"conversation_id": conversation, "message_id": newMessageID(t), "in_reply_to": inReplyTo, "seq": 1, "kind": "text", "text": "so far"})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw) + "\n"
	}

	// A plaintext conversation takes a draft.
	plain := started("--subject", "open")
	if r := run(alice, "", draft(plain.ConversationID, plain.MessageID)...); r.exit != 0 || !strings.Contains(string(r.stdout), `"accepted"`) {
		t.Fatalf("a draft into a plaintext conversation: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}

	refused := func(name string, r awebRun, why string) {
		t.Helper()
		text := string(r.stdout) + string(r.stderr)
		if !strings.Contains(text, "no draft of message") || !strings.Contains(text, why) || !strings.Contains(text, "a draft is plaintext to the server") {
			t.Fatalf("%s: exit %d; want the gate's refusal (%s); stdout=%s stderr=%s", name, r.exit, why, r.stdout, r.stderr)
		}
	}
	// An encrypted conversation takes none.
	sealed := started("--subject", "sealed", "--e2ee")
	r := run(alice, "", draft(sealed.ConversationID, sealed.MessageID)...)
	if r.exit == 0 {
		t.Fatalf("a draft into an encrypted conversation was accepted: %s", r.stdout)
	}
	refused("single draft, encrypted", r, "the conversation is end-to-end encrypted")
	refused("--stdin, encrypted", run(alice, line(sealed.ConversationID, sealed.MessageID)+line(sealed.ConversationID, sealed.MessageID), "mail", "draft", "--stdin"), "the conversation is end-to-end encrypted")

<<<<<<< HEAD
	// A conversation whose encryption cannot be read takes none: 500 plaintext
	// mails after the first fill the widest page, so an older row may be encrypted.
=======
	// A plaintext conversation longer than the widest page takes drafts: the
	// server's `encrypted` field answers for every mail, not the latest 500.
>>>>>>> origin/one-organisation
	long := started("--subject", "long")
	for i := 0; i < 500; i++ {
		if _, err := aliceClient.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: long.ConversationID, Body: "more", Priority: awid.PriorityNormal}); err != nil {
			t.Fatalf("mail %d of the long conversation: %v", i, err)
		}
	}
<<<<<<< HEAD
	r = run(alice, "", draft(long.ConversationID, long.MessageID)...)
	if r.exit == 0 {
		t.Fatalf("a draft into a conversation whose encryption cannot be read was accepted: %s", r.stdout)
	}
	refused("single draft, unknown", r, "could not be read")
	refused("--stdin, unknown", run(alice, line(long.ConversationID, long.MessageID), "mail", "draft", "--stdin"), "could not be read")
=======
	if r := run(alice, "", draft(long.ConversationID, long.MessageID)...); r.exit != 0 || !strings.Contains(string(r.stdout), `"accepted"`) {
		t.Fatalf("a draft into a long plaintext conversation: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if r := run(alice, line(long.ConversationID, long.MessageID), "mail", "draft", "--stdin"); r.exit != 0 || strings.Contains(string(r.stderr), "no draft of message") {
		t.Fatalf("--stdin drafts into a long plaintext conversation: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
>>>>>>> origin/one-organisation
}
