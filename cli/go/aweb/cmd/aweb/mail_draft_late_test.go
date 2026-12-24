package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A draft that arrives after its mail is sent: the server refuses it (409)
// with the code mail_already_sent, and the line that `mail draft --stdin`
// writes for it carries the code and the server's sentence. A program that streams drafts matches the code; the
// released stream bridge matches the sentence
// (framework/oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs).
// The built client against the real server.
func TestALateDraftIsRefusedWithACodeAProgramCanMatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bob, _, _ := member(t, ctx, w, "bob")
	run := func(home standinghome.Home, args ...string) awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append([]string{"--identity-home", home.Root, "--team", w.teamID}, args...)...)
	}
	question := decodeSend(t, run(bob, "mail", "send", "--to", "alice", "--subject", "question", "--body-file", bodyFile(t, "how?"), "--json"))
	draftID := newMessageID(t)
	// The mail is sent under the ID first, with no draft before it: the server
	// takes one draft of a mail every 100 ms, and a draft just before this one
	// would be refused for that (429) and not for the sent mail.
	if r := run(alice, "mail", "reply", question.MessageID, "--body-file", bodyFile(t, "the answer"), "--draft-message-id", draftID, "--json"); r.exit != 0 || decodeSend(t, r).MessageID != draftID {
		t.Fatalf("the reply under the drafts' ID: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	// The draft stream, as a program runs it: one line, after the mail is sent.
	line := draftJSON(t, draftID, 1, "so far", false)
	line = strings.Replace(line, "0b7a6f0e-3c0b-4c8e-9a53-0d2f4c1e8a10", question.ConversationID, 1)
	line = strings.Replace(line, "9f8e7d6c-5b4a-4f3e-8d2c-1b0a9f8e7d6c", question.MessageID, 1)
	late := runAwebWithInput(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, line,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "draft", "--stdin")
	said := string(late.stderr)
	if late.exit != 0 {
		t.Fatalf("mail draft --stdin: exit %d; stdout=%s stderr=%s", late.exit, late.stdout, late.stderr)
	}
	for _, want := range []string{"draft 1 of message " + draftID, "http 409", `"code":"mail_already_sent"`, "This mail is sent: it has no more drafts"} {
		if !strings.Contains(said, want) {
			t.Fatalf("the refusal of a late draft does not carry %q: %s", want, said)
		}
	}
}
