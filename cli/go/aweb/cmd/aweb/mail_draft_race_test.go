package main

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// An encrypted mail that arrives in a plaintext conversation after a reply's
// first draft: the server refuses the next draft (any encrypted mail of the
// conversation, server/src/aweb/routes/messages.py), the client's draft
// stream stops that mail's drafts and says so once, and the reply goes
// encrypted, without the drafts' message ID, which it refuses. Everything runs
// the built client against the real server; bob's event stream shows which
// drafts reached him.
func TestDraftsStopWhenAnEncryptedMailArrivesAndTheReplyGoesEncrypted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bobHome, _, bob := member(t, ctx, w, "bob")
	run := func(home standinghome.Home, args ...string) awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append([]string{"--identity-home", home.Root, "--team", w.teamID}, args...)...)
	}
	for _, home := range []standinghome.Home{alice, bobHome} {
		if r := run(home, "id", "encryption-key", "setup", "--json"); r.exit != 0 {
			t.Fatalf("key setup: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
		}
	}
	question := decodeSend(t, run(bobHome, "mail", "send", "--to", "alice", "--subject", "question", "--body-file", bodyFile(t, "how?"), "--json"))
	draftID := newMessageID(t)
	line := func(conversation, inReplyTo, messageID string, seq int, text string) string {
		s := draftJSON(t, messageID, seq, text, false)
		s = strings.Replace(s, "0b7a6f0e-3c0b-4c8e-9a53-0d2f4c1e8a10", conversation, 1)
		return strings.Replace(s, "9f8e7d6c-5b4a-4f3e-8d2c-1b0a9f8e7d6c", inReplyTo, 1)
	}

	stderr := reportOf("no draft of message")
	// bob reads the drafts that reach him.
	stream, err := bob.EventStream(ctx, time.Now().Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	drafts, connected := make(chan awid.AgentEvent, 16), make(chan struct{})
	go func() {
		var once sync.Once
		for {
			ev, err := stream.Next(ctx)
			if err != nil {
				close(drafts)
				return
			}
			switch ev.Type {
			case awid.AgentEventConnected:
				once.Do(func() { close(connected) })
			case awid.AgentEventMessageDraft:
				drafts <- *ev
			}
		}
	}()
	await(t, ctx, connected, "bob's event stream connected")
	draftReaches := func(messageID string, seq int) {
		t.Helper()
		for {
			select {
			case ev, open := <-drafts:
				if !open {
					t.Fatalf("bob's event stream ended before draft %d of %s; mail draft said: %s", seq, messageID, stderr.String())
				}
				if ev.MessageID == messageID && ev.Seq == seq {
					return
				}
				if ev.MessageID == messageID {
					t.Fatalf("bob got draft %d of %s, waiting for %d", ev.Seq, messageID, seq)
				}
			case <-ctx.Done():
				t.Fatalf("draft %d of %s never reached bob; mail draft said: %s", seq, messageID, stderr.String())
			}
		}
	}

	// alice's draft stream: the built client, `mail draft --stdin`.
	cmd := exec.CommandContext(ctx, bin, "--identity-home", alice.Root, "--team", w.teamID, "mail", "draft", "--stdin")
	dir := canonicalDir(t)
	cmd.Dir = dir
	cmd.Env = append(callerEnvironment(), "HOME="+dir, "USERPROFILE="+dir, "XDG_CONFIG_HOME="+dir, "XDG_STATE_HOME="+dir, "APPDATA="+dir, "AW_NO_UPDATE_CHECK=")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		t.Helper()
		if _, err := stdin.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}

	// The first draft goes into the plaintext conversation.
	write(line(question.ConversationID, question.MessageID, draftID, 1, "so far"))
	draftReaches(draftID, 1)

	// An encrypted mail arrives in the conversation.
	if r := run(bobHome, "mail", "send", "--conversation-id", question.ConversationID, "--e2ee", "--body-file", bodyFile(t, "a secret"), "--json"); r.exit != 0 {
		t.Fatalf("bob's encrypted mail: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}

	// The server refuses the next draft, and the client says why.
	write(line(question.ConversationID, question.MessageID, draftID, 2, "so far, and more"))
	await(t, ctx, stderr.seen, "the refusal of the draft after the encrypted mail")
	// A later draft of that mail is withheld without another word.
	write(line(question.ConversationID, question.MessageID, draftID, 3, "so far, and more, and the end"))
	// A draft into another, plaintext conversation still goes: once bob has it,
	// every draft written before it was sent or withheld.
	other := decodeSend(t, run(bobHome, "mail", "send", "--to", "alice", "--subject", "other", "--body-file", bodyFile(t, "and this?"), "--json"))
	otherID := newMessageID(t)
	write(line(other.ConversationID, other.MessageID, otherID, 1, "barrier"))
	draftReaches(otherID, 1)
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("mail draft --stdin: %v; stderr=%s", err, stderr.String())
	}
	if got := strings.Count(stderr.String(), "no draft of message"); got != 1 || !strings.Contains(stderr.String(), "no draft of message "+draftID+" is sent: the conversation is end-to-end encrypted") {
		t.Fatalf("the refusal is said %d times, want once, for %s: %s", got, draftID, stderr.String())
	}

	// The reply under the drafts' ID is refused before it is sent.
	r := run(alice, "mail", "reply", question.MessageID, "--body-file", bodyFile(t, "the answer"), "--draft-message-id", draftID, "--json")
	if r.exit == 0 || !strings.Contains(string(r.stdout)+string(r.stderr), "nothing was sent") {
		t.Fatalf("the reply under the drafts' ID: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	// Without it, the reply goes encrypted.
	r = run(alice, "mail", "reply", question.MessageID, "--body-file", bodyFile(t, "the answer"), "--json")
	if r.exit != 0 {
		t.Fatalf("the reply: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	shown := run(bobHome, "mail", "show", "--message-id", decodeSend(t, r).MessageID, "--json")
	var read struct {
		Messages []struct {
			Body        string `json:"body"`
			ContentMode string `json:"content_mode"`
		} `json:"messages"`
	}
	if shown.exit != 0 || json.Unmarshal(shown.stdout, &read) != nil || len(read.Messages) != 1 {
		t.Fatalf("bob's read: exit %d; stdout=%s", shown.exit, shown.stdout)
	}
	if got := read.Messages[0]; got.Body != "the answer" || got.ContentMode != awid.ContentModeEncryptedV2 {
		t.Fatalf("the reply reached bob as %+v", got)
	}
}
