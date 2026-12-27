package main

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A mail into a conversation reads whether it is end-to-end encrypted, and who
// it is with. An agent that cannot encrypt makes the two reads side by side,
// since the first changes nothing in the second: the proxy lets each of them
// on only when the other is there too. Whether the service takes gzip, which
// the mail itself must know, is asked beside those reads and not after them.
func TestAMailIntoAConversationMakesItsTwoReadsTogether(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := member(t, ctx, w.teamWorld, "alice")
	_, _, bob := member(t, ctx, w.teamWorld, "bob")
	asked, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "plain", Body: "how?"})
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"reply", asked.MessageID, "--body", "so"},
		{"send", "--conversation-id", asked.ConversationID, "--body", "and so"},
		{"send", "--conversation-id", asked.ConversationID, "--plaintext", "--body", "and so on"},
		{"state", "working", "--conversation-id", asked.ConversationID},
	} {
		awid.ForgetRequestCompression(w.stack.ServerURL)
		encryption, recipient, gzip := make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1)
		var met, missed atomic.Int32
		w.proxy.set(func(p *idProxy) {
			p.before = func(r *http.Request, path string) {
				var here, other chan struct{}
				switch {
				case strings.HasPrefix(path, "/v1/messages/conversations/") && r.URL.Query().Get("limit") == "1":
					here, other = encryption, recipient
				case path == "/v1/conversations/"+asked.ConversationID:
					here, other = recipient, encryption
				case path == "/health":
					gzip <- struct{}{}
					return
				default:
					return
				}
				here <- struct{}{}
				waits := []chan struct{}{other}
				if here == recipient {
					waits = append(waits, gzip)
				}
				for _, wait := range waits {
					select {
					case <-wait:
						met.Add(1)
					case <-time.After(10 * time.Second):
						missed.Add(1)
					}
				}
			}
		})
		run := w.mail(t, alice, args...)
		if run.exit != 0 || met.Load() != 3 || missed.Load() != 0 {
			t.Fatalf("%v: exit %d, %d waits met and %d not, want 3 and 0; stdout=%s stderr=%s", args, run.exit, met.Load(), missed.Load(), run.stdout, run.stderr)
		}
	}
	// When the read of who it is with fails before the first of a line and a
	// mail, nothing is sent, and the error says so of the whole command.
	w.proxy.set(func(p *idProxy) {
		p.sends = nil
		p.before = func(_ *http.Request, path string) {
			if path == "/v1/conversations/"+asked.ConversationID {
				panic(http.ErrAbortHandler)
			}
		}
	})
	run := w.mail(t, alice, "send", "--conversation-id", asked.ConversationID, "--task", "a-task", "--body", "and last")
	if run.exit == 0 || len(w.proxy.sent()) != 0 || !strings.Contains(string(run.stdout), `"code":"recipient_registry_unavailable"`) || !strings.Contains(string(run.stderr), "Nothing was sent; send it again later.") {
		t.Fatalf("a failed read of the recipient: exit %d, %d sends; stdout=%s stderr=%s", run.exit, len(w.proxy.sent()), run.stdout, run.stderr)
	}
}

// For a sender that can encrypt, the encryption says how the recipient is
// named. So who the conversation is with is asked after that answer, and the
// reply in an encrypted conversation is encrypted.
func TestASenderThatCanEncryptReadsTheEncryptionFirst(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newIDWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w.teamWorld, "alice")
	_, _, bob := keyedMember(t, ctx, w.teamWorld, "bob")
	sealed, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "secret", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: sealed.ConversationID, Body: "and this?"})
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"reply", plain.MessageID, "--body", "so"},
		{"send", "--conversation-id", sealed.ConversationID, "--body", "and so"},
	} {
		var asked, answered, recipient, early atomic.Bool
		w.proxy.set(func(p *idProxy) {
			p.before = func(r *http.Request, path string) {
				switch {
				case strings.HasPrefix(path, "/v1/messages/conversations/") && r.URL.Query().Get("limit") == "1":
					asked.Store(true)
					time.Sleep(time.Second)
					answered.Store(true)
				case path == "/v1/conversations/"+sealed.ConversationID:
					recipient.Store(true)
					if !answered.Load() {
						early.Store(true)
					}
				}
			}
		})
		run := w.mail(t, alice, args...)
		if run.exit != 0 || !asked.Load() || !recipient.Load() || early.Load() {
			t.Fatalf("%v: exit %d, encryption asked %v, recipient asked %v, before its answer %v; stdout=%s stderr=%s", args, run.exit, asked.Load(), recipient.Load(), early.Load(), run.stdout, run.stderr)
		}
		id, _ := idAnswer(t, run)["message_id"].(string)
		if got := received(t, ctx, bob, id); got.ContentMode != awid.ContentModeEncryptedV2 {
			t.Fatalf("%v reached bob as %+v; want it encrypted", args, got)
		}
	}
}
