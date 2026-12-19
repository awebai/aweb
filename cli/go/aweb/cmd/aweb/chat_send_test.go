package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/chat"
)

// chatSendAnswer is aw's chat.SendResult as the JSON answer.
type chatSendAnswer struct {
	SessionID string `json:"session_id"`
	Status    string `json:"status"`
	Reply     string `json:"reply"`
	Events    []struct {
		Body string `json:"body"`
	} `json:"events"`
}

func decodeChatSend(t *testing.T, r awebRun) chatSendAnswer {
	t.Helper()
	var answer chatSendAnswer
	if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil || answer.SessionID == "" {
		t.Fatalf("exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	return answer
}

// chatBodies is every message body of a session, as client reads it.
func chatBodies(t *testing.T, ctx context.Context, client *awid.Client, sessionID string) []string {
	t.Helper()
	history, err := chat.HistoryBySession(ctx, client, sessionID, "", false, 50)
	if err != nil {
		t.Fatalf("read session %s: %v", sessionID, err)
	}
	var bodies []string
	for _, event := range history.Messages {
		bodies = append(bodies, event.Body)
	}
	return bodies
}

// chat send-and-leave is aw's: the message reaches the teammate in a new
// session, and the sender leaves it.
func TestChatSendAndLeaveReachesTheTeammate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")

	sent := decodeChatSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "chat", "send-and-leave", "bob", "--body-file", bodyFile(t, "hello bob"), "--json"))
	if got := chatBodies(t, ctx, bob, sent.SessionID); strings.Join(got, ",") != "hello bob" {
		t.Fatalf("bob's session reads %v", got)
	}
	history, err := chat.HistoryBySession(ctx, bob, sent.SessionID, "", false, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Messages) != 1 || !history.Messages[0].SenderLeaving {
		t.Fatalf("alice's message does not say she left: %+v", history.Messages)
	}
}

// chat send-and-wait is aw's: it sends, waits for the teammate's reply in the
// same session, and answers with it.
func TestChatSendAndWaitReturnsTheReply(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")

	replied := make(chan error, 1)
	go func() {
		for ctx.Err() == nil {
			pending, err := chat.Pending(ctx, bob)
			if err == nil && len(pending.Pending) > 0 {
				_, err := bob.ChatSendMessage(ctx, pending.Pending[0].SessionID, &awid.ChatSendMessageRequest{Body: "pong"})
				replied <- err
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		replied <- ctx.Err()
	}()
	answer := decodeChatSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "chat", "send-and-wait", "bob", "--wait", "60", "--body-file", bodyFile(t, "ping"), "--json"))
	if err := <-replied; err != nil {
		t.Fatalf("bob's reply: %v", err)
	}
	if answer.Reply != "pong" {
		t.Fatalf("send-and-wait answered %+v", answer)
	}
}

// chat send --session-id is aw's: it continues an exact session.
func TestChatSendContinuesASession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")
	session, err := bob.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"alice"}, Message: "start"})
	if err != nil {
		t.Fatal(err)
	}
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "chat", "send", "--session-id", session.SessionID, "--body-file", bodyFile(t, "continued"), "--json")
	if r.exit != 0 {
		t.Fatalf("chat send: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if got := chatBodies(t, ctx, bob, session.SessionID); strings.Join(got, ",") != "start,continued" {
		t.Fatalf("bob's session reads %v", got)
	}
	if r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "chat", "send", "--body-file", bodyFile(t, "x"), "--json"); r.exit != 2 || !strings.Contains(string(r.stdout), "--session-id") {
		t.Fatalf("chat send without a session: exit %d; stdout=%s", r.exit, r.stdout)
	}
}
