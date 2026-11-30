package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// chatHistoryAnswer is what channel-core reads from `chat history
// --session-id S --message-id M --limit 1 --json`
// (packages/channel-core/src/local_aw.ts:85): the session id and messages[]
// with the message's id and body.
type chatHistoryAnswer struct {
	SessionID string `json:"session_id"`
	Messages  []struct {
		MessageID string `json:"message_id"`
		Body      string `json:"body"`
	} `json:"messages"`
}

// An encrypted chat message on the real service is read by the built binary
// with channel-core's exact argv, opened with the home's own key.
func TestChatHistoryReadsAnEncryptedMessageFromTheRealService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")

	session, err := bob.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"alice"}, Message: "a sealed chat line", EncryptE2EE: true})
	if err != nil {
		t.Fatalf("bob starts a chat: %v", err)
	}
	history := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "chat", "history",
		"--session-id", session.SessionID, "--message-id", session.MessageID, "--limit", "1", "--json")
	if history.exit != 0 {
		t.Fatalf("chat history exit %d; stdout=%s stderr=%s", history.exit, history.stdout, history.stderr)
	}
	var answer chatHistoryAnswer
	if err := json.Unmarshal(history.stdout, &answer); err != nil {
		t.Fatalf("chat history stdout %q: %v", history.stdout, err)
	}
	if answer.SessionID != session.SessionID || len(answer.Messages) != 1 ||
		answer.Messages[0].MessageID != session.MessageID || answer.Messages[0].Body != "a sealed chat line" {
		t.Fatalf("answer %+v", answer)
	}
}

// History is read by exact session only: without --session-id it is a usage
// refusal and sends nothing.
func TestChatHistoryNeedsASessionID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)
	for _, args := range [][]string{{"chat", "history", "--json"}, {"chat", "history", "bob", "--json"}} {
		history := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, args...)
		if history.exit != 2 || !strings.Contains(string(history.stdout), "--session-id") {
			t.Fatalf("%v: exit %d; stdout=%s stderr=%s", args, history.exit, history.stdout, history.stderr)
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}

// A keyring assertion for another identity is refused before any request, as
// for mail.
func TestChatHistoryRefusesAWrongAssertionBeforeReconfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, _, requests := unconfirmedHome(t, ctx, w)
	stranger := newKey(t)
	addKey(t, ctx, home, stranger)
	history := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "chat", "history", "--session-id", "s-1", "--json")
	if history.exit != 2 || requests() != 0 {
		t.Fatalf("another identity's assertion: exit %d, %d requests; stdout=%s", history.exit, requests(), history.stdout)
	}
}
