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

// chat read is aw's (cli/go/cmd/aw/chat.go:592-620; TestAwChatReadBySessionMessageIDJSON):
// the participant marks one exact message of one session read, and only that
// message; a repeat marks nothing. A teammate outside the session is the
// service's 404 and marks nothing; a missing flag sends nothing.
func TestChatReadMarksOneExactMessageRead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	carol, _, _ := member(t, ctx, w, "carol")
	_, _, bob := member(t, ctx, w, "bob")

	session, err := bob.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"alice"}, Message: "one"})
	if err != nil {
		t.Fatalf("bob starts a chat: %v", err)
	}
	second, err := bob.ChatSendMessage(ctx, session.SessionID, &awid.ChatSendMessageRequest{Body: "two"})
	if err != nil {
		t.Fatalf("bob continues: %v", err)
	}
	unread := func() []string {
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", alice.Root, "--team", w.teamID, "chat", "history",
			"--session-id", session.SessionID, "--unread-only", "--json")
		var answer chatHistoryAnswer
		if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil {
			t.Fatalf("chat history --unread-only: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
		}
		var ids []string
		for _, m := range answer.Messages {
			ids = append(ids, m.MessageID)
		}
		return ids
	}
	read := func(home string, args ...string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", home, "--team", w.teamID, "chat", "read", "--json"}, args...)...)
	}
	marked := func(r awebRun) int {
		var answer awid.ChatMarkReadResponse
		if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil {
			t.Fatalf("chat read: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
		}
		return answer.MessagesMarked
	}
	if got := unread(); strings.Join(got, ",") != session.MessageID+","+second.MessageID {
		t.Fatalf("unread before reading: %v", got)
	}
	if got := marked(read(alice.Root, "--session-id", session.SessionID, "--message-id", session.MessageID)); got != 1 {
		t.Fatalf("chat read marked %d, want 1", got)
	}
	if got := unread(); strings.Join(got, ",") != second.MessageID {
		t.Fatalf("unread after reading one: %v", got)
	}
	if got := marked(read(alice.Root, "--session-id", session.SessionID, "--message-id", session.MessageID)); got != 0 {
		t.Fatalf("a repeat chat read marked %d, want 0", got)
	}

	r := read(carol.Root, "--session-id", session.SessionID, "--message-id", second.MessageID)
	var refused struct {
		Error struct {
			HTTPStatus int `json:"http_status"`
		} `json:"error"`
	}
	if r.exit != 2 || json.Unmarshal(r.stdout, &refused) != nil || refused.Error.HTTPStatus != 404 {
		t.Fatalf("a non-participant's chat read: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if got := unread(); strings.Join(got, ",") != second.MessageID {
		t.Fatalf("unread after a refused read: %v", got)
	}

	server, requests := countingServer(t)
	for _, args := range [][]string{{"--session-id", session.SessionID}, {"--message-id", second.MessageID}} {
		r := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, append([]string{"chat", "read", "--json"}, args...)...)
		if r.exit != 2 {
			t.Fatalf("%v: exit %d; stdout=%s", args, r.exit, r.stdout)
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}

// chat extend-wait is aw's (cli/go/cmd/aw/chat.go:623-677): the reply that
// asks the other party to keep waiting goes into the existing session with
// that teammate, never a new one; with no session there is nothing to extend.
func TestChatExtendWaitContinuesTheExistingSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	bobHome, _, bob := member(t, ctx, w, "bob")
	_, _, alice := member(t, ctx, w, "alice")
	member(t, ctx, w, "carol")

	session, err := alice.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"bob"}, Message: "are you there?"})
	if err != nil {
		t.Fatalf("alice starts a chat: %v", err)
	}
	extend := func(target string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", bobHome.Root, "--team", w.teamID, "chat", "extend-wait", target,
			"--body-file", bodyFile(t, "five more minutes"), "--json")
	}
	r := extend("alice")
	var answer struct {
		SessionID   string `json:"session_id"`
		TargetAgent string `json:"target_agent"`
	}
	if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil || answer.SessionID != session.SessionID {
		t.Fatalf("chat extend-wait: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	history, err := alice.ChatHistory(ctx, awid.ChatHistoryParams{SessionID: session.SessionID})
	if err != nil {
		t.Fatal(err)
	}
	last := history.Messages[len(history.Messages)-1]
	if len(history.Messages) != 2 || last.Body != "five more minutes" || last.FromAgent != "bob" {
		t.Fatalf("the session holds %+v", history.Messages)
	}

	before, err := bob.ChatListSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r := extend("carol"); r.exit == 0 {
		t.Fatalf("extend-wait with no session: exit 0; stdout=%s", r.stdout)
	}
	after, err := bob.ChatListSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Sessions) != len(before.Sessions) {
		t.Fatalf("extend-wait with no session made one: %d sessions, then %d", len(before.Sessions), len(after.Sessions))
	}
}
