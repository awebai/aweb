package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// The chat session lookup reads the caller's sessions with one participant
// by key, on the real server (aweb-aegq.4.10.1): bob, in sessions with alice
// and with carol, finds alice's alone, and a lookup by alice's DID chooses it.
func TestChatLookupReadsTheSessionsWithOneParticipantFromTheRealServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	bobHome, _, bob := member(t, ctx, w, "bob")
	_, _, alice := member(t, ctx, w, "alice")
	_, _, carol := member(t, ctx, w, "carol")

	withAlice, err := alice.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"bob"}, Message: "from alice"})
	if err != nil {
		t.Fatal(err)
	}
	// Carol's session is the newer one, so a lookup that ignored the
	// participant would choose it.
	if _, err := carol.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"bob"}, Message: "from carol"}); err != nil {
		t.Fatal(err)
	}

	sessions, err := bob.ChatSessionsWithParticipant(ctx, alice.DID())
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 || sessions[0].SessionID != withAlice.SessionID || sessions[0].UnreadCount != 1 {
		t.Fatalf("bob's sessions with alice: %+v", sessions)
	}
	if _, err := bob.ChatSessionsWithParticipant(ctx, "alice"); err == nil {
		t.Fatal("the server accepted an alias as a participant")
	}

	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", bobHome.Root, "--team", w.teamID, "chat", "extend-wait", alice.DID(),
		"--body-file", bodyFile(t, "a moment"), "--json")
	var answer struct {
		SessionID string `json:"session_id"`
	}
	if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil || answer.SessionID != withAlice.SessionID {
		t.Fatalf("chat extend-wait by alice's DID: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}

	// A bare alias is the team's member, read by key, and then its sessions.
	r = runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", bobHome.Root, "--team", w.teamID, "chat", "extend-wait", "alice",
		"--body-file", bodyFile(t, "another moment"), "--json")
	answer.SessionID = ""
	if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil || answer.SessionID != withAlice.SessionID {
		t.Fatalf("chat extend-wait by alias: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	r = runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", bobHome.Root, "--team", w.teamID, "chat", "extend-wait", "nobody",
		"--body-file", bodyFile(t, "hello?"), "--json")
	if r.exit == 0 || !strings.Contains(string(r.stderr)+string(r.stdout), "no team member named nobody") {
		t.Fatalf("chat extend-wait to no such member: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
}
