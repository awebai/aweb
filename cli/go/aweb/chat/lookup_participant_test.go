package chat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// participantLookupServer answers the session list with sessions, records
// each participant the client asks for, and fails the test when the lookup
// reads pending or the whole session list: a lookup by DID or address reads
// by key (aweb-aegq.4.10.1).
func participantLookupServer(t *testing.T, sessions []awid.ChatSessionItem) (*mockHandler, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var asked []string
	handler := &mockHandler{handlers: map[string]http.HandlerFunc{
		"GET /v1/chat/pending": func(w http.ResponseWriter, _ *http.Request) {
			t.Error("the lookup read every pending conversation")
			jsonResponse(w, awid.ChatPendingResponse{})
		},
		"GET /v1/chat/sessions": func(w http.ResponseWriter, r *http.Request) {
			participant := r.URL.Query().Get("participant")
			if participant == "" {
				t.Error("the lookup read the whole session list")
			}
			mu.Lock()
			asked = append(asked, participant)
			mu.Unlock()
			jsonResponse(w, awid.ChatListSessionsResponse{Sessions: sessions})
		},
	}}
	return handler, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), asked...)
	}
}

func TestLookupByConfirmedDIDReadsTheSessionsWithThatParticipant(t *testing.T) {
	handler, asked := participantLookupServer(t, []awid.ChatSessionItem{
		{SessionID: "with-carol", Participants: []string{"carol"}, ParticipantDIDs: []string{"did:key:z6MkCarol"}, LastActivity: "2026-12-20T10:00:02Z"},
		{SessionID: "with-bob", Participants: []string{"bob"}, ParticipantDIDs: []string{"did:key:z6MkBob"}, LastActivity: "2026-12-20T10:00:01Z", UnreadCount: 1},
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	sessionID, _, err := lookupSession(context.Background(), mustClient(t, server.URL), "bob", "did:key:z6MkBob", waitingSessionFirst)
	if err != nil {
		t.Fatal(err)
	}
	// An older server ignores the filter: the client still checks the
	// participants, so carol's newer session is not chosen.
	if sessionID != "with-bob" {
		t.Fatalf("session = %q", sessionID)
	}
	if got := asked(); len(got) == 0 || got[0] != "did:key:z6MkBob" {
		t.Fatalf("participants asked for: %v", got)
	}
}

func TestLookupByAddressReadsTheSessionsWithThatParticipant(t *testing.T) {
	handler, asked := participantLookupServer(t, []awid.ChatSessionItem{
		{SessionID: "s1", Participants: []string{"monitor"}, ParticipantAddresses: []string{"otherco/monitor"}, LastActivity: "2026-12-20T10:00:01Z"},
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	sessionID, _, err := lookupSession(context.Background(), mustClient(t, server.URL), "otherco/monitor", "", latestSession)
	if err != nil {
		t.Fatal(err)
	}
	if sessionID != "s1" {
		t.Fatalf("session = %q", sessionID)
	}
	if got := asked(); len(got) != 1 || got[0] != "otherco/monitor" {
		t.Fatalf("participants asked for: %v", got)
	}
}

func TestLookupByDIDPrefersAnActiveSession(t *testing.T) {
	handler, _ := participantLookupServer(t, []awid.ChatSessionItem{
		{SessionID: "newer-read", Participants: []string{"bob"}, ParticipantDIDs: []string{"did:key:z6MkBob"}, LastActivity: "2026-12-20T10:00:09Z"},
		{SessionID: "older-unread", Participants: []string{"bob"}, ParticipantDIDs: []string{"did:key:z6MkBob"}, LastActivity: "2026-12-20T10:00:01Z", UnreadCount: 2},
	})
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	sessionID, _, err := lookupSession(context.Background(), mustClient(t, server.URL), "bob", "did:key:z6MkBob", waitingSessionFirst)
	if err != nil {
		t.Fatal(err)
	}
	// As when pending was read first: a session with unread messages wins.
	if sessionID != "older-unread" {
		t.Fatalf("session = %q", sessionID)
	}
}
