package chat

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// The participant read follows next_cursor and asks for the largest page.
func TestChatSessionsWithParticipantFollowsEveryPage(t *testing.T) {
	server := httptest.NewServer(&mockHandler{handlers: map[string]http.HandlerFunc{
		"GET /v1/chat/sessions": func(w http.ResponseWriter, r *http.Request) {
			query := r.URL.Query()
			if query.Get("participant") != "did:key:z6MkBob" || query.Get("limit") != "500" {
				t.Errorf("query = %s", r.URL.RawQuery)
			}
			switch query.Get("cursor") {
			case "":
				jsonResponse(w, awid.ChatListSessionsResponse{Sessions: []awid.ChatSessionItem{{SessionID: "s1"}}, HasMore: true, NextCursor: "c2"})
			case "c2":
				jsonResponse(w, awid.ChatListSessionsResponse{Sessions: []awid.ChatSessionItem{{SessionID: "s2"}}})
			default:
				t.Errorf("cursor = %q", query.Get("cursor"))
			}
		},
	}})
	t.Cleanup(server.Close)

	sessions, err := mustClient(t, server.URL).ChatSessionsWithParticipant(context.Background(), "did:key:z6MkBob")
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 || sessions[0].SessionID != "s1" || sessions[1].SessionID != "s2" {
		t.Fatalf("sessions = %+v", sessions)
	}
}

// pagedPendingServer serves pending as pages of one conversation each, the
// page after cursor n being n+1; last is the final page's number.
func pagedPendingServer(t *testing.T, last int) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(&mockHandler{handlers: map[string]http.HandlerFunc{
		"GET /v1/chat/pending": func(w http.ResponseWriter, r *http.Request) {
			page := 0
			if cursor := r.URL.Query().Get("cursor"); cursor != "" {
				page, _ = strconv.Atoi(cursor)
			}
			resp := awid.ChatPendingResponse{
				Pending:         []awid.ChatPendingItem{{SessionID: fmt.Sprintf("s%d", page), Participants: []string{"bob"}, UnreadCount: 1}},
				MessagesWaiting: 3,
			}
			if page < last {
				resp.HasMore, resp.NextCursor = true, strconv.Itoa(page+1)
			}
			jsonResponse(w, resp)
		},
	}})
	t.Cleanup(server.Close)
	return server
}

// Pending reads every page, so a long list is not cut at the first page
// (Joan's side's ask, through Snape).
func TestPendingReadsEveryPage(t *testing.T) {
	server := pagedPendingServer(t, 2)
	result, err := Pending(context.Background(), mustClient(t, server.URL))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Pending) != 3 || result.Pending[2].SessionID != "s2" || result.MoreRemain || result.MessagesWaiting != 3 {
		t.Fatalf("pending = %+v", result)
	}
}

// Past MaxPendingPages the read stops and says more remain.
func TestPendingSaysMoreRemainPastItsPages(t *testing.T) {
	server := pagedPendingServer(t, MaxPendingPages+5)
	result, err := Pending(context.Background(), mustClient(t, server.URL))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Pending) != MaxPendingPages || !result.MoreRemain {
		t.Fatalf("pending: %d conversations, more remain %v", len(result.Pending), result.MoreRemain)
	}
}
