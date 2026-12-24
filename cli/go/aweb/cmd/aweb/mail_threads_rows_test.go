package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// A page of many unread threads, as the person's app lists them. The rows
// alone (`mail threads --rows-only`) cost one request, whatever the page
// holds (Task task-hermione-86). The test counts requests, not time.
func TestThreadRowsReadNoThread(t *testing.T) {
	const unread = 40
	person := "did:aw:person"
	page := awid.ConversationsResponse{}
	for i := 0; i < unread; i++ {
		page.Conversations = append(page.Conversations, awid.ConversationItem{
			ConversationID: fmt.Sprintf("%08x-2222-4333-8444-555555555555", i+1), Title: fmt.Sprintf("Thread %d", i+1),
			LastMessagePreview: "Work starts.", UnreadCount: 3,
		})
	}
	lists, reads, other := 0, 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/conversations":
			lists++
			_ = json.NewEncoder(w).Encode(page)
		case strings.HasPrefix(r.URL.Path, "/v1/messages/conversations/"):
			reads++
			id := strings.TrimPrefix(r.URL.Path, "/v1/messages/conversations/")
			_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: []awid.InboxMessage{{
				MessageID: "m-" + id, ConversationID: id, FromStableID: "did:aw:agent", ToStableID: person,
				Body: "Work starts.", VerificationStatus: awid.Verified,
			}}})
		default:
			other++
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	raw, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := messaging{Client: &aweb.Client{Client: raw}, personCache: &personIDCache{done: true, id: person}}
	c.Client.SetStableID(person)

	rows, err := listMailThreads(context.Background(), c, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	if lists != 1 || reads != 0 || other != 0 {
		t.Fatalf("the rows: %d lists, %d thread reads, %d other requests; want one list and nothing else", lists, reads, other)
	}
	answer, err := json.Marshal(mailThreadRows{ConversationsResponse: rows, RowsOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Conversations []awid.ConversationItem `json:"conversations"`
		RowsOnly      bool                    `json:"rows_only"`
	}
	if err := json.Unmarshal(answer, &got); err != nil || !got.RowsOnly || len(got.Conversations) != unread || got.Conversations[0].UnreadCount != 3 {
		t.Fatalf("the --rows-only JSON %s; want the service's %d rows as they are and rows_only true", answer, unread)
	}
}

// On the real service, the person lists a thread whose first mail is an
// agent's parent line. The line has the signed field, so the service does not
// count it as unread: the rows alone and plain `mail threads` give the same
// count, and the rows alone say what they are.
func TestPersonListsThreadRowsOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, person, _ := personAndHelper(t, ctx)
	top := agent("send", "--to-did", w.person.Person.StableID, "--subject", "Top", "--body", "Top starts.").thread(t).ConversationID
	child := agent("send", "--to-did", w.person.Person.StableID, "--subject", "Child", "--body", "Child starts.", "--parent", top).thread(t).ConversationID

	rowOf := func(run commandRun) (awid.ConversationItem, bool) {
		t.Helper()
		var page struct {
			Conversations []awid.ConversationItem `json:"conversations"`
			RowsOnly      *bool                   `json:"rows_only"`
		}
		if run.exit != 0 || json.Unmarshal(run.stdout, &page) != nil {
			t.Fatalf("threads: exit %d: %s %s", run.exit, run.stdout, run.stderr)
		}
		for _, item := range page.Conversations {
			if item.ConversationID == child {
				return item, page.RowsOnly != nil && *page.RowsOnly
			}
		}
		t.Fatalf("the child thread %s is not listed: %s", child, run.stdout)
		return awid.ConversationItem{}, false
	}
	adjusted, said := rowOf(person("threads"))
	if adjusted.UnreadCount != 1 || said {
		t.Fatalf("plain threads: unread %d, rows_only %v; want 1 (the message, not the parent line) and no rows_only", adjusted.UnreadCount, said)
	}
	rows, said := rowOf(person("threads", "--rows-only"))
	if rows.UnreadCount != 1 || !said {
		t.Fatalf("threads --rows-only: unread %d, rows_only %v; want the service's 1 and rows_only true", rows.UnreadCount, said)
	}
	if r := person("threads", "--rows-only", "--state"); r.exit == 0 || !strings.Contains(string(r.stdout), "--rows-only and --state") {
		t.Fatalf("threads --rows-only --state: exit %d: %s; want a usage error", r.exit, r.stdout)
	}
}
