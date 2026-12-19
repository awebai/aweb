package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// mail show --newest N prints the newest N mails of the whole thread, oldest
// first, with has_more when older mails exist. The thread's state still comes
// from the whole thread, and the window costs no request of its own: the one
// whole read is both. Without --newest, show keeps aw's oldest window.
func TestMailShowNewestReadsTheWholeThreadOnce(t *testing.T) {
	const conversation = "e1111111-2222-4333-8444-555555555555"
	pub, key, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	agent := threadIdentity{awid.ComputeDIDKey(pub), ""}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	// The client checks each mail's signature, as it does the service's.
	mail := func(id string, act *awid.ThreadAct, body string) awid.InboxMessage {
		env := &awid.MessageEnvelope{FromDID: agent.did, ToDID: person.did, ToStableID: person.stableID,
			Type: "mail", MessageID: id, ConversationID: conversation, Body: body, ThreadAct: act}
		signature, err := awid.SignMessage(key, env)
		if err != nil {
			t.Fatal(err)
		}
		return awid.InboxMessage{MessageID: id, ConversationID: conversation, FromDID: agent.did, ToDID: person.did, ToStableID: person.stableID,
			Body: body, SignedPayload: awid.CanonicalJSON(env), Signature: signature}
	}
	// The question is the oldest mail; the agent's own notes leave it open.
	all := []awid.InboxMessage{mail("q", &awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Red", "Blue"}}, "Which colour?")}
	for i := 1; i <= 6; i++ {
		all = append(all, mail("m"+strconv.Itoa(i), nil, "note "+strconv.Itoa(i)))
	}

	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.URL.Path+"?"+r.URL.RawQuery)
		if r.URL.Path != "/v1/messages/conversations/"+conversation || r.URL.Query().Get("cursor") != "" || r.URL.Query().Get("order") != "" {
			http.NotFound(w, r)
			return
		}
		page := all
		if limit, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && limit < len(page) {
			page = page[:limit]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: page, HasMore: len(page) < len(all)})
	}))
	defer srv.Close()
	raw, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := messaging{Client: &aweb.Client{Client: raw}, personCache: &personIDCache{done: true, id: person.id()}}
	c.Client.SetStableID(person.stableID)
	ids := func(resp *awid.InboxResponse) string {
		var out []string
		for _, m := range resp.Messages {
			out = append(out, m.MessageID)
		}
		return strings.Join(out, ",")
	}

	for _, tc := range []struct {
		name          string
		limit, newest int
		want          string
		hasMore       bool
		notice        string
		requests      int
	}{
		{"the newest 3", 200, 3, "m4,m5,m6", true, "NEWEST 3 of 7 messages; the 4 older ones", 1},
		{"the newest 1", 200, 1, "m6", true, "NEWEST 1 of 7 messages; the 6 older ones", 1},
		{"newest beyond the thread", 200, 7, "q,m1,m2,m3,m4,m5,m6", false, "", 1},
		{"aw's oldest window", 2, 0, "q,m1", true, "OLDEST 2", 2},
		{"aw's whole thread", 200, 0, "q,m1,m2,m3,m4,m5,m6", false, "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests = nil
			resp, state, notice, err := showConversation(context.Background(), c, conversation, tc.limit, tc.newest)
			if err != nil {
				t.Fatal(err)
			}
			if got := ids(resp); got != tc.want || resp.HasMore != tc.hasMore {
				t.Fatalf("mails %s, has_more %v; want %s, %v", got, resp.HasMore, tc.want, tc.hasMore)
			}
			if (tc.notice == "") != (notice == "") || !strings.Contains(notice, tc.notice) {
				t.Fatalf("notice %q; want %q", notice, tc.notice)
			}
			if q := state.open(); q == nil || q.MessageID != "q" {
				t.Fatalf("the state %+v; want the oldest mail's question open", state)
			}
			if len(requests) != tc.requests {
				t.Fatalf("requests %v; want %d", requests, tc.requests)
			}
			if tc.newest > 0 && !strings.Contains(requests[0], "limit=500") {
				t.Fatalf("the read %s; want the whole thread's read", requests[0])
			}
		})
	}
}
