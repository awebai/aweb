package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// TestAnotherAgentsParentLineSetsNothing pins who may give a thread its
// parent: only the thread's own agent, the other participant of the person's
// conversation, in a verified mail. A verified line of a third agent sets no
// parent, read as the person or as the thread's agent, and the client does
// not even try to verify it: the conversation's two participants rule it out
// first.
func TestAnotherAgentsParentLineSetsNothing(t *testing.T) {
	person := threadIdentity{did: "did:key:person", stableID: "did:aw:person"}
	agent := threadIdentity{did: "did:key:agent", stableID: "did:aw:agent"}
	third := threadIdentity{did: "did:key:third", stableID: "did:aw:third"}
	// plainMailOf signs its mail for the conversation "thread".
	indexed := awid.ConversationItem{
		ConversationType: "mail", ConversationID: "thread",
		ParticipantDetails: []awid.ConversationParticipant{
			{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: person.stableID}},
			{ParticipantRef: &awid.ParticipantRef{Kind: "native", DID: agent.stableID}},
		},
	}
	rows := []awid.InboxMessage{
		plainMailOf("m1", third, person, "parent: "+testParentUUID1),
		plainMailOf("m2", third, agent, "parent: "+testParentUUID2),
	}
	// Each line is well formed and verified: only its sender keeps it out.
	for _, row := range rows {
		if sender, _ := signedParentParties(row); sender != third.stableID {
			t.Fatalf("row %s is not a verified line of the third agent: sender %q", row.MessageID, sender)
		}
	}

	var mu sync.Mutex
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.URL.Path+"?"+r.URL.RawQuery)
		mu.Unlock()
		if r.URL.Path == "/v1/conversations" && r.URL.Query().Get("participant_did") == third.stableID {
			// The service's index: the thread is the person's and the agent's.
			_ = json.NewEncoder(w).Encode(awid.ConversationsResponse{Conversations: []awid.ConversationItem{indexed}})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	reader := func(self threadIdentity, asPerson bool) messaging {
		raw, err := awid.New(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		c := messaging{Client: &aweb.Client{Client: raw}}
		c.Client.SetStableID(self.stableID)
		if asPerson {
			c.person = &humanSigningSession{}
		}
		return c
	}

	for _, tc := range []struct {
		name     string
		c        messaging
		indexed  *awid.ConversationItem
		requests int
	}{
		// The index of the read gives the pair: nothing is asked.
		{"the person, with the index", reader(person, true), &indexed, 0},
		{"the thread's agent, with the index", reader(agent, false), &indexed, 0},
		// With no index, the client finds the pair by the line's sender: one
		// list of the third agent's conversations, and nothing more.
		{"the person, with no index", reader(person, true), nil, 1},
		{"the thread's agent, with no index", reader(agent, false), nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			requests = nil
			mu.Unlock()
			state := threadState{}
			foldThreadParents(context.Background(), tc.c, "thread", rows, tc.indexed, &state)
			if state.ParentConversationID != "" || len(state.parentLines) != 0 {
				t.Fatalf("a third agent's line set parent %q (lines %v); want none", state.ParentConversationID, state.parentLines)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(requests) != tc.requests {
				t.Fatalf("requests %q; want %d", requests, tc.requests)
			}
		})
	}
}
