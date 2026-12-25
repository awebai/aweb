package main

import (
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/chat"
)

// A message says the sender's address; without one, their name beside their
// permanent ID; and for a sender without a permanent ID, their name alone.
func TestMessagesSayWhoTheyAreFrom(t *testing.T) {
	for _, test := range []struct{ alias, address, id, did, want string }{
		{"alice", "", "did:aw:alice", "did:key:a", "alice (did:aw:alice)"},
		{"alice", "", "", "did:key:a", "alice"},
		{"alice", "acme.example/alice", "did:aw:alice", "did:key:a", "acme.example/alice"},
		{"", "", "did:aw:alice", "did:key:a", "did:aw:alice"},
		{"alice", "", "", "", "alice"},
	} {
		message := awid.InboxMessage{MessageID: "m1", FromAlias: test.alias, FromAddress: test.address, FromStableID: test.id, FromDID: test.did, Body: "hello"}
		inbox := formatMailInbox(&awid.InboxResponse{Messages: []awid.InboxMessage{message}}, inboxContinuation{})
		event := formatChatEventLine(chat.Event{FromAgent: test.alias, FromAddress: test.address, FromStableID: test.id, FromDID: test.did, Body: "hello"})
		if !strings.Contains(inbox, "- "+test.want) || !strings.HasPrefix(event, test.want) || test.id == "" && strings.Contains(inbox+event, "did:") {
			t.Errorf("want %q:\n%s%s", test.want, inbox, event)
		}
	}
}
