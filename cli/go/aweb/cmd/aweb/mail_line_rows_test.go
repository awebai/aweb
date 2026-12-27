package main

import (
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// mailIn is plainMailOf in conversation.
func mailIn(conversation, id string, from, to threadIdentity, body string) awid.InboxMessage {
	payload := awid.CanonicalJSON(&awid.MessageEnvelope{
		FromDID: from.did, FromStableID: from.stableID,
		ToDID: to.did, ToStableID: to.stableID,
		Type: "mail", MessageID: id, ConversationID: conversation, Body: body,
	})
	return awid.InboxMessage{
		MessageID: id, ConversationID: conversation,
		FromDID: from.did, FromStableID: from.stableID, ToStableID: to.stableID,
		Body: body, SignedPayload: payload, VerificationStatus: awid.Verified,
		CreatedAt: "2026-12-22T10:00:00Z",
	}
}

// What a row, read with no identity check, may be: only a candidate may count,
// after its check.
func TestLineClassOfARow(t *testing.T) {
	agent := threadIdentity{"did:key:agent", "did:aw:agent"}
	other := threadIdentity{"did:key:other", "did:aw:other"}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	for _, tc := range []struct {
		name string
		row  awid.InboxMessage
		want mayBeLine
	}{
		{"a message", mailIn("c", "m", agent, person, "Hello"), shown},
		{"a line to the person", mailIn("c", "m", agent, person, "thinking: x"), candidate},
		{"an unverified line to the person", func() awid.InboxMessage {
			m := mailIn("c", "m", agent, person, "thinking: x")
			m.VerificationStatus = awid.Unverified
			return m
		}(), candidate},
		{"a third sender's line to the person", mailIn("c", "m", other, person, "state: working"), candidate},
		{"the person's rename", mailIn("c", "m", person, agent, "title: New"), candidate},
		{"the person's words that start with a key", mailIn("c", "m", person, agent, "thinking: mine"), shown},
		{"a line between two agents", mailIn("c", "m", agent, other, "thinking: x"), undecided},
	} {
		if got := lineClass(tc.row, person.id()); got != tc.want {
			t.Errorf("%s: %v; want %v", tc.name, got, tc.want)
		}
	}
	if got := lineClass(mailIn("c", "m", agent, person, "thinking: x"), ""); got != shown {
		t.Errorf("with no person, a line is %v; want shown", got)
	}
}

// When the client cannot establish the person, nothing is hidden: a question
// in the thread never names the person for hiding, as an agent's mail can ask
// another agent, whose read would then hide the asker's line
// (moody-aweb-pr-62).
func TestAQuestionNeverNamesThePersonForHiding(t *testing.T) {
	a := threadIdentity{"did:key:a", "did:aw:a"}
	b := threadIdentity{"did:key:b", "did:aw:b"}
	ask := threadMailOf("q", a, b, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Yes"}})
	line := plainMailOf("l", a, b, "thinking: please stop the deploy")
	all := []awid.InboxMessage{ask, line}
	if resolveThreadPersonID(all, "") != b.id() {
		t.Fatal("the question does not name its addressee; the test would show nothing")
	}
	pair := [2]string{a.id(), b.id()}
	if got := filterVisibleMessages(all, threadLines("", pair, b)); len(got) != 2 {
		t.Fatalf("%d of 2 mails shown; want both", len(got))
	}
	item := awid.ConversationItem{ConversationID: "thread", UnreadCount: 2, LastMessagePreview: line.Body}
	applyVisibleThreadSummary(&item, all, threadLines("", pair, b), b, false)
	if item.UnreadCount != 2 || item.LastMessagePreview != line.Body {
		t.Fatalf("the summary: unread %d, last %q; want 2 and the line", item.UnreadCount, item.LastMessagePreview)
	}
}
