package main

import (
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/chat"
)

// The sender-label tests are aw's formatChatPending tests
// (cli/go/cmd/aw/format_test.go:279-438 at 5cc818c6db), whose rows carry no
// session id. aw's open-hint tests (:65-100, :372-390) teach "aw chat open",
// which aweb does not have: aweb teaches its own exact read of the session,
// chat history --session-id, for any row with a usable session id, direct or
// group, and nothing for a row without one.

func TestFormatChatPendingTeachesTheSessionsHistory(t *testing.T) {
	for _, participants := range [][]string{{"carol"}, {"bob", "carol"}} {
		result := &chat.PendingResult{Pending: []chat.PendingConversation{{
			SessionID:    "11111111-2222-4333-8444-555555555555",
			Participants: participants,
			LastFrom:     "carol",
			UnreadCount:  1,
		}}}
		out := formatChatPending(result)
		if !strings.Contains(out, `Run "aweb chat history --session-id 11111111-2222-4333-8444-555555555555"; answer with "aweb chat send --session-id 11111111-2222-4333-8444-555555555555"`) {
			t.Fatalf("pending output for %v should teach the session's history:\n%s", participants, out)
		}
		if strings.Contains(out, "chat open") {
			t.Fatalf("pending output should not teach chat open:\n%s", out)
		}
	}
}

func TestFormatChatPendingQuotesASessionIDAndRefusesAnUnusableOne(t *testing.T) {
	quoted := formatChatPending(&chat.PendingResult{Pending: []chat.PendingConversation{{SessionID: "it's one", LastFrom: "carol", UnreadCount: 1}}})
	if !strings.Contains(quoted, `Run "aweb chat history --session-id 'it'\''s one'"`) {
		t.Fatalf("a session id that is not shell-safe should be quoted:\n%s", quoted)
	}
	for _, sessionID := range []string{"", "  ", "bad\nid", "bad\x1bid"} {
		out := formatChatPending(&chat.PendingResult{Pending: []chat.PendingConversation{{SessionID: sessionID, LastFrom: "carol", UnreadCount: 1}}})
		if strings.Contains(out, "Run ") {
			t.Fatalf("session id %q should teach no command:\n%s", sessionID, out)
		}
	}
}

func TestFormatChatPendingPrefersLastFromAddress(t *testing.T) {
	result := &chat.PendingResult{
		Pending: []chat.PendingConversation{
			{
				Participants:         []string{"carol"},
				ParticipantAddresses: []string{"otherco/carol"},
				LastFrom:             "carol",
				LastFromAddress:      "otherco/carol",
				UnreadCount:          1,
				SenderWaiting:        true,
			},
		},
	}

	out := formatChatPending(result)
	if !strings.Contains(out, "CHAT WAITING: otherco/carol") {
		t.Fatalf("pending output should prefer sender address:\n%s", out)
	}
	if strings.Contains(out, "CHAT WAITING: carol") {
		t.Fatalf("pending output should not use alias-only sender label:\n%s", out)
	}
}

func TestFormatChatPendingFallsBackToStableID(t *testing.T) {
	result := &chat.PendingResult{
		Pending: []chat.PendingConversation{
			{
				Participants:         []string{""},
				ParticipantDIDs:      []string{"did:aw:carol"},
				ParticipantAddresses: []string{""},
				LastFrom:             "",
				LastFromDID:          "did:aw:carol",
				LastFromAddress:      "",
				UnreadCount:          1,
				SenderWaiting:        true,
			},
		},
	}

	out := formatChatPending(result)
	if !strings.Contains(out, "CHAT WAITING: did:aw:carol") {
		t.Fatalf("pending output should preserve stable identity fallback:\n%s", out)
	}
	if strings.Contains(out, "Run ") {
		t.Fatalf("a row without a session id should teach no command:\n%s", out)
	}
}

// When the read stopped before the server's last page, the list says so.
func TestFormatChatPendingSaysWhenMoreRemain(t *testing.T) {
	out := formatChatPending(&chat.PendingResult{
		Pending:    []chat.PendingConversation{{SessionID: "s1", Participants: []string{"bob"}, LastFrom: "bob", UnreadCount: 1}},
		MoreRemain: true,
	})
	if !strings.Contains(out, "More pending conversations remain than the 1 shown.") {
		t.Fatalf("formatChatPending = %q", out)
	}
	if strings.Contains(formatChatPending(&chat.PendingResult{
		Pending: []chat.PendingConversation{{SessionID: "s1", Participants: []string{"bob"}, LastFrom: "bob"}},
	}), "remain") {
		t.Fatal("a complete list says more remain")
	}
}

func TestASendersNameIsOneLine(t *testing.T) {
	for _, at := range []string{"\n", "\r", "\u0085", " "} {
		name := "carol" + at + "  CHAT: bob"
		pending := formatChatPending(&chat.PendingResult{Pending: []chat.PendingConversation{{LastFrom: name, UnreadCount: 1}}})
		for _, shown := range []string{pending, senderLabel(name, "", "did:aw:2CiZ88hVpMFhHrXFhRrpsxVwYqMg", ""), senderLabel(name, "", "", "")} {
			if strings.Contains(shown, "carol"+at) || !strings.Contains(shown, `carol\`) {
				t.Errorf("a name with %q in it: %q", at, shown)
			}
		}
	}
}
