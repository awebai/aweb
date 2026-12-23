package main

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/awebai/aw/aweb/awid"
)

// Done is really done: in a thread with the person, `mail resolve` is
// refused while threads under it or its points are open (docs/mail-and-chat.md,
// "A resolve while its matter is open"). A thread whose matter was dropped or
// moved says so in a quiet line of its agent, newer than the person's newest
// message, and then resolves over what is open: `dropped: <why>`, which
// `mail resolve --dropped` sends, or `moved: <conversation_id>`.

// droppedReasonMax is the longest reason, in code points.
const droppedReasonMax = 120

// taskSlug is the form of a `task: ` line's slug.
var taskSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// threadDropped is a thread's newest counted dropped line: why its matter was
// dropped, and the mail that says it.
type threadDropped struct {
	Reason    string `json:"reason"`
	MessageID string `json:"message_id"`
}

// droppedLineOf is the reason of body when body is a dropped line by the wire:
// after the key, the rest of the first line, with the white space at both
// ends taken off, cut at droppedReasonMax. A line with no reason is no line.
// Whether the mail counts also depends on its sender (agentLineCounts).
func droppedLineOf(body string) (string, bool) {
	if threadLineKey(body) != "dropped" {
		return "", false
	}
	reason := lineValue(body, "dropped")
	if runes := []rune(reason); len(runes) > droppedReasonMax {
		reason = strings.TrimRightFunc(string(runes[:droppedReasonMax]), unicode.IsSpace)
	}
	return reason, reason != ""
}

// lineValue is the value of a line of key: the rest of body's first line
// after the key, with the white space at both ends taken off. The caller has
// checked that body is a line of key (threadLineKey).
func lineValue(body, key string) string {
	rest := strings.TrimLeftFunc(body, unicode.IsSpace)[len(key)+len(": "):]
	first, _, _ := strings.Cut(strings.ReplaceAll(rest, "\r\n", "\n"), "\n")
	return strings.TrimSpace(first)
}

// agentLineCounts reports whether row, a mail of the thread, is a verified
// mail of the thread's agent: its signature binds its body
// (signedParentParties), and its sender is a party of the thread that is not
// the person, to the other party (stateLineFromParty). Where the person or the
// thread's pair cannot be established, only reader's own mail counts.
func agentLineCounts(row awid.InboxMessage, person string, pair [2]string, reader threadIdentity) bool {
	sender, recipient := signedParentParties(row)
	if sender == "" || isPersonSender(row, person) {
		return false
	}
	return stateLineFromParty(row, sender, recipient, person, pair, reader)
}

// foldThreadDropped sets state.Dropped to the newest counted dropped line of
// rows, the whole mail of conversationID in the server's order.
func foldThreadDropped(conversationID string, rows []awid.InboxMessage, personID string, reader threadIdentity, state *threadState) {
	person := resolveThreadPersonID(rows, personID)
	pair := state.partyPair()
	for _, row := range rows {
		if row.ConversationID != conversationID || row.MessageID == "" {
			continue
		}
		reason, ok := droppedLineOf(row.Body)
		if !ok || !agentLineCounts(row, person, pair, reader) {
			continue
		}
		state.Dropped = &threadDropped{Reason: reason, MessageID: row.MessageID}
	}
}
