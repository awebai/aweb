package main

import (
	"strings"
	"unicode"

	"github.com/awebai/aw/aweb/awid"
)

// threadLineKeys are the keys of the lines that the threads rule
// (reyero.app-threads: "The thinking line", "The parent of a thread", "A
// points update", "Three quiet lines", "A thread that moved") defines as never
// a message of a thread. "agent" and "task" are the fourth and the fifth quiet
// line of "Three quiet lines, v1": "An agent that works for a thread and opens
// none: `agent: `" and "The Task of a thread: `task: `" (added to the rule on
// 19 December 2026, for the pins of task-d13-14). "dropped" says why a
// thread's matter was dropped, so that a resolve passes over what is still
// open in it (mail_resolve_open.go). A line is a mail whose body,
// after any white space at its start, begins with its key, a colon and one
// space. This list is the one place of them: a new line is one more key here.
var threadLineKeys = []string{
	"parent",
	"thinking",
	"points",
	"state",
	"starting",
	"title",
	"moved",
	"agent",
	"task",
	"dropped",
}

// threadLineKey is the key of the line that body is, or "" when body is no
// line. It looks at the wire only: whether the mail counts as a line also
// depends on its sender (isThreadLine).
func threadLineKey(body string) string {
	trimmed := strings.TrimLeftFunc(body, unicode.IsSpace)
	for _, key := range threadLineKeys {
		if strings.HasPrefix(trimmed, key+": ") {
			return key
		}
	}
	return ""
}

// isPersonRename reports whether a person's mail body is a rename: its whole
// body, with the white space at both ends taken off, is one "title: " line
// ("Three quiet lines", "A thread's title"). A person's mail with more lines
// is a message, so a person who writes "title: " and more loses nothing.
func isPersonRename(body string) bool {
	trimmed := strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n"))
	return strings.HasPrefix(trimmed, "title: ") && !strings.Contains(trimmed, "\n")
}

// isThreadLine reports whether msg is a line of its thread and not a message:
// an agent's mail whose body is a line of any key, or the person's rename. A
// line is hidden only in a thread that the person is in: the person is the
// mail's sender or its recipient, or personInThread says that the thread
// holds a mail of the person (a reader that has the whole thread). Between
// two agents every mail is a message, also one that starts with a key: a
// hidden mail that `mail inbox` marks read is a mail that an agent loses
// (Task task-d13-21). Any other mail of the person is a message, also one
// that starts with a key. When personID is empty (the person cannot be
// established), nothing is a line: the client fails visible, so a person's
// message is never hidden. A thread act (a question, an answer, a resolve)
// is never a line.
func isThreadLine(msg awid.InboxMessage, personID string, personInThread bool) bool {
	if personID == "" || msg.DecryptError != "" || msg.ThreadAct() != nil {
		return false
	}
	if isPersonSender(msg, personID) {
		return isPersonRename(msg.Body)
	}
	if threadLineKey(msg.Body) == "" {
		return false
	}
	return personInThread || isPersonRecipient(msg, personID)
}

// isPersonRecipient reports whether msg is addressed to the person.
func isPersonRecipient(msg awid.InboxMessage, personID string) bool {
	if personID == "" {
		return false
	}
	if msg.ToStableID == personID || msg.ToDID == personID {
		return true
	}
	_, recipient := msg.SignedMailParties()
	return recipient != "" && recipient == personID
}

// personInThread reports whether the person sent or received any mail of
// messages, which are one thread's.
func personInThread(messages []awid.InboxMessage, personID string) bool {
	if personID == "" {
		return false
	}
	for _, msg := range messages {
		if isPersonSender(msg, personID) || isPersonRecipient(msg, personID) {
			return true
		}
	}
	return false
}

// hasAnyThreadLine reports whether any readable message in messages looks
// like a line. Callers use it to skip resolving the person's identity when a
// thread or an inbox holds no line at all.
func hasAnyThreadLine(messages []awid.InboxMessage) bool {
	for _, msg := range messages {
		if msg.DecryptError != "" {
			continue
		}
		if threadLineKey(msg.Body) != "" {
			return true
		}
	}
	return false
}
