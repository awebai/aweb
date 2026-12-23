package main

import (
	"strings"
	"unicode"

	"github.com/awebai/aw/aweb/awid"
)

<<<<<<< HEAD
// threadLineKeys are the keys of the lines that the app's document of the
// mail forms (docs/mail-forms-v1.md of github.com/awebai/aweb-ui, branch
// reyero: "The thinking line, v1", "The parent of a thread, v1", "A points
// update, v1", "Three quiet lines, v1", "A thread that moved, v1") defines as
// never a message of a thread. "agent" and "task" are the fourth and the fifth
// quiet line of "Three quiet lines, v1": "An agent that works for a thread and
// opens none: `agent: `" and "The Task of a thread: `task: `" (added to the
// forms on 19 December 2026, for the pins of task-d13-14). "dropped" (its
// section "A resolve, and the line `dropped: `") says why a thread's matter
// was dropped, so that a resolve passes over what is still open in it
// (mail_resolve_open.go). A line is a mail whose body, after any white space
// at its start, begins with its key, a colon and one space. This list is the
// one place of them: a new line is one more key here.
var threadLineKeys = []string{
	"parent",
=======
// threadLineKeys are the keys of the lines that the threads rule
// (reyero.app-threads: "The thinking line", "The parent of a thread", "A
// points update", "Three quiet lines", "A thread that moved") defines as never
// a message of a thread. "agent" and "task" are the fourth and the fifth quiet
// line of "Three quiet lines, v1": "An agent that works for a thread and opens
// none: `agent: `" and "The Task of a thread: `task: `" (added to the rule on
// 19 December 2026, for the pins of task-d13-14). "dropped" says why a
// thread's matter was dropped, so that a resolve passes over what is still
// open in it (mail_resolve_open.go). "view" is the thread's view ("The
// view"), which an app shows at the top of the thread and never as a
// message. A line is a mail whose body, after any white space at its start,
// begins with its key, a colon and one space; the view's first line is
// "view:" alone (viewLineStart). This list is the one place of them: a new
// line is one more key here.
var threadLineKeys = []string{
	"parent",
	"view",
>>>>>>> origin/one-organisation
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
// depends on its signature and its sender (lineCounts).
func threadLineKey(body string) string {
	trimmed := strings.TrimLeftFunc(body, unicode.IsSpace)
	for _, key := range threadLineKeys {
<<<<<<< HEAD
		if strings.HasPrefix(trimmed, key+": ") {
=======
		if key == "view" {
			if viewLineStart(trimmed) {
				return key
			}
		} else if strings.HasPrefix(trimmed, key+": ") {
>>>>>>> origin/one-organisation
			return key
		}
	}
	return ""
}

<<<<<<< HEAD
=======
// viewLineStart reports whether body begins with the view's first line:
// "view:" and then the end of the line ("The view": lowercase, a colon, then
// the end of the line). A CRLF counts as LF.
func viewLineStart(body string) bool {
	rest, ok := strings.CutPrefix(body, "view:")
	return ok && (rest == "" || strings.HasPrefix(rest, "\n") || strings.HasPrefix(rest, "\r\n"))
}

>>>>>>> origin/one-organisation
// isPersonRename reports whether a person's mail body is a rename: its whole
// body, with the white space at both ends taken off, is one "title: " line
// ("Three quiet lines", "A thread's title"). A person's mail with more lines
// is a message, so a person who writes "title: " and more loses nothing.
func isPersonRename(body string) bool {
	trimmed := strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n"))
	return strings.HasPrefix(trimmed, "title: ") && !strings.Contains(trimmed, "\n")
}

// lineCounts reports whether msg counts as a line of its thread: a mail that
// a reader leaves out of its text, that no unread count counts, and that
// `mail inbox` may mark read without showing it (Task task-hermione-100). It
// counts only when it is verified and its signature binds its body
// (signedParentParties), and either:
//   - its sender is the person, and it is the person's rename
//     (isPersonRename); or
//   - it starts with a line's key, and it is the thread's agent's mail to the
//     other party, the person: agentLineCounts, the test of the state and
//     dropped folds, with pair as the thread's pair. pair is asked only then,
//     as it can cost a read (threadPairs).
//
// Everything else is a message, also a mail that starts with a key: one that
// does not verify, one of a third sender, and every mail between two agents
// (a hidden mail that `mail inbox` marks read is a mail that an agent loses:
// Task task-d13-21, joanreyero/aweb#25). Any other mail of the person is a
// message too. When person is empty (the person cannot be established),
// nothing is a line: the client fails visible. A thread act is never a line,
// nor is a mail that cannot be read.
func lineCounts(msg awid.InboxMessage, person string, pair func() [2]string, reader threadIdentity) bool {
<<<<<<< HEAD
	if person == "" || threadLineKey(msg.Body) == "" {
=======
	if person == "" || rowLineKey(msg) == "" {
>>>>>>> origin/one-organisation
		return false
	}
	sender, recipient := signedParentParties(msg)
	switch {
	case sender == "":
		return false
	case isPersonSender(msg, person):
		return isPersonRename(msg.Body)
	case recipient != "" && recipient != person:
		// Between two agents every mail is a message.
		return false
	}
	thread := pair()
	if recipient == "" && thread[0] != person && thread[1] != person {
		return false
	}
	return agentLineCounts(msg, person, thread, reader)
}

// threadLines is lineCounts for the mail of one thread, whose pair is known.
// personID is the person that the client established, and only that: a
// question in the thread never names the person for hiding, as a mail of an
// agent can ask another agent, and a line of the asker would then be hidden
// from that agent (resolveThreadPersonID is for the folds of the thread's
// state).
func threadLines(personID string, pair [2]string, reader threadIdentity) func(awid.InboxMessage) bool {
	return func(msg awid.InboxMessage) bool {
		return lineCounts(msg, personID, func() [2]string { return pair }, reader)
	}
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
<<<<<<< HEAD
		if threadLineKey(msg.Body) != "" {
=======
		if rowLineKey(msg) != "" {
>>>>>>> origin/one-organisation
			return true
		}
	}
	return false
}
