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
