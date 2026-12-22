package main

import "github.com/awebai/aw/aweb/awid"

// Where a mail's thread line comes from (docs/mail-and-chat.md, "Thread
// lines").
type lineSource int

const (
	// lineFromBody: the mail has no typed field. Its line, if any, is its
	// body's first line, as a reader before the field reads it.
	lineFromBody lineSource = iota
	// lineTyped: the typed field is a line and the body says the same.
	lineTyped
	// lineNone: the typed field is there but is no line this client knows,
	// or the body says something else. The mail is ordinary mail, whatever
	// its body says.
	lineNone
)

// typedThreadLine is the one rule for where a mail's line comes from. The
// typed field, when the mail carries one, decides: it is the line when the
// body agrees with it, and else the mail is no line. Whether a line counts
// (its signature, its sender) is the fold's to check, as for a body line.
func typedThreadLine(msg awid.InboxMessage) (*awid.SignedThreadLine, lineSource) {
	if !msg.CarriesThreadLine() {
		return nil, lineFromBody
	}
	line := msg.ThreadLine()
	if line == nil || !line.AgreesWithBody(line.Body) {
		return nil, lineNone
	}
	return line, lineTyped
}
