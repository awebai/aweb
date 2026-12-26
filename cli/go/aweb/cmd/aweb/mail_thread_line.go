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

// readReceipt is the typed line of a reply whose body says `state: read`:
// the stream bridge's receipt for the message it answers, which only the
// field can name (a mail's reply-to is neither signed nor kept). Nil for
// any other body, whose line, if any, the client reads from the body when
// it sends (awid.ThreadLineOfBody). checkHandLine refuses the body to
// anyone but the bridge.
func readReceipt(body, answers string) *awid.ThreadLine {
	line := awid.ThreadLine{Key: awid.LineState, Value: awid.LineValue(awid.LineRead), Answers: answers}
	if !line.Valid() || !line.AgreesWithBody(body) {
		return nil
	}
	return &line
}

// rowLineKey is the key of msg's line by typedThreadLine's rule, or "" when
// it has none: the typed field's key when it is a line the body agrees
// with, no line when the field is there and is not, and the body's key
// (threadLineKey) when the mail has no field. Every fold asks it first, so
// a mail whose field and body disagree is a message everywhere. Whether the
// line counts (its signature, its sender) is still the fold's to check.
func rowLineKey(msg awid.InboxMessage) string {
	line, source := typedThreadLine(msg)
	switch source {
	case lineNone:
		return ""
	case lineTyped:
		return line.Key
	}
	return threadLineKey(msg.Body)
}
