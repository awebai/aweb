package awid

import (
	"encoding/json"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/internal/canonicaljson"
)

// The keys of a thread line (docs/mail-and-chat.md, "Thread lines"). A key
// this client does not know makes no line: the mail is ordinary mail.
const (
	LineParent   = "parent"
	LineState    = "state"
	LineTitle    = "title"
	LineMoved    = "moved"
	LineDropped  = "dropped"
	LineTask     = "task"
	LineAgent    = "agent"
	LinePoints   = "points"
	LineView     = "view"
	LineStarting = "starting"
	LineThinking = "thinking"
)

// The work states of a state line.
const (
	LineWorking = "working"
	LineWaiting = "waiting"
	LineIdle    = "idle"
)

const (
	maxLineTitleRunes = 60
	maxLineTextRunes  = 120
)

var (
	lineUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	lineSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
)

// ThreadLine is a fact of a thread that a mail states beside its body: the
// signed field thread_line of a plain mail. Its body's first line says the
// same in words, for a reader that does not know the field.
type ThreadLine struct {
	Key string
	// Value is the fact. Nil is a parent line that clears the parent, and
	// the value of points and view, which have none.
	Value *string
	// Note is a state line's optional words.
	Note string
	// On is what a waiting state waits on: thread:<id>, agent:<name> or
	// task:<name>.
	On string
	// Agent is the name of the agent that a starting line starts, or that
	// an agent line ties to the thread.
	Agent string
	// Task is the task an agent line's agent works on; optional.
	Task string
}

// LineValue is a thread line's value.
func LineValue(value string) *string { return &value }

// lineText reports whether text is one trimmed line of plain text of one to
// max code points: no control character, and no line or paragraph separator
// (U+2028, U+2029), as the service reads it.
func lineText(text string, max int) bool {
	return text != "" && text == strings.TrimSpace(text) && utf8.ValidString(text) &&
		utf8.RuneCountInString(text) <= max && !strings.ContainsFunc(text, notInLine)
}

// notInLine reports whether r may not be in one line of plain text.
func notInLine(r rune) bool {
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029'
}

// lineOn reports whether on names what a waiting state waits on.
func lineOn(on string) bool {
	kind, id, ok := strings.Cut(on, ":")
	switch {
	case !ok:
		return false
	case kind == "thread":
		return lineUUID.MatchString(id)
	case kind == "agent":
		return lineSlug.MatchString(id)
	case kind == "task":
		return lineSlug.MatchString(id) && id != "none"
	}
	return false
}

// fields is the line's signed object, and whether it is one.
func (l ThreadLine) fields() (map[string]any, bool) {
	fields := map[string]any{"key": l.Key}
	value := ""
	if l.Value != nil {
		value = *l.Value
		fields["value"] = value
	}
	// What only one key may carry.
	if (l.Note != "" || l.On != "") && l.Key != LineState {
		return nil, false
	}
	if l.Agent != "" && l.Key != LineStarting && l.Key != LineAgent {
		return nil, false
	}
	if l.Task != "" && l.Key != LineAgent {
		return nil, false
	}
	switch l.Key {
	case LinePoints, LineView:
		return fields, l.Value == nil
	case LineParent:
		if l.Value == nil {
			fields["value"] = nil
			return fields, true
		}
		return fields, lineUUID.MatchString(value)
	}
	if l.Value == nil {
		return nil, false
	}
	switch l.Key {
	case LineState:
		if value != LineWorking && value != LineWaiting && value != LineIdle {
			return nil, false
		}
		if l.Note != "" {
			if !lineText(l.Note, maxLineTextRunes) {
				return nil, false
			}
			fields["note"] = l.Note
		}
		if l.On != "" {
			if value != LineWaiting || !lineOn(l.On) {
				return nil, false
			}
			fields["on"] = l.On
		}
		return fields, true
	case LineTitle:
		return fields, lineText(value, maxLineTitleRunes)
	case LineMoved:
		return fields, lineUUID.MatchString(value)
	case LineDropped, LineThinking:
		return fields, lineText(value, maxLineTextRunes)
	case LineTask:
		return fields, lineSlug.MatchString(value)
	case LineAgent:
		// What the agent does, its name, and the task it works on.
		fields["agent"] = l.Agent
		if l.Task != "" {
			if !lineSlug.MatchString(l.Task) || l.Task == "none" {
				return nil, false
			}
			fields["task"] = l.Task
		}
		return fields, lineText(value, maxLineTitleRunes) && lineSlug.MatchString(l.Agent)
	case LineStarting:
		fields["agent"] = l.Agent
		return fields, lineText(value, maxLineTitleRunes) && lineSlug.MatchString(l.Agent)
	}
	return nil, false
}

// Valid reports whether the line is one a mail can carry.
func (l ThreadLine) Valid() bool {
	_, ok := l.fields()
	return ok
}

// UnmarshalJSON reads a line, keeping a parent's null value apart from no
// value; whether it is a line is fields' to say.
func (l *ThreadLine) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	var line ThreadLine
	for name, value := range fields {
		var text string
		if name == "value" && string(value) == "null" {
			continue
		}
		if err := json.Unmarshal(value, &text); err != nil {
			return err
		}
		switch name {
		case "key":
			line.Key = text
		case "value":
			line.Value = &text
		case "note":
			line.Note = text
		case "on":
			line.On = text
		case "agent":
			line.Agent = text
		case "task":
			line.Task = text
		}
	}
	*l = line
	return nil
}

// SignedThreadLine is the line a plain mail's sender signed, with whom its
// signature names as the sender and the recipient, and the body it signed.
type SignedThreadLine struct {
	ThreadLine
	FromDID, FromStableID string
	ToDID, ToStableID     string
	Body                  string
}

// ThreadLine is the line this mail's sender signed, or nil: none, a key this
// client does not know, or a line that is not exactly what this client would
// sign. A mail that also carries thread_act carries neither. It is read from
// the signed payload alone; whether the signature is the sender's is
// VerificationStatus's to say, and whether the body agrees is the reader's.
func (m InboxMessage) ThreadLine() *SignedThreadLine {
	fields := m.signedMailFields()
	if fields == nil || fields["thread_line"] == nil || fields["thread_act"] != nil {
		return nil
	}
	signed := &SignedThreadLine{
		FromDID: fields.text("from_did"), FromStableID: fields.text("from_stable_id"),
		ToDID: fields.text("to_did"), ToStableID: fields.text("to_stable_id"),
		Body: fields.text("body"),
	}
	if json.Unmarshal(fields["thread_line"], &signed.ThreadLine) != nil {
		return nil
	}
	if line, ok := signed.fields(); !ok || canonicaljson.Object(line) != string(fields["thread_line"]) {
		return nil
	}
	return signed
}

// CarriesThreadLine reports whether this mail's signed payload has a
// thread_line field at all, a line or not. A reader that finds one reads the
// mail's line from it alone, never from the body.
func (m InboxMessage) CarriesThreadLine() bool {
	fields := m.signedMailFields()
	return fields != nil && fields["thread_line"] != nil
}

// BodyLine is the first line of the body that says this line in words, as
// its sender writes it: the key, a colon and its value. A waiting state that
// waits on something has a second line, "on: " and what it waits on, and an
// agent line with a task has "task: " and the task. Points and a view begin
// their body with it, and their sender writes the rest. The body is for
// display: a reader takes the field and never splits the body, so a value
// may contain " | ".
func (l ThreadLine) BodyLine() string {
	value := ""
	if l.Value != nil {
		value = *l.Value
	}
	switch l.Key {
	case LineParent:
		if l.Value == nil {
			return "parent: none"
		}
	case LinePoints:
		return "points:"
	case LineView:
		return "view:"
	case LineState:
		line := "state: " + value
		if l.Note != "" {
			line += " " + l.Note
		}
		if l.On != "" {
			line += "\non: " + l.On
		}
		return line
	case LineStarting:
		return "starting: " + l.Agent + " | " + value
	case LineAgent:
		line := "agent: " + l.Agent + " | " + value
		if l.Task != "" {
			line += "\ntask: " + l.Task
		}
		return line
	}
	return l.Key + ": " + value
}

// AgreesWithBody reports whether body says this line: after any white space
// at its start, it begins with BodyLine, followed by the end of the body or
// of a line; points may go on in the same line. CRLF counts as LF.
func (l ThreadLine) AgreesWithBody(body string) bool {
	body = strings.TrimLeftFunc(strings.ReplaceAll(body, "\r\n", "\n"), unicode.IsSpace)
	rest, ok := strings.CutPrefix(body, l.BodyLine())
	if !ok {
		return false
	}
	// Points and a view go on in their body; any other line is all of its
	// first line.
	if l.Key == LinePoints {
		return rest == "" || rest[0] == '\n' || rest[0] == ' '
	}
	return rest == "" || rest[0] == '\n'
}
