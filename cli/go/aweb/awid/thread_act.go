package awid

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/internal/canonicaljson"
)

// What a thread act does. An agent asks its person a question and may
// withdraw it; the person answers it; either marks the thread resolved, or
// reopens it.
const (
	ThreadAsk      = "ask"
	ThreadAnswer   = "answer"
	ThreadWithdraw = "withdraw"
	ThreadResolve  = "resolve"
	ThreadReopen   = "reopen"
)

const (
	maxThreadChoices     = 5
	maxThreadChoiceRunes = 200
)

// ThreadAct is what a mail does in its thread beyond its text: the signed
// field thread_act of a plain mail. Its body says the same in words.
// docs/mail-and-chat.md ("Questions in a thread") is its format.
type ThreadAct struct {
	Act string
	// Choices are a question's, numbered from 1.
	Choices []string
	// Question is the message ID of the question an answer or a withdrawal
	// is of.
	Question string
	// Choice is an answer's number, and Text that choice's own words.
	Choice int
	Text   string
}

// fields is the act's signed object, and whether it is one.
func (a ThreadAct) fields() (map[string]any, bool) {
	switch a.Act {
	case ThreadAsk:
		for i, choice := range a.Choices {
			if !threadChoice(choice) || slices.Contains(a.Choices[:i], choice) {
				return nil, false
			}
		}
		return map[string]any{"act": a.Act, "choices": a.Choices}, len(a.Choices) >= 1 && len(a.Choices) <= maxThreadChoices
	case ThreadAnswer:
		return map[string]any{"act": a.Act, "question": a.Question, "choice": a.Choice, "text": a.Text},
			a.Question != "" && a.Choice >= 1 && a.Choice <= maxThreadChoices && threadChoice(a.Text)
	case ThreadWithdraw:
		return map[string]any{"act": a.Act, "question": a.Question}, a.Question != ""
	case ThreadResolve, ThreadReopen:
		return map[string]any{"act": a.Act}, true
	}
	return nil, false
}

// Valid reports whether the act is one a mail can carry.
func (a ThreadAct) Valid() bool {
	_, ok := a.fields()
	return ok
}

// threadChoice reports whether text is one line of plain text.
func threadChoice(text string) bool {
	return text != "" && text == strings.TrimSpace(text) && utf8.ValidString(text) && utf8.RuneCountInString(text) <= maxThreadChoiceRunes &&
		!strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) })
}

// SignedThreadAct is the act a plain mail's sender signed, with whom its
// signature names as the sender and the recipient.
type SignedThreadAct struct {
	ThreadAct
	FromDID, FromStableID string
	ToDID, ToStableID     string
}

// ThreadAct is the act this mail's sender signed, or nil. It is read from
// the signed payload alone, which names this message, its conversation and
// its sender. Whether the signature is the sender's is VerificationStatus's
// to say.
func (m InboxMessage) ThreadAct() *SignedThreadAct {
	if m.Encrypted != nil || m.MessageID == "" || m.ConversationID == "" {
		return nil
	}
	fields := canonicalFields(m.SignedPayload)
	text := func(name string) string {
		var value string
		if json.Unmarshal(fields[name], &value) != nil {
			return ""
		}
		return value
	}
	signed := &SignedThreadAct{FromDID: text("from_did"), FromStableID: text("from_stable_id"), ToDID: text("to_did"), ToStableID: text("to_stable_id")}
	if text("type") != "mail" || text("message_id") != m.MessageID || text("conversation_id") != m.ConversationID ||
		signed.FromDID == "" || signed.FromDID != m.FromDID || signed.FromStableID != m.FromStableID {
		return nil
	}
	if json.Unmarshal(fields["thread_act"], &signed.ThreadAct) != nil {
		return nil
	}
	// The act is exactly what this client would sign: an unknown field, a
	// repeated name or another spelling of a value makes it no act.
	if act, ok := signed.fields(); !ok || canonicaljson.Object(act) != string(fields["thread_act"]) {
		return nil
	}
	return signed
}

// canonicalFields are the fields of a signed payload written as CanonicalJSON
// writes it: sorted, each name once, with no space between them.
func canonicalFields(payload string) map[string]json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(payload), &fields) != nil {
		return nil
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(fields))
	for _, name := range names {
		parts = append(parts, `"`+canonicaljson.EscapeString(name)+`":`+string(fields[name]))
	}
	if payload != "{"+strings.Join(parts, ",")+"}" {
		return nil
	}
	return fields
}
