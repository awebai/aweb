package awid

import (
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/internal/canonicaljson"
)

// What a thread act does. An agent asks its person a question and may
// withdraw it; the person answers it; the agent may say that the person's
// words answered it; either marks the thread resolved, or reopens it.
const (
	ThreadAsk        = "ask"
	ThreadAnswer     = "answer"
	ThreadAnsweredBy = "answered_by"
	ThreadWithdraw   = "withdraw"
	ThreadResolve    = "resolve"
	ThreadReopen     = "reopen"
)

// ThreadAskV2 is the version of a question that the person's words never
// close (docs/mail-and-chat.md, "Words and a question"). A question with no
// version is of v1.
const ThreadAskV2 = 2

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
	// V is a question's version: 0 for v1, which is signed with no `v`, or
	// ThreadAskV2.
	V int
	// By is the message of the person's words that an answered_by act says
	// answered the question.
	By string
}

// fields is the act's signed object, and whether it is one.
func (a ThreadAct) fields() (map[string]any, bool) {
	if a.V != 0 && a.Act != ThreadAsk {
		return nil, false
	}
	switch a.Act {
	case ThreadAsk:
		for i, choice := range a.Choices {
			if !threadChoice(choice) || slices.Contains(a.Choices[:i], choice) {
				return nil, false
			}
		}
		fields := map[string]any{"act": a.Act, "choices": a.Choices}
		switch a.V {
		case 0:
		case ThreadAskV2:
			fields["v"] = a.V
		default:
			return nil, false
		}
		return fields, len(a.Choices) >= 1 && len(a.Choices) <= maxThreadChoices
	case ThreadAnswer:
		return map[string]any{"act": a.Act, "question": a.Question, "choice": a.Choice, "text": a.Text},
			a.Question != "" && a.Choice >= 1 && a.Choice <= maxThreadChoices && threadChoice(a.Text)
	case ThreadAnsweredBy:
		return map[string]any{"act": a.Act, "question": a.Question, "by": a.By}, a.Question != "" && a.By != ""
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

// Words is the body of an act that says no more than the act: an answer, a
// resolve or a reopen. It is empty for an act whose sender writes the body.
func (a ThreadAct) Words() string {
	switch a.Act {
	case ThreadAnswer:
		return strconv.Itoa(a.Choice) + ". " + a.Text
	case ThreadResolve:
		return "Resolved."
	case ThreadReopen:
		return "Reopened."
	}
	return ""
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
	Body                  string
}

// ThreadAct is the act this mail's sender signed, or nil. It is read from
// the signed payload alone, which names this message, its conversation and
// its sender. Whether the signature is the sender's is VerificationStatus's
// to say.
func (m InboxMessage) ThreadAct() *SignedThreadAct {
	fields := m.signedMailFields()
	// A mail that also carries thread_line carries neither.
	if fields == nil || fields["thread_line"] != nil {
		return nil
	}
	signed := &SignedThreadAct{
		FromDID: fields.text("from_did"), FromStableID: fields.text("from_stable_id"),
		ToDID: fields.text("to_did"), ToStableID: fields.text("to_stable_id"),
		Body: fields.text("body"),
	}
	act, ok := ParseThreadAct(fields["thread_act"])
	if !ok {
		return nil
	}
	signed.ThreadAct = act
	return signed
}

// ParseThreadAct is the act that raw is. It is exactly what this client would
// sign: an unknown field, a repeated name or another spelling of a value makes
// it no act.
func ParseThreadAct(raw []byte) (ThreadAct, bool) {
	var act ThreadAct
	if json.Unmarshal(raw, &act) != nil {
		return ThreadAct{}, false
	}
	fields, ok := act.fields()
	return act, ok && canonicaljson.Object(fields) == string(raw)
}

// SignedMailParties returns the explicit sender and recipient identities a
// verified plain mail signed for this conversation. A stable ID takes
// precedence over its signing key, and a legacy route need not name a recipient.
func (m InboxMessage) SignedMailParties() (sender, recipient string) {
	if m.VerificationStatus != Verified && m.VerificationStatus != VerifiedCustodial {
		return "", ""
	}
	fields := m.signedMailFields()
	return firstNonEmptyString(fields.text("from_stable_id"), fields.text("from_did")),
		firstNonEmptyString(fields.text("to_stable_id"), fields.text("to_did"))
}

func (m InboxMessage) signedMailFields() canonicalMailFields {
	if StoredRowEncrypted(m.ContentMode, m.MessageVersion, m.Encrypted) || m.MessageID == "" || m.ConversationID == "" {
		return nil
	}
	fields := canonicalMailFields(canonicalFields(m.SignedPayload))
	if fields.text("type") != "mail" || fields.text("message_id") != m.MessageID ||
		fields.text("conversation_id") != m.ConversationID || m.FromDID == "" ||
		fields.text("from_did") != m.FromDID || fields.text("from_stable_id") != m.FromStableID {
		return nil
	}
	return fields
}

type canonicalMailFields map[string]json.RawMessage

func (f canonicalMailFields) text(name string) string {
	var value string
	if json.Unmarshal(f[name], &value) != nil {
		return ""
	}
	return value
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
