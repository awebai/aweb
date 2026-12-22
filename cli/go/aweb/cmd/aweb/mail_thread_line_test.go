package main

import (
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

func lineMail(t *testing.T, line *awid.ThreadLine, act *awid.ThreadAct, body string) awid.InboxMessage {
	t.Helper()
	payload := awid.CanonicalJSON(&awid.MessageEnvelope{FromDID: "did:key:agent", FromStableID: "did:aw:agent", ToDID: "did:key:person", ToStableID: "did:aw:person",
		Type: "mail", MessageID: "m", ConversationID: "thread", Body: body, ThreadLine: line, ThreadAct: act})
	return awid.InboxMessage{MessageID: "m", ConversationID: "thread", FromDID: "did:key:agent", FromStableID: "did:aw:agent", Body: body, SignedPayload: payload, VerificationStatus: awid.Verified}
}

func TestTypedThreadLine(t *testing.T) {
	title := &awid.ThreadLine{Key: awid.LineTitle, Value: awid.LineValue("One")}
	unknownKey := lineMail(t, title, nil, "title: One")
	unknownKey.SignedPayload = strings.Replace(unknownKey.SignedPayload, `{"key":"title","value":"One"}`, `{"key":"mood","value":"good"}`, 1)
	if !strings.Contains(unknownKey.SignedPayload, `"mood"`) {
		t.Fatal(unknownKey.SignedPayload)
	}
	for _, c := range []struct {
		name string
		mail awid.InboxMessage
		want lineSource
	}{
		{"no field: the body decides", lineMail(t, nil, nil, "title: One"), lineFromBody},
		{"the field and the body agree", lineMail(t, title, nil, "title: One"), lineTyped},
		{"the body says another title", lineMail(t, title, nil, "title: Two"), lineNone},
		{"the body says no line", lineMail(t, title, nil, "Hello"), lineNone},
		{"a key this client does not know", unknownKey, lineNone},
		{"a field and an act", lineMail(t, title, &awid.ThreadAct{Act: awid.ThreadResolve}, "title: One"), lineNone},
	} {
		if _, got := typedThreadLine(c.mail); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// A mail whose payload is not this message's carries nothing typed: an
	// encrypted or foreign row is read from its body, by the old rule.
	foreign := lineMail(t, title, nil, "title: One")
	foreign.MessageID = "other"
	if _, got := typedThreadLine(foreign); got != lineFromBody {
		t.Errorf("a foreign payload: %v", got)
	}
}

// The parent fold reads a mail's parent line by typedThreadLine's rule: a
// mail whose typed field is not that parent line is no parent line, whatever
// its body says.
func TestRowParentLineFollowsTheField(t *testing.T) {
	const id = "0f1e2d3c-4b5a-4968-8776-655443322110"
	parent := &awid.ThreadLine{Key: awid.LineParent, Value: awid.LineValue(id)}
	title := &awid.ThreadLine{Key: awid.LineTitle, Value: awid.LineValue("One")}
	for _, c := range []struct {
		name   string
		mail   awid.InboxMessage
		value  string
		isLine bool
	}{
		{"no field: the body's line", lineMail(t, nil, nil, "parent: "+id), id, true},
		{"the field and the body agree", lineMail(t, parent, nil, "parent: "+id), id, true},
		{"a typed clear", lineMail(t, &awid.ThreadLine{Key: awid.LineParent}, nil, "parent: none"), "none", true},
		{"a title field under a parent body", lineMail(t, title, nil, "parent: "+id), "", false},
		{"a parent field the body contradicts", lineMail(t, parent, nil, "parent: none"), "", false},
	} {
		value, isLine := rowParentLine(c.mail)
		if value != c.value || isLine != c.isLine {
			t.Errorf("%s: %q %v, want %q %v", c.name, value, isLine, c.value, c.isLine)
		}
	}
}
