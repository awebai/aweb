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
