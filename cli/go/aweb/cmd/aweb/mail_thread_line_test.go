package main

import (
	"slices"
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

// typedMailOf is plainMailOf with the signed field thread_line beside its body.
func typedMailOf(id string, from, to threadIdentity, line awid.ThreadLine, body string) awid.InboxMessage {
	mail := plainMailOf(id, from, to, body)
	mail.SignedPayload = awid.CanonicalJSON(&awid.MessageEnvelope{
		FromDID: from.did, FromStableID: from.stableID, ToDID: to.did, ToStableID: to.stableID,
		Type: "mail", MessageID: id, ConversationID: "thread", Body: body, ThreadLine: &line,
	})
	return mail
}

// Every fold and count goes by typedThreadLine's rule. A body that is a line
// is one with no field, as an older client sends it, and with the field that
// says the same. With a field that says something else the mail is ordinary
// mail to each of them: it changes nothing of the thread, and it is unread
// mail.
func TestEachFoldFollowsTheSignedField(t *testing.T) {
	person, agent, _, binding := stateWorld()
	question := plainMailOf("m0", person, agent, "Can you fix the count?")
	list := plainMailOf("m1", agent, person, "points: One to go\n<items boxes>\n<item>One</item>\n</items>")
	dropped := plainMailOf("m1", agent, person, "dropped: Another fix.")
	matter := func(rows []awid.InboxMessage) threadMatter {
		return matterOf("thread", rows, person.stableID, binding, agent)
	}
	contradiction := awid.ThreadLine{Key: awid.LineTitle, Value: awid.LineValue("Something else")}
	for _, c := range []struct {
		name, body string
		from       threadIdentity
		before     awid.InboxMessage
		reads      func(rows []awid.InboxMessage) bool
	}{
		{"state", "state: waiting for the review", agent, question, func(rows []awid.InboxMessage) bool {
			return foldState(rows, binding, person.stableID, person).State != nil
		}},
		{"dropped", "dropped: Another fix.", agent, question, func(rows []awid.InboxMessage) bool {
			state := threadStateOfForPerson("thread", rows, binding, person.stableID)
			foldThreadDropped("thread", rows, person.stableID, person, &state)
			return state.Dropped != nil
		}},
		{"dropped, for a resolve", "dropped: Another fix.", agent, question, func(rows []awid.InboxMessage) bool { return matter(rows).escaped }},
		{"moved, for a resolve", "moved: " + testParentUUID1, agent, question, func(rows []awid.InboxMessage) bool { return matter(rows).escaped }},
		{"task, for a resolve", "task: fix-the-count", agent, question, func(rows []awid.InboxMessage) bool { return matter(rows).hasTask() }},
		{"points, for a resolve", "points: None to go\n<items boxes>\n<item done>One</item>\n</items>", agent, list, func(rows []awid.InboxMessage) bool {
			return len(matter(rows).openPoints()) == 0
		}},
		// The person's rename is no message after the agent's escape.
		{"the person's rename, for a resolve", "title: A better title", person, dropped, func(rows []awid.InboxMessage) bool { return matter(rows).escaped }},
		{"the person's rename, for a count", "title: A better title", person, question, func(rows []awid.InboxMessage) bool {
			return threadLines(person.stableID, binding, agent)(rows[len(rows)-1])
		}},
		{"an agent's line, for a count", "thinking: Let me look.", agent, question, func(rows []awid.InboxMessage) bool {
			return threadLines(person.stableID, binding, person)(rows[len(rows)-1])
		}},
		{"a row, before its check", "thinking: Let me look.", agent, question, func(rows []awid.InboxMessage) bool {
			return lineClass(rows[len(rows)-1], person.stableID) != shown
		}},
		{"parent", "parent: " + testParentUUID1, agent, question, func(rows []awid.InboxMessage) bool {
			_, isLine := rowParentLine(rows[len(rows)-1])
			return isLine
		}},
	} {
		to := person
		if c.from == person {
			to = agent
		}
		line, ok := awid.ThreadLineOfBody(c.body)
		if !ok {
			t.Fatalf("%s: %q is no line", c.name, c.body)
		}
		for _, mail := range []struct {
			name string
			row  awid.InboxMessage
			want bool
		}{
			{"no field", plainMailOf("m2", c.from, to, c.body), true},
			{"the field agrees", typedMailOf("m2", c.from, to, line, c.body), true},
			{"the field says something else", typedMailOf("m2", c.from, to, contradiction, c.body), false},
		} {
			if got := c.reads(slices.Clone([]awid.InboxMessage{c.before, mail.row})); got != mail.want {
				t.Errorf("%s, %s: read as a line %v; want %v", c.name, mail.name, got, mail.want)
			}
		}
	}
}

// What a waiting state waits on is the field's to say, when the mail has the
// field: a second line of the body that the field does not state is text.
func TestAWaitingStateWaitsOnWhatItsFieldSays(t *testing.T) {
	person, agent, _, binding := stateWorld()
	body := "state: waiting for the review\non: task:fix-the-count"
	line, ok := awid.ThreadLineOfBody(body)
	if !ok || line.On != "task:fix-the-count" {
		t.Fatalf("the line of %q: %+v", body, line)
	}
	without := line
	without.On = ""
	for _, c := range []struct {
		name string
		mail awid.InboxMessage
		on   bool
		none bool // the mail is no line, so the thread has no state
	}{
		{"no field", plainMailOf("m1", agent, person, body), true, false},
		{"the field says it", typedMailOf("m1", agent, person, line, body), true, false},
		{"the field does not say it", typedMailOf("m1", agent, person, without, body), false, false},
		{"the field says another", typedMailOf("m1", agent, person, line, "state: waiting for the review\non: task:another"), false, true},
	} {
		state := foldState([]awid.InboxMessage{plainMailOf("m0", person, agent, "Can you fix the count?"), c.mail}, binding, person.stableID, person).State
		if c.none {
			if state != nil {
				t.Errorf("%s: %+v; want no state", c.name, state)
			}
			continue
		}
		if state == nil || state.Word != "waiting" || (state.On != nil) != c.on {
			t.Errorf("%s: %+v; want waiting, on something %v", c.name, state, c.on)
		}
	}
}
