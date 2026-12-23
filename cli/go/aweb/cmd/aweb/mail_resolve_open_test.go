package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// The wire of a dropped line: after the key, the rest of the first line,
// trimmed and cut at 120 code points; later lines are dropped, and CRLF counts
// as LF. A line with no reason is no line.
func TestDroppedLineWire(t *testing.T) {
	for body, want := range map[string]string{
		"dropped: The person chose another fix.":       "The person chose another fix.",
		" \r\n\tdropped:   Spaces at both ends.  ":     "Spaces at both ends.",
		"dropped: The first line.\r\nA second line.":   "The first line.",
		"dropped: The first line.\nA second line.":     "The first line.",
		"dropped: " + strings.Repeat("é", 130):         strings.Repeat("é", 120),
		"dropped: " + strings.Repeat("x", 119) + " yz": strings.Repeat("x", 119),
		"dropped: ": "",
		"dropped:    \nA reason on the second line.": "",
		"dropped:no space":                           "",
		"Dropped: a capital":                         "",
		"A message.\ndropped: on its second line":    "",
		"points: One to go\n<items boxes></items>":   "",
		"I dropped: it, but this is a message.":      "",
	} {
		got, ok := droppedLineOf(body)
		if got != want || ok != (want != "") {
			t.Errorf("droppedLineOf(%q) = %q, %v; want %q", body, got, ok, want)
		}
	}
}

// The reason that --dropped sends: one line of text, trimmed, at most 120

// The thread state's dropped field: the agent's newest dropped line, or null.
func TestThreadStateDropped(t *testing.T) {
	person, agent, other, binding := stateWorld()
	field := func(rows []awid.InboxMessage, reader threadIdentity) string {
		state := threadStateOf("thread", rows, binding)
		foldThreadDropped("thread", rows, person.stableID, reader, &state)
		raw, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		return string(fields["dropped"])
	}
	first := plainMailOf("m0", person, agent, "Can you fix the count?")
	for _, tc := range []struct {
		name string
		rows []awid.InboxMessage
		want string
	}{
		{"none", []awid.InboxMessage{first}, "null"},
		{"one", []awid.InboxMessage{first, plainMailOf("m1", agent, person, "dropped: Another fix.")}, `{"reason":"Another fix.","message_id":"m1"}`},
		{"the newest", []awid.InboxMessage{first, plainMailOf("m1", agent, person, "dropped: Another fix."), plainMailOf("m2", agent, person, "dropped: No longer needed.")}, `{"reason":"No longer needed.","message_id":"m2"}`},
		{"the person's line", []awid.InboxMessage{first, plainMailOf("m1", person, agent, "dropped: Never mind.")}, "null"},
		{"a third identity's line", []awid.InboxMessage{first, plainMailOf("m1", other, person, "dropped: Never mind.")}, "null"},
		{"a line with no reason", []awid.InboxMessage{first, plainMailOf("m1", agent, person, "dropped:  ")}, "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, reader := range []threadIdentity{agent, person} {
				if got := field(tc.rows, reader); got != tc.want {
					t.Fatalf("reader %s: dropped %s; want %s", reader.stableID, got, tc.want)
				}
			}
		})
	}
	state := threadState{Dropped: &threadDropped{Reason: "Another fix.", MessageID: "m1"}}
	if got := formatThreadState(state); !strings.Contains(got, "Dropped: Another fix. (message m1)\n") {
		t.Fatalf("the text: %q", got)
	}
}
