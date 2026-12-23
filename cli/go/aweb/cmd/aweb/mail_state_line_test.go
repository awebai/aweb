package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

const stateTestThread = "0f0f0f0f-1111-4222-8333-444444444444"

// The wire of a state line ("Three quiet lines, v1", "A thread's state"):
// one of four words after the key, the rest of the first line the note. A
// waiting line's second line names what it waits for, in the forms of
// waitOnForms; any other second line names nothing, and later lines are
// dropped.
func TestStateLineOf(t *testing.T) {
	long := strings.Repeat("é", 130)
	for _, tc := range []struct {
		body, word, note, on string
		ok                   bool
	}{
		{"state: waiting for the review", "waiting", "for the review", "", true},
		{"  state: idle", "idle", "", "", true},
		{"state: idle  ", "idle", "", "", true},
		{"state: working", "working", "", "", true},
		{"state: read", "read", "", "", true},
		{"state: waiting\tfor the build", "waiting", "for the build", "", true},
		{"state: waiting for the review\r\nand more", "waiting", "for the review", "", true},
		{"state: waiting for the review\nand more", "waiting", "for the review", "", true},
		{"state: waiting " + long, "waiting", strings.Repeat("é", 120), "", true},
		{"state: busy", "", "", "", false},
		{"state: Waiting for it", "", "", "", false},
		{"state: waitingfor it", "", "", "", false},
		{"state:", "", "", "", false},
		{"state: ", "", "", "", false},
		{"thinking: state: idle", "", "", "", false},
		{"I am idle", "", "", "", false},
		// What a waiting line waits for.
		{"state: waiting for the review\non: agent:moody-review-2", "waiting", "for the review", "agent:moody-review-2", true},
		{"state: waiting\non: task:task-d13-28", "waiting", "", "task:task-d13-28", true},
		{"state: waiting\non: thread:" + stateTestThread, "waiting", "", "thread:" + stateTestThread, true},
		{"state: waiting for it\r\n  on: agent:moody  \r\n", "waiting", "for it", "agent:moody", true},
		{"state: waiting for it\non: agent:moody\nmore lines", "waiting", "for it", "agent:moody", true},
		{"state: waiting\non: thread:" + strings.ToUpper(stateTestThread), "waiting", "", "", true},
		{"state: waiting\non: agent:Moody", "waiting", "", "", true},
		{"state: waiting\non: agent:-moody", "waiting", "", "", true},
		{"state: waiting\non: agent:" + strings.Repeat("a", 65), "waiting", "", "", true},
		{"state: waiting\non: person:joan", "waiting", "", "", true},
		{"state: waiting\non: task:none", "waiting", "", "", true},
		{"state: waiting\non: agent:", "waiting", "", "", true},
		{"state: waiting\non:agent:moody", "waiting", "", "", true},
		{"state: waiting\non: agent: moody", "waiting", "", "", true},
		{"state: waiting\nby: agent:moody", "waiting", "", "", true},
		{"state: waiting\n\non: agent:moody", "waiting", "", "", true},
		{"state: idle\non: agent:moody", "idle", "", "", true},
		{"state: working\non: agent:moody", "working", "", "", true},
	} {
		word, note, on, ok := stateLineOf(tc.body)
		gotOn := ""
		if on != nil {
			gotOn = on.String()
		}
		if word != tc.word || note != tc.note || gotOn != tc.on || ok != tc.ok {
			t.Errorf("stateLineOf(%q) = %q, %q, %q, %v; want %q, %q, %q, %v", tc.body, word, note, gotOn, ok, tc.word, tc.note, tc.on, tc.ok)
		}
	}
}

// The body that `mail state` sends, and what it refuses with exit 2: each
// refusal with its code.

// stateWorld is a thread between the person and their agent, as the agent
// reads it, with the agent's other teammate as a third identity.
func stateWorld() (person, agent, other threadIdentity, binding [2]string) {
	person = threadIdentity{did: "did:key:person", stableID: "did:aw:person"}
	agent = threadIdentity{did: "did:key:agent", stableID: "did:aw:agent"}
	other = threadIdentity{did: "did:key:other", stableID: "did:aw:other"}
	return person, agent, other, [2]string{person.stableID, agent.stableID}
}

// foldState is the thread state of rows, with the state line folded, as
// reader reads it knowing personID.
func foldState(rows []awid.InboxMessage, binding [2]string, personID string, reader threadIdentity) threadState {
	state := threadStateOf("thread", rows, binding)
	foldThreadStateLine("thread", rows, personID, reader, &state)
	return state
}

func stateField(t *testing.T, state threadState) string {
	t.Helper()
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	return string(fields["state"])
}

// The field is the newest verified line of the words waiting and idle, from
// a party of the thread that is not the person.
func TestThreadStateLineFold(t *testing.T) {
	person, agent, other, binding := stateWorld()
	first := plainMailOf("m0", person, agent, "Can you fix the count?")
	waiting := plainMailOf("m1", agent, person, "state: waiting for the review")
	idle := plainMailOf("m2", agent, person, "state: idle")
	for _, tc := range []struct {
		name string
		rows []awid.InboxMessage
		want string
	}{
		{"no line", []awid.InboxMessage{first}, ""},
		{"waiting", []awid.InboxMessage{first, waiting}, `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"waiting, then idle", []awid.InboxMessage{first, waiting, idle}, `{"word":"idle","message_id":"m2","on":null}`},
		{"idle, then waiting", []awid.InboxMessage{first, idle, plainMailOf("m3", agent, person, "state: waiting for the build")}, `{"word":"waiting","note":"for the build","message_id":"m3","on":null}`},
		{"working and read are no state", []awid.InboxMessage{first, waiting,
			plainMailOf("m3", agent, person, "state: working"),
			plainMailOf("m4", agent, person, "state: read")}, `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"working alone", []awid.InboxMessage{first, plainMailOf("m3", agent, person, "state: working")}, ""},
		{"an unknown word", []awid.InboxMessage{first, waiting, plainMailOf("m3", agent, person, "state: done")}, `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"the person's line", []awid.InboxMessage{first, waiting, plainMailOf("m3", person, agent, "state: idle")}, `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"a third identity's line", []awid.InboxMessage{first, waiting, plainMailOf("m3", other, person, "state: idle")}, `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"a line to a third identity", []awid.InboxMessage{first, waiting, plainMailOf("m3", agent, other, "state: idle")}, `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"another conversation's line", []awid.InboxMessage{first, waiting, parentMailIn("elsewhere", "m3", agent, person, "state: idle")}, `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, reader := range []threadIdentity{agent, person} {
				state := foldState(tc.rows, binding, person.stableID, reader)
				if got := stateField(t, state); got != tc.want {
					t.Fatalf("reader %s: the state field is %s; want %s", reader.stableID, got, tc.want)
				}
			}
		})
	}
}

// The field's on is what the newest waiting line names in the form; a line
// whose second line is missing or of another form, an older line from before
// the second line, and idle give on: null.
func TestThreadStateLineOn(t *testing.T) {
	person, agent, _, binding := stateWorld()
	first := plainMailOf("m0", person, agent, "Can you fix the count?")
	for _, tc := range []struct {
		name, body, want string
	}{
		{"an agent", "state: waiting for the review\non: agent:moody-review", `{"word":"waiting","note":"for the review","message_id":"m1","on":{"kind":"agent","id":"moody-review"}}`},
		{"a Task, no note", "state: waiting\non: task:task-d13-28", `{"word":"waiting","message_id":"m1","on":{"kind":"task","id":"task-d13-28"}}`},
		{"a thread", "state: waiting for the build\non: thread:" + stateTestThread, `{"word":"waiting","note":"for the build","message_id":"m1","on":{"kind":"thread","id":"` + stateTestThread + `"}}`},
		{"an older line", "state: waiting for the review", `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"a bad form", "state: waiting for the review\non: agent:Moody", `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"another kind", "state: waiting for the review\non: person:joan", `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"no Task", "state: waiting for the review\non: task:none", `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"another second line", "state: waiting for the review\nmore words", `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`},
		{"idle", "state: idle\non: agent:moody", `{"word":"idle","message_id":"m1","on":null}`},
	} {
		rows := []awid.InboxMessage{first, plainMailOf("m1", agent, person, tc.body)}
		for _, reader := range []threadIdentity{agent, person} {
			if got := stateField(t, foldState(rows, binding, person.stableID, reader)); got != tc.want {
				t.Errorf("%s, read by %s: the state field is %s; want %s", tc.name, reader.stableID, got, tc.want)
			}
		}
	}
	// A newer waiting line with no on replaces one with it.
	rows := []awid.InboxMessage{first, plainMailOf("m1", agent, person, "state: waiting\non: agent:moody"), plainMailOf("m2", agent, person, "state: waiting for the build")}
	if got := stateField(t, foldState(rows, binding, person.stableID, agent)); got != `{"word":"waiting","note":"for the build","message_id":"m2","on":null}` {
		t.Errorf("a newer line with no on: %s", got)
	}
	// The text names it.
	rows = []awid.InboxMessage{first, plainMailOf("m1", agent, person, "state: waiting for the review\non: agent:moody-review")}
	if shown := formatThreadState(foldState(rows, binding, person.stableID, agent)); !strings.Contains(shown, "State: waiting for the review (on agent:moody-review, message m1)") {
		t.Errorf("the text:\n%s", shown)
	}
}

// A line that cannot be verified is not counted: the newest verified line
// holds.
func TestThreadStateLineNeedsItsSignature(t *testing.T) {
	person, agent, _, binding := stateWorld()
	first := plainMailOf("m0", person, agent, "Can you fix the count?")
	waiting := plainMailOf("m1", agent, person, "state: waiting for the review")
	want := `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`
	for _, status := range []awid.VerificationStatus{awid.Unverified, awid.Failed, awid.VerifiedLegacy, awid.VerificationStale, awid.IdentityMismatch, ""} {
		idle := plainMailOf("m2", agent, person, "state: idle")
		idle.VerificationStatus = status
		if got := stateField(t, foldState([]awid.InboxMessage{first, waiting, idle}, binding, person.stableID, agent)); got != want {
			t.Errorf("an idle line with status %q: the field is %s; want %s", status, got, want)
		}
	}
	// A body that is not the signed one.
	forged := plainMailOf("m2", agent, person, "state: waiting for nothing")
	forged.Body = "state: idle"
	if got := stateField(t, foldState([]awid.InboxMessage{first, waiting, forged}, binding, person.stableID, agent)); got != want {
		t.Errorf("a body that is not the signed one: the field is %s; want %s", got, want)
	}
	// An act is no line.
	act := threadMailOf("m3", agent, person, awid.ThreadAct{Act: awid.ThreadResolve})
	act.Body = "state: idle"
	if got := stateField(t, foldState([]awid.InboxMessage{first, waiting, act}, binding, person.stableID, agent)); got != want {
		t.Errorf("an act: the field is %s; want %s", got, want)
	}
}

// Where the person cannot be established, only the reader's own lines
// count.
func TestThreadStateLineWithNoPerson(t *testing.T) {
	person, agent, _, binding := stateWorld()
	rows := []awid.InboxMessage{
		plainMailOf("m0", person, agent, "Can you fix the count?"),
		plainMailOf("m1", agent, person, "state: waiting for the review"),
	}
	if got := stateField(t, foldState(rows, binding, "", agent)); got != `{"word":"waiting","note":"for the review","message_id":"m1","on":null}` {
		t.Fatalf("the agent's own line: the field is %s", got)
	}
	if got := stateField(t, foldState(rows, binding, "", person)); got != "" {
		t.Fatalf("another's line with no person known: the field is %s; want none", got)
	}
	// With no pair known either, the reader's own line still counts.
	if got := stateField(t, foldState(rows, [2]string{}, "", agent)); got != `{"word":"waiting","note":"for the review","message_id":"m1","on":null}` {
		t.Fatalf("the agent's own line, no pair: the field is %s", got)
	}
}

// The text names the state once.
func TestTheTextNamesTheStateLine(t *testing.T) {
	person, agent, _, binding := stateWorld()
	rows := []awid.InboxMessage{
		plainMailOf("m0", person, agent, "Can you fix the count?"),
		plainMailOf("m1", agent, person, "state: waiting for the review"),
	}
	shown := formatThreadState(foldState(rows, binding, person.stableID, agent))
	if strings.Count(shown, "State: ") != 1 || !strings.Contains(shown, "State: waiting for the review (message m1)") {
		t.Fatalf("the text:\n%s", shown)
	}
	rows = append(rows, plainMailOf("m2", agent, person, "state: idle"))
	shown = formatThreadState(foldState(rows, binding, person.stableID, agent))
	if !strings.Contains(shown, "State: idle (message m2)") {
		t.Fatalf("the text:\n%s", shown)
	}
	if shown := formatThreadState(foldState(rows[:1], binding, person.stableID, agent)); strings.Contains(shown, "State: ") {
		t.Fatalf("a thread with no state line names one:\n%s", shown)
	}
}

// stateCheckField is the JSON of the thread state's state_check, or "".
func stateCheckField(t *testing.T, state threadState) string {
	t.Helper()
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	return string(fields["state_check"])
}

// stale is a state line whose sender's evidence could not be got now.
func stale(row awid.InboxMessage) awid.InboxMessage {
	row.VerificationStatus = awid.VerificationStale
	return row
}

// A newer waiting or idle line of a party that is not the person, whose
// evidence could not be got now, is state_check: the older verified state
// stays, and a later verified line removes the check. A proven failure is
// no check: such a line never counts.
func TestThreadStateLineUnavailable(t *testing.T) {
	person, agent, other, binding := stateWorld()
	first := plainMailOf("m0", person, agent, "Can you fix the count?")
	waiting := plainMailOf("m1", agent, person, "state: waiting for the review")
	idle := stale(plainMailOf("m2", agent, person, "state: idle"))
	const wantWaiting = `{"word":"waiting","note":"for the review","message_id":"m1","on":null}`
	const wantCheck = `{"message_id":"m2","status":"unavailable"}`

	state := foldState([]awid.InboxMessage{first, waiting, idle}, binding, person.stableID, agent)
	if got, check := stateField(t, state), stateCheckField(t, state); got != wantWaiting || check != wantCheck {
		t.Fatalf("a newer line that cannot be verified now: state %s, state_check %s; want %s and %s", got, check, wantWaiting, wantCheck)
	}
	if shown := formatThreadState(state); !strings.Contains(shown, "State line m2 could not be verified now (unavailable)") {
		t.Fatalf("the text does not name the line:\n%s", shown)
	}
	// The person reads the same.
	if check := stateCheckField(t, foldState([]awid.InboxMessage{first, waiting, idle}, binding, person.stableID, person)); check != wantCheck {
		t.Fatalf("the person's state_check: %s", check)
	}
	// A later verified line removes it.
	later := plainMailOf("m3", agent, person, "state: waiting for the build")
	state = foldState([]awid.InboxMessage{first, waiting, idle, later}, binding, person.stableID, agent)
	if got, check := stateField(t, state), stateCheckField(t, state); got != `{"word":"waiting","note":"for the build","message_id":"m3","on":null}` || check != "" {
		t.Fatalf("after a later verified line: state %s, state_check %s", got, check)
	}
	// With no verified line, the check alone.
	state = foldState([]awid.InboxMessage{first, idle}, binding, person.stableID, agent)
	if got, check := stateField(t, state), stateCheckField(t, state); got != "" || check != wantCheck {
		t.Fatalf("a line that cannot be verified, alone: state %s, state_check %s", got, check)
	}
	// None is a check: a proven failure, a line of no party or of the person,
	// a body that is not the signed one, a word that is no state.
	forged := stale(plainMailOf("m2", agent, person, "state: waiting for nothing"))
	forged.Body = "state: idle"
	for name, row := range map[string]awid.InboxMessage{
		"failed": func() awid.InboxMessage {
			r := plainMailOf("m2", agent, person, "state: idle")
			r.VerificationStatus = awid.Failed
			return r
		}(),
		"identity mismatch": func() awid.InboxMessage {
			r := plainMailOf("m2", agent, person, "state: idle")
			r.VerificationStatus = awid.IdentityMismatch
			return r
		}(),
		"unverified": func() awid.InboxMessage {
			r := plainMailOf("m2", agent, person, "state: idle")
			r.VerificationStatus = awid.Unverified
			return r
		}(),
		"verified legacy": func() awid.InboxMessage {
			r := plainMailOf("m2", agent, person, "state: idle")
			r.VerificationStatus = awid.VerifiedLegacy
			return r
		}(),
		"the person's":     stale(plainMailOf("m2", person, agent, "state: idle")),
		"a third identity": stale(plainMailOf("m2", other, person, "state: idle")),
		"to a third":       stale(plainMailOf("m2", agent, other, "state: idle")),
		"not the signed":   forged,
		"working":          stale(plainMailOf("m2", agent, person, "state: working")),
		"read":             stale(plainMailOf("m2", agent, person, "state: read")),
	} {
		state := foldState([]awid.InboxMessage{first, waiting, row}, binding, person.stableID, agent)
		if got, check := stateField(t, state), stateCheckField(t, state); got != wantWaiting || check != "" {
			t.Errorf("%s: state %s, state_check %s; want %s and none", name, got, check, wantWaiting)
		}
	}
	// With no person known, only the reader's own line is a check.
	if check := stateCheckField(t, foldState([]awid.InboxMessage{first, idle}, binding, "", agent)); check != wantCheck {
		t.Fatalf("the agent's own line, no person known: state_check %s", check)
	}
	if check := stateCheckField(t, foldState([]awid.InboxMessage{first, idle}, binding, "", person)); check != "" {
		t.Fatalf("another's line, no person known: state_check %s", check)
	}
}

// A mail whose body is a waiting line by the wire passes mail state's own
// checks, or is refused with their codes; any other body is not checked.
