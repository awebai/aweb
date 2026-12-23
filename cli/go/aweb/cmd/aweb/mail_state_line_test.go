package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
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
func TestStateLineBody(t *testing.T) {
	const other = "1a1a1a1a-2222-4333-8444-555555555555"
	for _, tc := range []struct {
		args []string
		on   string
		body string
	}{
		{[]string{"waiting", "for the review"}, "agent:moody-review", "state: waiting for the review\non: agent:moody-review"},
		{[]string{"waiting", "  for the review  "}, "  agent:moody-review  ", "state: waiting for the review\non: agent:moody-review"},
		{[]string{"waiting"}, "task:task-d13-28", "state: waiting\non: task:task-d13-28"},
		{[]string{"waiting", "  "}, "task:task-d13-28", "state: waiting\non: task:task-d13-28"},
		{[]string{"waiting", "for the build"}, "thread:" + other, "state: waiting for the build\non: thread:" + other},
		{[]string{"waiting"}, "thread:" + other, "state: waiting\non: thread:" + other},
		{[]string{"waiting", strings.Repeat("é", 120)}, "agent:a", "state: waiting " + strings.Repeat("é", 120) + "\non: agent:a"},
		{[]string{"idle"}, "", "state: idle"},
		{[]string{"working"}, "", "state: working"},
	} {
		line, err := stateLineBody(tc.args, tc.on, tc.on != "", stateTestThread)
		if err != nil || line.body != tc.body || line.personCheck != "" {
			t.Errorf("stateLineBody(%q, --on %q) = %+v, %v; want %q", tc.args, tc.on, line, err, tc.body)
		}
	}
	for _, tc := range []struct {
		args  []string
		on    string
		onSet bool
		code  string
	}{
		{[]string{}, "", false, "error"},
		// working takes no note and no --on; read is the bridge's alone.
		{[]string{"working", "on the fix"}, "", false, "error"},
		{[]string{"working"}, "agent:moody", true, "error"},
		{[]string{"working"}, "", true, "error"},
		{[]string{"read"}, "", false, "error"},
		{[]string{"busy"}, "", false, "error"},
		{[]string{"Waiting", "for it"}, "agent:a", true, "error"},
		{[]string{"waiting", "for", "the review"}, "agent:a", true, "error"},
		{[]string{"waiting", "two\nlines"}, "agent:a", true, "error"},
		{[]string{"waiting", "two\rlines"}, "agent:a", true, "error"},
		{[]string{"waiting", "a line\u2028separator"}, "agent:a", true, "error"},
		{[]string{"waiting", "a \x1b[31mcolour"}, "agent:a", true, "error"},
		{[]string{"waiting", strings.Repeat("é", 121)}, "agent:a", true, "error"},
		{[]string{"waiting", "bad \xff byte"}, "agent:a", true, "error"},
		{[]string{"idle", "for nothing"}, "", false, "error"},
		// A waiting line that names nothing.
		{[]string{"waiting"}, "", false, codeWaitingNamesNothing},
		{[]string{"waiting", "for the review"}, "", false, codeWaitingNamesNothing},
		{[]string{"waiting", "for the review"}, "   ", true, codeWaitingNamesNothing},
		{[]string{"waiting", "for the review"}, "task:none", true, codeWaitingNamesNothing},
		{[]string{"waiting"}, " task:none ", true, codeWaitingNamesNothing},
		// A thing of another form.
		{[]string{"waiting"}, "person:joan", true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "joan", true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "agent:", true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "agent:Moody", true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "agent:moody review", true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "agent:" + strings.Repeat("a", 65), true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "agent:did:key:z6MkA", true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "task:Task-1", true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "task:-task", true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "thread:" + strings.ToUpper(other), true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "thread:" + other + "0", true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "thread:not-a-thread", true, codeWaitingOnInvalid},
		{[]string{"waiting"}, "Agent:moody", true, codeWaitingOnInvalid},
		// The thread itself.
		{[]string{"waiting", "for it"}, "thread:" + stateTestThread, true, codeWaitingOnItself},
		// idle waits for nothing.
		{[]string{"idle"}, "agent:moody", true, codeIdleNamesNothing},
		{[]string{"idle"}, "", true, codeIdleNamesNothing},
	} {
		line, err := stateLineBody(tc.args, tc.on, tc.onSet, stateTestThread)
		var r *refusal
		if !errors.As(err, &r) || r.exit != 2 || r.code != tc.code || line.body != "" {
			t.Errorf("stateLineBody(%q, --on %q) = %+v, %v; want a refusal %s with exit 2", tc.args, tc.on, line, err, tc.code)
		}
	}
	// A stable ID where an agent's name goes may be the person's: only the
	// person's ID tells, so it is left to waitsOnPerson.
	if line, err := stateLineBody([]string{"waiting"}, "agent:did:aw:person", true, stateTestThread); err != nil || line.personCheck != "did:aw:person" || line.body != "" {
		t.Errorf("an agent's stable ID: %+v, %v", line, err)
	}
	// The thread itself, whatever the case of the conversation ID as given.
	if _, err := stateLineBody([]string{"waiting"}, "thread:"+stateTestThread, true, strings.ToUpper(stateTestThread)); !errors.As(err, new(*refusal)) || err.(*refusal).code != codeWaitingOnItself {
		t.Errorf("the thread itself, given in capitals: %v; want %s", err, codeWaitingOnItself)
	}
}

// The person whom a waiting line must not name comes from `aweb who`: its
// human_id, or no person when it answers no_human. A read that fails, and an
// answer that cannot tell, refuse with person_check_unavailable (exit 75), so
// that --on is never sent unchecked.
func TestStatePerson(t *testing.T) {
	human := "did:aw:person"
	who := func(outcome string, humanID *string) whoAnswer {
		answer := whoAnswer{ID: "did:aw:agent"}
		answer.Outcome, answer.HumanID, answer.Reason = outcome, humanID, "a reason"
		return answer
	}
	if got, err := statePerson(who("nearest_human", &human), nil); err != nil || got != human {
		t.Fatalf("a person: %q, %v; want %q", got, err, human)
	}
	if got, err := statePerson(who("no_human", nil), nil); err != nil || got != "" {
		t.Fatalf("no person: %q, %v; want none", got, err)
	}
	empty := " "
	for name, tc := range map[string]struct {
		who whoAnswer
		err error
	}{
		"the read failed":           {whoAnswer{}, errors.New("the registry could not be read")},
		"evidence unavailable":      {who("unavailable", nil), nil},
		"unknown":                   {who("unknown", nil), nil},
		"a person with no ID":       {who("nearest_human", nil), nil},
		"a person with an empty ID": {who("nearest_human", &empty), nil},
		"an outcome nobody knows":   {who("", nil), nil},
	} {
		got, err := statePerson(tc.who, tc.err)
		var r *refusal
		if !errors.As(err, &r) || r.code != codePersonCheckUnavailable || r.exit != exitParentCheckUnavailable || got != "" {
			t.Errorf("%s: %q, %v; want %s with exit %d", name, got, err, codePersonCheckUnavailable, exitParentCheckUnavailable)
		}
	}
}

// A thread never waits for the person: an agent that is the person's ID, or
// the team's member that is the person, is refused. Another agent, a thread
// and a Task are not asked about; an unknown person refuses nothing, and a
// failed read of the team refuses with its error.
func TestWaitsOnPerson(t *testing.T) {
	ctx := context.Background()
	members := map[string]string{"joan": "did:aw:person", "moody": "did:aw:moody"}
	asked := 0
	owner := func(_ context.Context, name string) (string, error) {
		asked++
		return members[name], nil
	}
	line := func(on string) stateLine {
		t.Helper()
		l, err := stateLineBody([]string{"waiting"}, on, true, stateTestThread)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	refusedWith := func(err error, code string) bool {
		var r *refusal
		return errors.As(err, &r) && r.code == code && r.exit == 2
	}
	if err := waitsOnPerson(ctx, line("agent:joan"), stateTestThread, "did:aw:person", owner); !refusedWith(err, codeWaitingOnPerson) || !strings.Contains(err.Error(), "aweb mail ask --conversation-id "+stateTestThread) {
		t.Errorf("the person's name: %v", err)
	}
	if err := waitsOnPerson(ctx, line("agent:did:aw:person"), stateTestThread, "did:aw:person", owner); !refusedWith(err, codeWaitingOnPerson) {
		t.Errorf("the person's ID: %v", err)
	}
	if err := waitsOnPerson(ctx, line("agent:did:aw:other"), stateTestThread, "did:aw:person", owner); !refusedWith(err, codeWaitingOnInvalid) {
		t.Errorf("another stable ID: %v", err)
	}
	if err := waitsOnPerson(ctx, line("agent:did:aw:person"), stateTestThread, "", owner); !refusedWith(err, codeWaitingOnInvalid) {
		t.Errorf("a stable ID with no person known: %v", err)
	}
	asked = 0
	for _, on := range []string{"agent:moody", "agent:nobody"} {
		if err := waitsOnPerson(ctx, line(on), stateTestThread, "did:aw:person", owner); err != nil {
			t.Errorf("%s: %v", on, err)
		}
	}
	if asked != 2 {
		t.Errorf("the team was asked %d times for two agents", asked)
	}
	asked = 0
	for _, on := range []string{"task:joan", "thread:1a1a1a1a-2222-4333-8444-555555555555"} {
		if err := waitsOnPerson(ctx, line(on), stateTestThread, "did:aw:person", owner); err != nil {
			t.Errorf("%s: %v", on, err)
		}
	}
	if err := waitsOnPerson(ctx, line("agent:joan"), stateTestThread, "", owner); err != nil {
		t.Errorf("no person known: %v", err)
	}
	if asked != 0 {
		t.Errorf("the team was asked %d times for a Task, a thread and an unknown person", asked)
	}
	failed := errors.New("lookup failed")
	if err := waitsOnPerson(ctx, line("agent:joan"), stateTestThread, "did:aw:person", func(context.Context, string) (string, error) { return "", failed }); !errors.Is(err, failed) {
		t.Errorf("a failed read of the team: %v", err)
	}
}

// A waiting line on its own sender's name is refused before who is read: a
// wait on yourself never ends. Another name, and no name of the sender, go on
// to the person's check.
func TestCheckWaitingOnItself(t *testing.T) {
	ctx := context.Background()
	person := "did:aw:person"
	whoCalls := 0
	who := func() (whoAnswer, error) {
		whoCalls++
		return whoAnswer{IDChainResult: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeNearestHuman), HumanID: &person}}, nil
	}
	owner := func(context.Context, string) (string, error) { return "", nil }
	line, err := stateLineBody([]string{"waiting", "a test"}, "agent:weasley", true, stateTestThread)
	if err != nil {
		t.Fatal(err)
	}
	var r *refusal
	if err := checkWaitingOn(ctx, line, stateTestThread, "weasley", who, owner); !errors.As(err, &r) || r.code != codeWaitingOnItself || r.exit != 2 || whoCalls != 0 {
		t.Errorf("a wait on its sender: %v, who read %d times", err, whoCalls)
	}
	for _, alias := range []string{"moody", ""} {
		if err := checkWaitingOn(ctx, line, stateTestThread, alias, who, owner); err != nil {
			t.Errorf("sent by %q: %v", alias, err)
		}
	}
	if whoCalls != 2 {
		t.Errorf("who was read %d times for two other senders", whoCalls)
	}
}

// The command refuses before it reads a home or the network.
func TestMailStateRefusesBeforeAnyRead(t *testing.T) {
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	for _, tc := range []struct {
		args []string
		code string
	}{
		{[]string{"working", "--conversation-id", stateTestThread}, "error"},
		{[]string{"read", "--conversation-id", stateTestThread}, "error"},
		{[]string{"idle", "a note", "--conversation-id", stateTestThread}, "error"},
		{[]string{"waiting", strings.Repeat("x", 121), "--on", "agent:a", "--conversation-id", stateTestThread}, "error"},
		{[]string{"idle"}, "error"},
		{[]string{"waiting", "for the review", "--on", "agent:a"}, "error"},
		{[]string{"idle", "--conversation-id", "not-a-thread"}, "error"},
		{[]string{"idle", "--conversation-id", "  "}, "error"},
		{[]string{"waiting", "--conversation-id", stateTestThread}, codeWaitingNamesNothing},
		{[]string{"waiting", "for the review", "--conversation-id", stateTestThread}, codeWaitingNamesNothing},
		{[]string{"waiting", "--on", "person:joan", "--conversation-id", stateTestThread}, codeWaitingOnInvalid},
		{[]string{"waiting", "--on", "thread:" + stateTestThread, "--conversation-id", stateTestThread}, codeWaitingOnItself},
		{[]string{"idle", "--on", "agent:moody", "--conversation-id", stateTestThread}, codeIdleNamesNothing},
	} {
		var stdout, stderr bytes.Buffer
		exit := runCLI(append(append([]string{"mail", "state"}, tc.args...), "--json"), &stdout, &stderr)
		if exit != 2 || !strings.Contains(stdout.String(), `"code":"`+tc.code+`"`) {
			t.Errorf("mail state %q: exit %d, %s %s; want exit 2 and an error envelope %s", tc.args, exit, stdout.String(), stderr.String(), tc.code)
		}
	}
}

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
<<<<<<< HEAD
	state := threadStateOfForPerson("thread", rows, binding, personID)
=======
	state := threadStateOf("thread", rows, binding)
>>>>>>> origin/one-organisation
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

// On the real service: `mail state` sends the line, and both sides read it
// as the thread's state, with what it waits for, in every output of the
// thread state. The person's words that look like a state line are no state,
// and a line that waits for the person is refused before any send.
func TestMailStateOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	thread := h.agent("send", "--to-did", h.w.person.Person.StableID, "--subject", "State", "--body", "The fix is in review.").thread(t).ConversationID

	sent := h.agent("state", "waiting", "for the review", "--on", "task:fix-the-count", "--conversation-id", thread)
	if keys := sent.answer(t, "message_id", "conversation_id"); keys["conversation_id"] != thread || keys["message_id"] == "" {
		t.Fatalf("mail state answered %s", sent.stdout)
	}
	waiting := threadStateLine{Word: "waiting", Note: "for the review", MessageID: sent.answer(t, "message_id", "conversation_id")["message_id"].(string), On: &waitOn{Kind: "task", ID: "fix-the-count"}}
	read := func(want threadStateLine) {
		t.Helper()
		for side, run := range map[string]func(...string) commandRun{"agent": h.agent, "person": h.person} {
			if got := run("show", "--conversation-id", thread).thread(t).Thread.State; got == nil || !reflect.DeepEqual(*got, want) {
				t.Fatalf("the %s's show: state %+v; want %+v", side, got, want)
			}
			if got := threadItem(t, run("threads", "--state"), thread).Thread.State; got == nil || !reflect.DeepEqual(*got, want) {
				t.Fatalf("the %s's threads --state: state %+v; want %+v", side, got, want)
			}
		}
	}
	read(waiting)
	if text := h.agentText("show", "--conversation-id", thread).ok(t); !strings.Contains(text, "State: waiting for the review (on task:fix-the-count, message ") {
		t.Fatalf("the agent's show text names no state:\n%s", text)
	}
	// An agent that the team does not know is asked about, and is no person.
	agentWait := h.agent("state", "waiting", "--on", "agent:nobody-here", "--conversation-id", thread)
	onAgent := threadStateLine{Word: "waiting", MessageID: agentWait.answer(t, "message_id", "conversation_id")["message_id"].(string), On: &waitOn{Kind: "agent", ID: "nobody-here"}}
	read(onAgent)

	// The person's words are a message, never the thread's state.
	h.person("send", "--conversation-id", thread, "--body", "state: idle").thread(t)
	read(onAgent)

	idle := h.agent("state", "idle", "--conversation-id", thread)
	read(threadStateLine{Word: "idle", MessageID: idle.answer(t, "message_id", "conversation_id")["message_id"].(string)})

	// working says that the agent works on the thread's matter: it is sent,
	// and the thread's state stays the newest waiting or idle line.
	working := h.agent("state", "working", "--conversation-id", thread).answer(t, "message_id", "conversation_id")["message_id"].(string)
	if got := message(t, awid.InboxResponse{Messages: h.agent("show", "--conversation-id", thread).thread(t).Messages}, working); got.Body != "state: working" {
		t.Fatalf("mail state working sent %q", got.Body)
	}
	read(threadStateLine{Word: "idle", MessageID: idle.answer(t, "message_id", "conversation_id")["message_id"].(string)})

	// read is the bridge's, working takes no note and no --on, and a refused
	// line sends nothing.
	before := len(h.agent("show", "--conversation-id", thread).thread(t).Messages)
	h.agent("state", "read", "--conversation-id", thread).refused(t, "error")
	h.agent("state", "working", "on the fix", "--conversation-id", thread).refused(t, "error")
	h.agent("state", "working", "--on", "agent:moody", "--conversation-id", thread).refused(t, "error")
	h.agent("state", "waiting", "--conversation-id", thread).refused(t, codeWaitingNamesNothing)
	h.agent("state", "waiting", "--on", "task:none", "--conversation-id", thread).refused(t, codeWaitingNamesNothing)
	h.agent("state", "waiting", "--on", "agent:"+h.w.person.Person.StableID, "--conversation-id", thread).refused(t, codeWaitingOnPerson)
	h.agent("state", "waiting", "--on", "thread:"+thread, "--conversation-id", thread).refused(t, codeWaitingOnItself)
	h.agent("state", "waiting", "a test", "--on", "agent:helper", "--conversation-id", thread).refused(t, codeWaitingOnItself)
	if after := len(h.agent("show", "--conversation-id", thread).thread(t).Messages); after != before {
		t.Fatalf("a refused state line sent mail: %d mails, had %d", after, before)
	}

	// mail send and mail reply refuse a waiting line that mail state
	// refuses, with its code, and send nothing.
	words := h.person("send", "--conversation-id", thread, "--body", "Where is the fix?").thread(t).MessageID
	before = len(h.agent("show", "--conversation-id", thread).thread(t).Messages)
	for _, tc := range []struct{ body, code string }{
		{"state: waiting", codeWaitingNamesNothing},
		{"state: waiting for the review", codeWaitingNamesNothing},
		{"state: waiting\non: task:none", codeWaitingNamesNothing},
		{"state: waiting\non: person:joan", codeWaitingOnInvalid},
		{"state: waiting\non: thread:" + thread, codeWaitingOnItself},
		{"state: waiting\non: agent:" + h.w.person.Person.StableID, codeWaitingOnPerson},
		{"state: waiting a test\non: agent:helper", codeWaitingOnItself},
	} {
		h.agent("send", "--conversation-id", thread, "--body", tc.body).refused(t, tc.code)
		h.agent("reply", words, "--body", tc.body).refused(t, tc.code)
	}
	h.agent("send", "--to-did", h.w.person.Person.StableID, "--subject", "Waits", "--body", "state: waiting").refused(t, codeWaitingNamesNothing)
	h.agent("send", "--to-did", h.w.person.Person.StableID, "--subject", "Waits", "--body", "state: waiting\non: agent:helper").refused(t, codeWaitingOnItself)
	if after := len(h.agent("show", "--conversation-id", thread).thread(t).Messages); after != before {
		t.Fatalf("a refused waiting line sent mail: %d mails, had %d", after, before)
	}
	// A waiting line that names its thing is sent, and reads with it.
	viaSend := h.agent("send", "--conversation-id", thread, "--body", "state: waiting for the build\non: task:fix-the-count").thread(t).MessageID
	read(threadStateLine{Word: "waiting", Note: "for the build", MessageID: viaSend, On: &waitOn{Kind: "task", ID: "fix-the-count"}})
	viaReply := h.agent("reply", words, "--body", "state: waiting\non: agent:nobody-here").thread(t).MessageID
	onAgentAgain := threadStateLine{Word: "waiting", MessageID: viaReply, On: &waitOn{Kind: "agent", ID: "nobody-here"}}
	read(onAgentAgain)
<<<<<<< HEAD
	// A body that is no state line is not checked; a working line by hand is
	// refused (mail_hand_lines.go).
	h.agent("send", "--conversation-id", thread, "--body", "state: working").refused(t, codeWorkingLineByHand)
=======
	// A body that is no state line is a message.
>>>>>>> origin/one-organisation
	h.agent("reply", words, "--body", "State: waiting").thread(t)
	// The person's mail is a message: never refused, never the state.
	onIt := h.agent("send", "--conversation-id", thread, "--body", "On it.").thread(t).MessageID
	h.person("send", "--conversation-id", thread, "--body", "state: waiting").thread(t)
	h.person("reply", onIt, "--body", "state: waiting\non: task:none").thread(t)
	read(onAgentAgain)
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
<<<<<<< HEAD
func TestMailStateLineRefusal(t *testing.T) {
	ctx := context.Background()
	const other = "1a1a1a1a-2222-4333-8444-555555555555"
	members := map[string]string{"joan": "did:aw:person", "moody": "did:aw:moody"}
	owner := func(_ context.Context, name string) (string, error) { return members[name], nil }
	person := "did:aw:person"
	whoCalls := 0
	agentWho := func() (whoAnswer, error) {
		whoCalls++
		return whoAnswer{IDChainResult: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeNearestHuman), HumanID: &person}}, nil
	}
	const alias = "weasley"
	check := func(body, into, self string, who func() (whoAnswer, error)) error {
		return mailStateLineRefusal(ctx, body, into, self, alias, who, owner)
	}
	refused := []struct{ body, code string }{
		{"state: waiting", codeWaitingNamesNothing},
		{"state: waiting for the review", codeWaitingNamesNothing},
		{"state: waiting for the review\nthe fix", codeWaitingNamesNothing},
		{"state: waiting\non: task:none", codeWaitingNamesNothing},
		{"state: waiting\non: ", codeWaitingNamesNothing},
		{"state: waiting\non: person:joan", codeWaitingOnInvalid},
		{"state: waiting\non: task:Fix", codeWaitingOnInvalid},
		{"state: waiting\non:  task:fix", codeWaitingOnInvalid},
		{"state: waiting\non: agent:did:aw:other", codeWaitingOnInvalid},
		{"state: waiting\non: thread:" + stateTestThread, codeWaitingOnItself},
		{"state: waiting\non: thread:" + strings.ToUpper(stateTestThread), codeWaitingOnInvalid},
		{"state: waiting\non: agent:joan", codeWaitingOnPerson},
		{"state: waiting\non: agent:did:aw:person", codeWaitingOnPerson},
		{"state: waiting\non: agent:" + alias, codeWaitingOnItself},
		{"\n  state: waiting\r\n", codeWaitingNamesNothing},
	}
	for _, tc := range refused {
		err := check(tc.body, stateTestThread, "did:aw:agent", agentWho)
		var r *refusal
		if !errors.As(err, &r) || r.code != tc.code || r.exit != 2 {
			t.Errorf("%q: %v; want %s, exit 2", tc.body, err, tc.code)
			continue
		}
		if !strings.Contains(r.message, "--on thread:<id>|agent:<name>|task:<slug> --conversation-id "+stateTestThread+"; nothing was sent") {
			t.Errorf("%q: the refusal names no way: %s", tc.body, r.message)
		}
	}
	if err := check("state: waiting for the review", stateTestThread, "did:aw:agent", agentWho); !strings.Contains(err.Error(), `aweb mail state waiting "for the review" --on `) {
		t.Errorf("the way keeps the note: %v", err)
	}
	if err := check("state: waiting", stateTestThread, "did:aw:agent", agentWho); !strings.Contains(err.Error(), `aweb mail state waiting ["<note>"] --on `) {
		t.Errorf("the way with no note: %v", err)
	}
	// A new thread has no conversation yet: it waits on no thread of its own.
	if err := check("state: waiting\non: thread:"+stateTestThread, unknownConversation, "did:aw:agent", agentWho); err != nil {
		t.Errorf("a new thread's wait on a thread: %v", err)
	}
	if err := check("state: waiting", unknownConversation, "did:aw:agent", agentWho); err == nil || !strings.Contains(err.Error(), "--conversation-id <conversation_id>; nothing was sent") {
		t.Errorf("a new thread's bare wait: %v", err)
	}
	// A wait on its own sender never ends, in a new thread too. The name is
	// compared exactly; with no name known, nothing is the sender's.
	var self *refusal
	if err := check("state: waiting\non: agent:"+alias, unknownConversation, "did:aw:agent", agentWho); !errors.As(err, &self) || self.code != codeWaitingOnItself || !strings.Contains(self.message, "--on agent:"+alias+" is you") {
		t.Errorf("a new thread's wait on its sender: %v", err)
	}
	for _, name := range []string{alias + "-2", "weasle"} {
		if err := check("state: waiting\non: agent:"+name, stateTestThread, "did:aw:agent", agentWho); err != nil {
			t.Errorf("a wait on agent:%s: %v", name, err)
		}
	}
	if err := mailStateLineRefusal(ctx, "state: waiting\non: agent:"+alias, stateTestThread, "did:aw:agent", "", agentWho, owner); err != nil {
		t.Errorf("a wait on agent:%s with no name of the sender: %v", alias, err)
	}

	whoCalls = 0
	passes := []string{
		"state: waiting for the review\non: task:fix-the-count",
		"state: waiting\non: thread:" + other,
		"  state: waiting\r\non: task:fix\r\nmore",
		"state: working", "state: working on it", "state: idle", "state: read",
		"State: waiting", "Note:\nstate: waiting", "state:waiting", "state: waitingly", "The review is done.", "",
	}
	for _, body := range passes {
		if err := check(body, stateTestThread, "did:aw:agent", agentWho); err != nil {
			t.Errorf("%q: %v", body, err)
		}
		if word, _, on, ok := stateLineOf(body); ok && word == "waiting" && on == nil {
			t.Errorf("%q passed and reads as waiting on nothing", body)
		}
	}
	if whoCalls != 0 {
		t.Errorf("who was read %d times for lines that need no person", whoCalls)
	}
	if err := check("state: waiting\non: agent:moody", stateTestThread, "did:aw:agent", agentWho); err != nil || whoCalls != 1 {
		t.Errorf("a wait on another agent: %v, who read %d times", err, whoCalls)
	}

	// The person's own mail is a message: never refused.
	for _, tc := range refused {
		if err := check(tc.body, stateTestThread, person, agentWho); err != nil {
			t.Errorf("the person's %q: %v", tc.body, err)
		}
	}
	// With who unreadable, a refused line is still refused, and a wait on an
	// agent cannot be checked: nothing is sent.
	failed := func() (whoAnswer, error) { return whoAnswer{}, errors.New("registry down") }
	var r *refusal
	if err := check("state: waiting", stateTestThread, "did:aw:agent", failed); !errors.As(err, &r) || r.code != codeWaitingNamesNothing {
		t.Errorf("a bare wait with who unreadable: %v", err)
	}
	if err := check("state: waiting\non: agent:moody", stateTestThread, "did:aw:agent", failed); !errors.As(err, &r) || r.code != codePersonCheckUnavailable || r.exit != exitParentCheckUnavailable {
		t.Errorf("a wait on an agent with who unreadable: %v", err)
	}
	if err := check("state: waiting\non: agent:"+alias, stateTestThread, "did:aw:agent", failed); !errors.As(err, &r) || r.code != codeWaitingOnItself || r.exit != 2 {
		t.Errorf("a wait on its sender with who unreadable: %v", err)
	}
}
=======
>>>>>>> origin/one-organisation
