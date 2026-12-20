package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const stateTestThread = "0f0f0f0f-1111-4222-8333-444444444444"

// The wire of a state line ("Three quiet lines, v1", "A thread's state"):
// one of four words after the key, the rest of the first line the note.
func TestStateLineOf(t *testing.T) {
	long := strings.Repeat("é", 130)
	for _, tc := range []struct {
		body, word, note string
		ok               bool
	}{
		{"state: waiting for the review", "waiting", "for the review", true},
		{"  state: idle", "idle", "", true},
		{"state: idle  ", "idle", "", true},
		{"state: working", "working", "", true},
		{"state: read", "read", "", true},
		{"state: waiting\tfor the build", "waiting", "for the build", true},
		{"state: waiting for the review\r\nand more", "waiting", "for the review", true},
		{"state: waiting for the review\nand more", "waiting", "for the review", true},
		{"state: waiting " + long, "waiting", strings.Repeat("é", 120), true},
		{"state: busy", "", "", false},
		{"state: Waiting for it", "", "", false},
		{"state: waitingfor it", "", "", false},
		{"state:", "", "", false},
		{"state: ", "", "", false},
		{"thinking: state: idle", "", "", false},
		{"I am idle", "", "", false},
	} {
		word, note, ok := stateLineOf(tc.body)
		if word != tc.word || note != tc.note || ok != tc.ok {
			t.Errorf("stateLineOf(%q) = %q, %q, %v; want %q, %q, %v", tc.body, word, note, ok, tc.word, tc.note, tc.ok)
		}
	}
}

// The body that `mail state` sends, and what it refuses with exit 2.
func TestStateLineBody(t *testing.T) {
	for _, tc := range []struct {
		args []string
		body string
	}{
		{[]string{"waiting", "for the review"}, "state: waiting for the review"},
		{[]string{"waiting", "  for the review  "}, "state: waiting for the review"},
		{[]string{"waiting", strings.Repeat("é", 120)}, "state: waiting " + strings.Repeat("é", 120)},
		{[]string{"idle"}, "state: idle"},
	} {
		body, err := stateLineBody(tc.args)
		if err != nil || body != tc.body {
			t.Errorf("stateLineBody(%q) = %q, %v; want %q", tc.args, body, err, tc.body)
		}
	}
	for _, args := range [][]string{
		{},
		{"working"},
		{"read"},
		{"busy"},
		{"Waiting", "for it"},
		{"waiting"},
		{"waiting", ""},
		{"waiting", "   "},
		{"waiting", "for", "the", "review"},
		{"waiting", "two\nlines"},
		{"waiting", "two\rlines"},
		{"waiting", "a line\u2028separator"},
		{"waiting", "a \x1b[31mcolour"},
		{"waiting", strings.Repeat("é", 121)},
		{"waiting", "bad \xff byte"},
		{"idle", "for nothing"},
	} {
		body, err := stateLineBody(args)
		var r *refusal
		if !errors.As(err, &r) || r.exit != 2 || body != "" {
			t.Errorf("stateLineBody(%q) = %q, %v; want a refusal with exit 2", args, body, err)
		}
	}
}

// The command refuses before it reads a home or the network.
func TestMailStateRefusesBeforeAnyRead(t *testing.T) {
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	for _, args := range [][]string{
		{"working", "--conversation-id", stateTestThread},
		{"read", "--conversation-id", stateTestThread},
		{"waiting", "--conversation-id", stateTestThread},
		{"idle", "a note", "--conversation-id", stateTestThread},
		{"waiting", strings.Repeat("x", 121), "--conversation-id", stateTestThread},
		{"idle"},
		{"waiting", "for the review"},
		{"idle", "--conversation-id", "not-a-thread"},
		{"idle", "--conversation-id", "  "},
	} {
		var stdout, stderr bytes.Buffer
		exit := runCLI(append(append([]string{"mail", "state"}, args...), "--json"), &stdout, &stderr)
		if exit != 2 || !strings.Contains(stdout.String(), `"code":"error"`) {
			t.Errorf("mail state %q: exit %d, %s %s; want exit 2 and an error envelope", args, exit, stdout.String(), stderr.String())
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
	state := threadStateOfForPerson("thread", rows, binding, personID)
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
		{"waiting", []awid.InboxMessage{first, waiting}, `{"word":"waiting","note":"for the review","message_id":"m1"}`},
		{"waiting, then idle", []awid.InboxMessage{first, waiting, idle}, `{"word":"idle","message_id":"m2"}`},
		{"idle, then waiting", []awid.InboxMessage{first, idle, plainMailOf("m3", agent, person, "state: waiting for the build")}, `{"word":"waiting","note":"for the build","message_id":"m3"}`},
		{"working and read are no state", []awid.InboxMessage{first, waiting,
			plainMailOf("m3", agent, person, "state: working"),
			plainMailOf("m4", agent, person, "state: read")}, `{"word":"waiting","note":"for the review","message_id":"m1"}`},
		{"working alone", []awid.InboxMessage{first, plainMailOf("m3", agent, person, "state: working")}, ""},
		{"an unknown word", []awid.InboxMessage{first, waiting, plainMailOf("m3", agent, person, "state: done")}, `{"word":"waiting","note":"for the review","message_id":"m1"}`},
		{"the person's line", []awid.InboxMessage{first, waiting, plainMailOf("m3", person, agent, "state: idle")}, `{"word":"waiting","note":"for the review","message_id":"m1"}`},
		{"a third identity's line", []awid.InboxMessage{first, waiting, plainMailOf("m3", other, person, "state: idle")}, `{"word":"waiting","note":"for the review","message_id":"m1"}`},
		{"a line to a third identity", []awid.InboxMessage{first, waiting, plainMailOf("m3", agent, other, "state: idle")}, `{"word":"waiting","note":"for the review","message_id":"m1"}`},
		{"another conversation's line", []awid.InboxMessage{first, waiting, parentMailIn("elsewhere", "m3", agent, person, "state: idle")}, `{"word":"waiting","note":"for the review","message_id":"m1"}`},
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

// A line that cannot be verified is not counted: the newest verified line
// holds.
func TestThreadStateLineNeedsItsSignature(t *testing.T) {
	person, agent, _, binding := stateWorld()
	first := plainMailOf("m0", person, agent, "Can you fix the count?")
	waiting := plainMailOf("m1", agent, person, "state: waiting for the review")
	want := `{"word":"waiting","note":"for the review","message_id":"m1"}`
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
	if got := stateField(t, foldState(rows, binding, "", agent)); got != `{"word":"waiting","note":"for the review","message_id":"m1"}` {
		t.Fatalf("the agent's own line: the field is %s", got)
	}
	if got := stateField(t, foldState(rows, binding, "", person)); got != "" {
		t.Fatalf("another's line with no person known: the field is %s; want none", got)
	}
	// With no pair known either, the reader's own line still counts.
	if got := stateField(t, foldState(rows, [2]string{}, "", agent)); got != `{"word":"waiting","note":"for the review","message_id":"m1"}` {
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
// as the thread's state, in every output of the thread state. The person's
// words that look like a state line are no state.
func TestMailStateOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	thread := h.agent("send", "--to-did", h.w.person.Person.StableID, "--subject", "State", "--body", "The fix is in review.").thread(t).ConversationID

	sent := h.agent("state", "waiting", "for the review", "--conversation-id", thread)
	if keys := sent.answer(t, "message_id", "conversation_id"); keys["conversation_id"] != thread || keys["message_id"] == "" {
		t.Fatalf("mail state answered %s", sent.stdout)
	}
	waiting := threadStateLine{Word: "waiting", Note: "for the review", MessageID: sent.answer(t, "message_id", "conversation_id")["message_id"].(string)}
	read := func(want threadStateLine) {
		t.Helper()
		for side, run := range map[string]func(...string) commandRun{"agent": h.agent, "person": h.person} {
			if got := run("show", "--conversation-id", thread).thread(t).Thread.State; got == nil || *got != want {
				t.Fatalf("the %s's show: state %+v; want %+v", side, got, want)
			}
			if got := threadItem(t, run("threads", "--state"), thread).Thread.State; got == nil || *got != want {
				t.Fatalf("the %s's threads --state: state %+v; want %+v", side, got, want)
			}
		}
	}
	read(waiting)
	if text := h.agentText("show", "--conversation-id", thread).ok(t); !strings.Contains(text, "State: waiting for the review") {
		t.Fatalf("the agent's show text names no state:\n%s", text)
	}

	// The person's words are a message, never the thread's state.
	h.person("send", "--conversation-id", thread, "--body", "state: idle").thread(t)
	read(waiting)

	idle := h.agent("state", "idle", "--conversation-id", thread)
	read(threadStateLine{Word: "idle", MessageID: idle.answer(t, "message_id", "conversation_id")["message_id"].(string)})

	// working and read are the bridge's, and a refused line sends nothing.
	before := len(h.agent("show", "--conversation-id", thread).thread(t).Messages)
	h.agent("state", "working", "--conversation-id", thread).refused(t, "error")
	h.agent("state", "waiting", "--conversation-id", thread).refused(t, "error")
	if after := len(h.agent("show", "--conversation-id", thread).thread(t).Messages); after != before {
		t.Fatalf("a refused state line sent mail: %d mails, had %d", after, before)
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
	const wantWaiting = `{"word":"waiting","note":"for the review","message_id":"m1"}`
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
	if got, check := stateField(t, state), stateCheckField(t, state); got != `{"word":"waiting","note":"for the build","message_id":"m3"}` || check != "" {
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
