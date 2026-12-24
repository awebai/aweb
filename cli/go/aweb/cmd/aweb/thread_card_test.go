//go:build unix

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

func ptr[T any](v T) *T { return &v }

// The one rule: each debt alone, none, and what a Task that was not read says.
func TestOwedIn(t *testing.T) {
	task := func(read, state string) *cardTask {
		found := &cardTask{Item: "task-1", Read: read}
		if state != "" {
			found.Name, found.State = ptr("Fix the count"), &state
		}
		return found
	}
	points := []string{"One", "Two"}
	owedPoints := []owedThing{{Kind: owedPoint, Name: "One"}, {Kind: owedPoint, Name: "Two"}}
	for name, c := range map[string]struct {
		card threadCard
		want []owedThing
	}{
		"nothing":                              {},
		"an open question":                     {threadCard{Question: &cardQuestion{MessageID: "m1"}}, []owedThing{{Kind: owedQuestion, ID: "m1"}}},
		"a Task in progress":                   {threadCard{Task: task(taskRead, "in_progress")}, []owedThing{{Kind: owedTask, ID: "task-1", Name: "Fix the count"}}},
		"a Task in progress, and points":       {threadCard{Task: task(taskRead, "in_progress"), OpenPoints: points}, []owedThing{{Kind: owedTask, ID: "task-1", Name: "Fix the count"}}},
		"a Task to do, and points":             {threadCard{Task: task(taskRead, "todo"), OpenPoints: points}, nil},
		"a Task that waits":                    {threadCard{Task: task(taskRead, "waiting")}, nil},
		"a Task that is done":                  {threadCard{Task: task(taskRead, "done"), OpenPoints: points}, nil},
		"a Task that was dropped":              {threadCard{Task: task(taskRead, "dropped")}, nil},
		"open points, and no Task":             {threadCard{OpenPoints: points}, owedPoints},
		"open points, and no Task reader":      {threadCard{Task: task(taskNoReader, ""), OpenPoints: points}, owedPoints},
		"open points, and no such item":        {threadCard{Task: task(taskNotFound, ""), OpenPoints: points}, owedPoints},
		"a Task whose read failed, and points": {threadCard{Task: task(taskReadFails, ""), OpenPoints: points}, nil},
		"agents": {threadCard{Agents: []cardAgent{{"a", ptr("working"), ptr(true)}, {"b", ptr("idle"), ptr(true)}, {"c", ptr("stopped"), ptr(false)}, {"d", nil, nil}}},
			[]owedThing{{Kind: owedAgent, ID: "a"}, {Kind: owedAgent, ID: "b"}}},
		"threads under it": {threadCard{Threads: []cardThread{{"t1", "The review", false}, {"t2", "The plan", true}}},
			[]owedThing{{Kind: owedThread, ID: "t1", Name: "The review"}}},
	} {
		if got := owedIn(c.card); got == nil || len(got) != len(c.want) || (len(got) > 0 && !reflect.DeepEqual(got, c.want)) {
			t.Errorf("%s: owed %+v; want %+v, and never null", name, got, c.want)
		}
	}
}

// The agents that were started for the thread, but the reader itself; one
// whose start is on its way is said apart, and does not count as stopped.
func TestCardAgentsIn(t *testing.T) {
	row := func(name, state, thread string, starting bool) statusRow {
		r := statusRow{Instance: name, LiveState: state, SpawnInProgress: starting}
		if thread != "" {
			r.ForThread = &struct {
				ConversationID string `json:"conversationId"`
			}{thread}
		}
		return r
	}
	agents, untold := cardAgentsIn([]statusRow{row("dev", "working", "t", false), row("me", "working", "t", false), row("old", "failed", "t", false),
		row("new", "stopped", "t", true), row("other", "idle", "u", false), row("none", "idle", "", false)}, "t", "me")
	want := []cardAgent{{"dev", ptr("working"), ptr(true)}, {"old", ptr("failed"), ptr(false)}, {"new", nil, nil}}
	if !reflect.DeepEqual(agents, want) || !reflect.DeepEqual(untold, []untoldThing{{owedAgent, "whether new runs is not known now"}}) {
		t.Fatalf("agents %+v, cannot tell %+v; want %+v", agents, untold, want)
	}
}

func TestThreadTitle(t *testing.T) {
	person, agent, _, binding := stateWorld()
	first := plainMailOf("m0", person, agent, "Can you fix the count?")
	first.Subject = " The count "
	for _, c := range []struct {
		name, want string
		rows       []awid.InboxMessage
	}{
		{"no mail", "", nil},
		{"the first mail's subject", "The count", []awid.InboxMessage{first}},
		{"the agent's newest title line", "Fix the count", []awid.InboxMessage{first, plainMailOf("m1", agent, person, "title: Count"), plainMailOf("m2", agent, person, "title: Fix the count\nmore")}},
		{"the person's rename", "My count", []awid.InboxMessage{first, plainMailOf("m1", agent, person, "title: Count"), plainMailOf("m2", person, agent, "title: My count")}},
		{"a message of the person that starts as one", "The count", []awid.InboxMessage{first, plainMailOf("m1", person, agent, "title: My count\nand more")}},
		{"an empty line", "The count", []awid.InboxMessage{first, plainMailOf("m1", agent, person, "title:  ")}},
		{"a long line", strings.Repeat("x", 60), []awid.InboxMessage{first, plainMailOf("m1", agent, person, "title: "+strings.Repeat("x", 61))}},
	} {
		if got := threadTitle(c.rows, threadLines(person.stableID, binding, agent)); got != c.want {
			t.Errorf("%s: %q; want %q", c.name, got, c.want)
		}
	}
}

// The Task of the card: read through the organisation's reader, and each way
// in which it was not read. A read that failed is never a state.
func TestReadCardTask(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	record := &agentRecord{}
	record.Workspace.Deployment = o.folder
	read := func(record *agentRecord, err error) (cardTask, []untoldThing) {
		t.Helper()
		task, untold := readCardTask(t.Context(), record, err, "task-1")
		return *task, untold
	}
	if task, untold := read(record, nil); !reflect.DeepEqual(task, cardTask{Item: "task-1", Read: taskNoReader}) || untold != nil {
		t.Errorf("no reader: %+v, %+v", task, untold)
	}
	const noFolder = "no record beside this identity names an organization's folder"
	for name, record := range map[string]*agentRecord{"no record": nil, "a record with no folder": {}} {
		if task, untold := read(record, nil); !reflect.DeepEqual(task, cardTask{Item: "task-1", Read: taskReadFails}) || !reflect.DeepEqual(untold, []untoldThing{{owedTask, noFolder}}) {
			t.Errorf("%s: %+v, %+v", name, task, untold)
		}
		if agents, untold := readCardAgents(t.Context(), record, nil, "t"); len(agents) != 0 || !reflect.DeepEqual(untold, []untoldThing{{owedAgent, noFolder}}) {
			t.Errorf("%s: agents %+v, %+v", name, agents, untold)
		}
	}
	if task, untold := read(nil, errors.New("no record")); task.Read != taskReadFails || !reflect.DeepEqual(untold, []untoldThing{{owedTask, "no record"}}) {
		t.Errorf("a record that cannot be read: %+v, %+v", task, untold)
	}
	o.nameTaskReader(t, taskReaderScript(t, `echo '{"kind":"task","name":"Fix the count","state":"in_progress","waitsForPerson":false,"reason":null}'`))
	if task, untold := read(record, nil); !reflect.DeepEqual(task, cardTask{Item: "task-1", Read: taskRead, Name: ptr("Fix the count"), State: ptr("in_progress")}) || untold != nil {
		t.Errorf("the item: %+v, %+v", task, untold)
	}
	o.nameTaskReader(t, taskReaderScript(t, "exit 44\n"))
	if task, untold := read(record, nil); !reflect.DeepEqual(task, cardTask{Item: "task-1", Read: taskNotFound}) || untold != nil {
		t.Errorf("no such item: %+v, %+v", task, untold)
	}
	o.nameTaskReader(t, taskReaderScript(t, "exit 1\n"))
	if task, untold := read(record, nil); !reflect.DeepEqual(task, cardTask{Item: "task-1", Read: taskReadFails}) || len(untold) != 1 || untold[0].Kind != owedTask {
		t.Errorf("a reader that fails: %+v, %+v", task, untold)
	}
}

// The card names the agent's newest dropped or moved line, and says whether
// the person wrote after it.
func TestMatterOfNamesItsEscape(t *testing.T) {
	person, agent, _, _ := stateWorld()
	const other = "11111111-2222-3333-4444-555555555555"
	dropped, moved := plainMailOf("d", agent, person, "dropped: Not needed"), plainMailOf("v", agent, person, "moved: "+other)
	for _, c := range []struct {
		name string
		rows []awid.InboxMessage
		want *threadEscape
	}{
		{"none", nil, nil},
		{"dropped", []awid.InboxMessage{dropped}, &threadEscape{"dropped", "Not needed", "d", true}},
		{"the newest", []awid.InboxMessage{dropped, moved}, &threadEscape{"moved", other, "v", true}},
		{"the person wrote after it", []awid.InboxMessage{dropped, plainMailOf("p", person, agent, "I still want it.")}, &threadEscape{"dropped", "Not needed", "d", false}},
		{"moved to itself", []awid.InboxMessage{plainMailOf("v", agent, person, "moved: thread")}, nil},
	} {
		matter := matterOfRows(resolveRows(person, agent, c.rows...))
		if !reflect.DeepEqual(matter.escape, c.want) || matter.escaped != (c.want != nil && c.want.Holds) || len(matter.openPoints()) != 2 {
			t.Errorf("%s: %+v, escaped %t; want %+v, and the points still open", c.name, matter.escape, matter.escaped, c.want)
		}
	}
}

func TestFormatThreadCard(t *testing.T) {
	card := threadCard{ConversationID: "c1", Title: "Fix\x1b the count", ParentConversationID: ptr("c0"),
		Task:     &cardTask{Item: "task-1", Read: taskRead, Name: ptr("The count"), State: ptr("in_progress")},
		Question: &cardQuestion{MessageID: "m1"},
		Agents:   []cardAgent{{"dev", ptr("working"), ptr(true)}, {"new", nil, nil}},
		Threads:  []cardThread{{"c2", "The review", false}, {"c3", "The plan", true}},

		DroppedOrMoved: &threadEscape{"dropped", "Not needed", "d1", false}}
	card.Owed = owedIn(card)
	card.CannotTell = []untoldThing{{owedAgent, "whether new runs is not known now"}}
	want := `Fix\x1b the count
  Conversation ID: c1
  Parent: c0
  Task: task-1, in_progress: The count
  Agent started for it: dev (working)
  Agent started for it: new (state not known)
  Thread under it: The review (c2, open)
  Thread under it: The plan (c3, resolved)
  Its agent said dropped: Not needed (message d1; the person wrote after it)
Owed now:
  - an answer to the open question m1
  - the Task task-1, which is in progress
  - the work of dev, which runs
  - the open thread under it, The review (c2)
Cannot tell now:
  - agent: whether new runs is not known now
`
	if got := formatThreadCard(card); got != want {
		t.Errorf("the card:\n%s\nwant:\n%s", got, want)
	}
	none := formatThreadCard(threadCard{ConversationID: "c1", Resolved: true})
	if want := "(untitled)\n  Conversation ID: c1\n  This thread is resolved.\nNothing is owed now.\n"; none != want {
		t.Errorf("an empty card:\n%s\nwant:\n%s", none, want)
	}
	if said := formatThreadCard(threadCard{ConversationID: "c1", CannotTell: []untoldThing{{owedTask, "no"}}}); strings.Contains(said, "Nothing is owed") {
		t.Errorf("a card that cannot tell says that nothing is owed:\n%s", said)
	}
}

func TestThreadCardNeedsAThread(t *testing.T) {
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	var stdout, stderr bytes.Buffer
	if exit := runCLI([]string{"thread", "card", "--json"}, &stdout, &stderr); exit != 2 || !strings.Contains(stdout.String(), "--conversation-id") {
		t.Fatalf("exit %d, %s %s; want exit 2, naming --conversation-id", exit, stdout.String(), stderr.String())
	}
}

// On the real service: the card of a thread with the person, from its Task
// and a child to nothing owed. It sends nothing and marks nothing read.
func TestThreadCardOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	person := h.w.person.Person.StableID
	seat, lead := h.newSeat("lead")
	o := newCoordinatorsOrg(t, "")
	record := leadRecord()
	record["instance"], record["topLevelThreads"] = "lead", true
	record["workspace"] = map[string]any{"deployment": o.folder}
	writeAgentRecord(t, seat.Root, record)
	o.nameTaskReader(t, taskReaderScript(t, `echo '{"kind":"task","name":"The count","state":"in_progress","waitsForPerson":false,"reason":null}'`))

	earlier := lead("send", "--to-did", person, "--subject", "The app's part", "--body", "It waits.").thread(t).ConversationID
	thread := lead("send", "--to-did", person, "--subject", "Fix the count", "--task", "task-1", "--body", "I start.").thread(t).ConversationID
	child := lead("send", "--to-did", person, "--subject", "The review", "--parent", thread, "--body", "It starts.").thread(t).ConversationID
	// A parent line alone does not move an older thread's last mail.
	lead("send", "--conversation-id", earlier, "--parent", thread).thread(t)
	question := lead("ask", "--conversation-id", thread, "--choice", "Yes", "--body", "Go?").thread(t).MessageID
	h.person("send", "--conversation-id", thread, "--body", "Good.").thread(t)
	tied := func(name, state string) map[string]any {
		r := row(name, state)
		r["forThread"] = map[string]any{"conversationId": thread}
		return r
	}
	o.answer(t, "rows", []any{tied("dev", "working"), tied("lead", "working"), tied("old", "stopped")})

	card := func(conversation string) threadCard {
		t.Helper()
		run := runCommandLine(t, h.w.op.stack.TXTResolver(), seat.Root, "thread", "card", "--conversation-id", conversation)
		var card threadCard
		if err := json.Unmarshal(run.stdout, &card); err != nil || run.exit != 0 {
			t.Fatalf("the card: exit %d, %v: %s %s", run.exit, err, run.stdout, run.stderr)
		}
		return card
	}
	mails := len(lead("show", "--conversation-id", thread).thread(t).Messages)
	got := card(thread)
	want := threadCard{ConversationID: thread, Title: "Fix the count",
		Task:     &cardTask{Item: "task-1", Read: taskRead, Name: ptr("The count"), State: ptr("in_progress")},
		Question: &cardQuestion{MessageID: question, Text: ptr("Go?"), Choices: []string{"Yes"}},
		Agents:   []cardAgent{{"dev", ptr("working"), ptr(true)}, {"old", ptr("stopped"), ptr(false)}},
		Threads:  []cardThread{{child, "The review", false}, {earlier, "The app's part", false}}, OpenPoints: []string{}, CannotTell: []untoldThing{},
		Owed: []owedThing{{owedQuestion, question, ""}, {owedTask, "task-1", "The count"}, {owedAgent, "dev", ""}, {owedThread, child, "The review"}, {owedThread, earlier, "The app's part"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the card:\n%+v\nwant:\n%+v", got, want)
	}
	after := lead("show", "--conversation-id", thread).thread(t).Messages
	if last := after[len(after)-1]; len(after) != mails || last.Body != "Good." || last.ReadAt != nil {
		t.Fatalf("the card changed the thread: %d mails, before %d; the person's mail: %+v", len(after), mails, last)
	}
	if got := card(child); got.ParentConversationID == nil || *got.ParentConversationID != thread || len(got.Owed) != 0 {
		t.Fatalf("the child's card: %+v; want its parent %s, and nothing owed", got, thread)
	}

	lead("withdraw", question).thread(t)
	lead("resolve", child).thread(t)
	lead("resolve", earlier).thread(t)
	o.nameTaskReader(t, taskReaderScript(t, `echo '{"kind":"task","name":"The count","state":"done"}'`))
	o.answer(t, "rows", []any{tied("dev", "stopped")})
	if got := card(thread); len(got.Owed) != 0 || len(got.CannotTell) != 0 || got.Resolved || !reflect.DeepEqual(got.Threads, []cardThread{{earlier, "The app's part", true}, {child, "The review", true}}) {
		t.Fatalf("the card when all is done: %+v; want nothing owed, and the thread still open today", got)
	}
}
