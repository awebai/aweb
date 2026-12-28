//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func ptr[T any](v T) *T { return &v }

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
	read := func() cardTask {
		t.Helper()
		return readCardTask(t.Context(), func() (*orgDefinition, error) { return organisationOf(t.Context(), o.folder) }, "task-1")
	}
	is := func(name string, got, want cardTask) {
		t.Helper()
		if want.Item = "task-1"; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v; want %+v", name, got, want)
		}
	}
	is("no reader", read(), cardTask{Read: taskNoReader})
	is("no organisation's file", readCardTask(t.Context(), func() (*orgDefinition, error) { return nil, nil }, "task-1"), cardTask{Read: taskNoReader})
	is("an organisation that cannot be read", readCardTask(t.Context(), func() (*orgDefinition, error) { return nil, errors.New("no\nrecord") }, "task-1"), cardTask{Read: taskReadFails, why: "no record"})
	o.nameTaskReader(t, taskReaderScript(t, `echo '{"kind":"task","name":"Fix the count","state":"in_progress","waitsForPerson":false,"reason":null,"steps":[{"name":"Find it","state":"done"},{"name":" Mend it ","state":"in_progress"},{"name":"Test it","state":"in_progress"}]}'`))
	is("the item", read(), cardTask{Read: taskRead, Name: ptr("Fix the count"), State: ptr("in_progress"), Step: ptr("Mend it")})
	long := strings.Repeat("é", 300)
	o.nameTaskReader(t, taskReaderScript(t, `echo '{"kind":"task","name":"`+long+`","state":"in_progress","reason":"`+long+`","steps":[{"name":"`+long+`","state":"in_progress"}]}'`))
	name, step := long[:2*(nameMax-1)]+"…", long[:2*(stepNameMax-1)]+"…"
	is("long names", read(), cardTask{Read: taskRead, Name: &name, State: ptr("in_progress"), Step: &step, Reason: &name})
	o.nameTaskReader(t, taskReaderScript(t, "exit 44\n"))
	is("no such item", read(), cardTask{Read: taskNotFound})
	o.nameTaskReader(t, taskReaderScript(t, "exit 1\n"))
	if task := read(); task.Read != taskReadFails || task.why == "" || task.State != nil {
		t.Errorf("a reader that fails: %+v", task)
	}
}

// The reads of a card without its thread: an agent with no record, or one that
// names no organisation, has neither a Task nor agents that can be told.
func TestCardReadsWithNoOrganisation(t *testing.T) {
	const why = "no record beside this identity names an organization's folder"
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	raw, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	reads := startCardReads(t.Context(), messaging{Client: &aweb.Client{Client: raw}, personCache: &personIDCache{done: true}})
	if _, err := reads.organisation(); err == nil || err.Error() != why {
		t.Errorf("the organisation: %v", err)
	}
	if _, err := reads.agents(); err == nil || err.Error() != why {
		t.Errorf("the agents: %v", err)
	}
}

// A read past the time limit gives nothing and holds nobody; what is ready by
// then is taken.
func TestStarted(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	hold := make(chan struct{})
	defer close(hold)
	ready := started(ctx, func() (string, error) { return "ready", nil })
	late := started(ctx, func() (string, error) { <-hold; return "late", nil })
	if got, err := late(); got != "" || untoldWhy(err) != "it was not read in time" {
		t.Errorf("a late read: %q, %v", got, err)
	}
	if got, err := ready(); got != "ready" || err != nil {
		t.Errorf("a read that was ready: %q, %v", got, err)
	}
}

func TestFormatThreadCard(t *testing.T) {
	card := threadCard{ConversationID: "c1", Title: "Fix\x1b the count", ParentConversationID: ptr("c0"),
		Task:     &cardTask{Item: "task-1", Read: taskRead, Name: ptr("The count"), State: ptr("in_progress"), Step: ptr("Mend it")},
		Question: &cardQuestion{MessageID: "m1"},
		Agents:   []cardAgent{{"dev", ptr("working"), ptr(true)}, {"new", nil, nil}},
		Threads:  []cardThread{{"c2", "The review", ptr(true), true}, {"c3", "The plan", ptr(false), false}, {"c4", "The app", nil, false}},

		DroppedOrMoved: &threadEscape{"dropped", "Not needed", "d1", false},
		Owed:           []owedThing{{Kind: owedQuestion, ID: "m1"}, {Kind: owedMessage, ID: "m2"}, {owedTask, "task-1", "The count"}, {Kind: owedPoint, Name: "One"}, {Kind: owedAgent, ID: "dev"}, {owedThread, "c2", "The review"}}}
	card.CannotTell = []untoldThing{{owedAgent, "whether new runs is not known now"}}
	want := `Fix\x1b the count
  Conversation ID: c1
  Parent: c0
  Task: task-1, in_progress: The count. Now: Mend it
  Agent started for it: dev (working)
  Agent started for it: new (state not known)
  Thread under it: The review (c2, open)
  Thread under it: The plan (c3, closed)
  Thread under it: The app (c4, state not known)
  Its agent said dropped: Not needed (message d1; the person wrote after it)
Owed now:
  - an answer to the open question m1
  - an answer to the person's message m2
  - the Task task-1, which is in progress
  - the point One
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
	if said := formatThreadCard(threadCard{ConversationID: "c1", Resolved: true, Archived: true, Task: &cardTask{Item: "task-1", Read: taskElsewhere, HeldBy: ptr("c9")}}); !strings.Contains(said, "  Task: task-1 (the matter of thread c9)\n  The person archived this thread.\n") || strings.Contains(said, "is resolved") {
		t.Errorf("an archived card:\n%s", said)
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
	review := lead("ask", "--conversation-id", child, "--choice", "Yes", "--body", "Is it right?").thread(t).MessageID
	question := lead("ask", "--conversation-id", thread, "--choice", "Yes", "--body", "Go?").thread(t).MessageID
	h.person("send", "--conversation-id", thread, "--body", "Good.").thread(t)
	tied := func(name, state string) map[string]any {
		r := row(name, state)
		r["forThread"] = map[string]any{"conversationId": thread}
		return r
	}
	o.answer(t, "rows", []any{tied("dev", "working"), tied("lead", "working"), tied("old", "stopped")})

	// Each card takes the counts that the ones before it kept, and says what a
	// card says that has none.
	settled := settledAfter
	t.Cleanup(func() { settledAfter = settled })
	settledAfter = 0
	kept := standinghome.BesidePath(seat.Root, keptThreadsFile)
	read := func(conversation string) (card threadCard) {
		t.Helper()
		run := runCommandLine(t, h.w.op.stack.TXTResolver(), seat.Root, "thread", "card", "--conversation-id", conversation)
		if err := json.Unmarshal(run.stdout, &card); err != nil || run.exit != 0 {
			t.Fatalf("the card: exit %d, %v: %s %s", run.exit, err, run.stdout, run.stderr)
		}
		return card
	}
	card := func(conversation string) threadCard {
		t.Helper()
		card := read(conversation)
		counts, err := os.ReadFile(kept)
		if err != nil || os.Remove(kept) != nil {
			t.Fatalf("no count was kept: %v", err)
		}
		if fresh := read(conversation); !reflect.DeepEqual(card, fresh) {
			t.Fatalf("the card with the kept counts:\n%+v\nand with none:\n%+v\nkept: %s", card, fresh, counts)
		}
		if err := os.WriteFile(kept, counts, 0o600); err != nil {
			t.Fatal(err)
		}
		return card
	}
	before := lead("show", "--conversation-id", thread).thread(t).Messages
	mails := len(before)
	got := card(thread)
	personSaid := before[len(before)-1].MessageID
	want := threadCard{ConversationID: thread, Title: "Fix the count", Open: ptr(true), Message: &cardMessage{personSaid},
		Task:     &cardTask{Item: "task-1", Read: taskRead, Name: ptr("The count"), State: ptr("in_progress")},
		Question: &cardQuestion{MessageID: question, Text: ptr("Go?"), Choices: []string{"Yes"}},
		Agents:   []cardAgent{{"dev", ptr("working"), ptr(true)}, {"old", ptr("stopped"), ptr(false)}},
		Threads:  []cardThread{{child, "The review", ptr(true), false}, {earlier, "The app's part", ptr(false), false}}, OpenPoints: []string{}, CannotTell: []untoldThing{},
		Owed: []owedThing{{owedQuestion, question, ""}, {owedMessage, personSaid, ""}, {owedTask, "task-1", "The count"}, {owedAgent, "dev", ""}, {owedThread, child, "The review"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the card:\n%+v\nwant:\n%+v", got, want)
	}
	after := lead("show", "--conversation-id", thread).thread(t).Messages
	if last := after[len(after)-1]; len(after) != mails || last.Body != "Good." || last.ReadAt != nil {
		t.Fatalf("the card changed the thread: %d mails, before %d; the person's mail: %+v", len(after), mails, last)
	}
	if got := card(child); got.ParentConversationID == nil || *got.ParentConversationID != thread || debtsSaid(got.Owed, got.CannotTell) != "question "+review {
		t.Fatalf("the child's card: %+v; want its parent %s, and its question owed", got, thread)
	}

	// A newer thread that names the Task holds it: this one owes it no more.
	newer := lead("send", "--to-did", person, "--subject", "The count again", "--task", "task-1", "--body", "I go on here.").thread(t).ConversationID
	if got := card(thread); got.Task == nil || got.Task.Read != taskElsewhere || got.Task.HeldBy == nil || *got.Task.HeldBy != newer ||
		debtsSaid(got.Owed, got.CannotTell) != "question "+question+", message "+personSaid+", agent dev, thread "+child {
		t.Fatalf("the card beside a newer thread on its Task: %+v; want the Task held by %s", got, newer)
	}
	if got := card(newer); debtsSaid(got.Owed, got.CannotTell) != "task task-1" {
		t.Fatalf("the newer thread's card: %+v; want its Task owed", got)
	}

	lead("withdraw", question).thread(t)
	lead("withdraw", review).thread(t)
	lead("send", "--conversation-id", thread, "--body", "It is done.").thread(t)
	o.answer(t, "rows", []any{tied("dev", "stopped")})
	got = card(thread)
	if got.Open == nil || *got.Open || len(got.Owed) != 0 || len(got.CannotTell) != 0 || got.Resolved || got.Message != nil ||
		len(got.Threads) != 2 || got.Threads[0].Open == nil || *got.Threads[0].Open || *got.Threads[1].Open {
		t.Fatalf("the card when all is done: %+v; want it closed, with nothing owed, and no resolve", got)
	}

	// The person's resolve archives it, and only a message of theirs opens it.
	h.person("resolve", thread).thread(t)
	if got := card(thread); !got.Archived || !got.Resolved || got.Open == nil || *got.Open {
		t.Fatalf("the card of an archived thread: %+v", got)
	}
	again := h.person("send", "--conversation-id", thread, "--body", "One more thing.").thread(t).MessageID
	if got := card(thread); got.Archived || got.Open == nil || !*got.Open || debtsSaid(got.Owed, got.CannotTell) != "message "+again {
		t.Fatalf("the card after the person wrote again: %+v; want their message owed", got)
	}
}
