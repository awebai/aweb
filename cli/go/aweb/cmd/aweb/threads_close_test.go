//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// threadsClosing writes the switch into the organisation's file, on or off,
// and gives the definition that the stand-in framework reads from it.
func (o coordinatorsOrg) threadsClosing(t *testing.T, on bool) {
	t.Helper()
	source := "organization: acme.com\n"
	if on {
		source += "rules: { " + threadsCloseKey + ": true }\n"
	}
	if err := os.WriteFile(filepath.Join(o.folder, orgDefinitionFile), []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	o.answer(t, "definition", map[string]any{"valid": true, "problems": []any{},
		"definition": map[string]any{"organization": "acme.com", "teams": []any{}, "threadsCloseByThemselves": on}})
}

// The switch is on only when the organisation's file says so and is valid.
func TestThreadsClose(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	is := func(name, folder string, want bool) {
		t.Helper()
		if got := threadsClose(t.Context(), folder); got != want {
			t.Errorf("%s: %t", name, got)
		}
	}
	is("no folder", "", false)
	is("a folder with no file", t.TempDir(), false)
	is("a file without the key", o.folder, false)
	o.threadsClosing(t, true)
	is("on", o.folder, true)
	o.answer(t, "definition", map[string]any{"valid": true, "problems": []any{}, "definition": map[string]any{"organization": "acme.com", "teams": []any{}, "threadsCloseByThemselves": false}})
	is("the key, and false", o.folder, false)
	o.answer(t, "definition", map[string]any{"valid": false, "problems": []any{map[string]any{"path": "rules", "message": "no"}}, "definition": nil})
	is("a file that is not valid", o.folder, false)
}

// The refusal lists what is owed, but the message that the agent answers now,
// and says when nothing is owed and when that cannot be told.
func TestClosesByItselfRefusal(t *testing.T) {
	message := owedThing{Kind: owedMessage, ID: "m1"}
	untold := []untoldThing{{owedTask, "down"}}
	for _, c := range []struct {
		name       string
		owed       []owedThing
		cannotTell []untoldThing
		says       string
		fields     []owedThing
	}{
		{"owed", []owedThing{{Kind: owedQuestion, ID: "q1"}, message, {owedTask, "task-1", "The count"}}, untold,
			"Owed now: an answer to the open question q1; the Task task-1, which is in progress; nothing was sent", []owedThing{{Kind: owedQuestion, ID: "q1"}, {owedTask, "task-1", "The count"}}},
		{"nothing owed", []owedThing{message}, nil, "Nothing more is owed in it, so it closes by itself when your turn ends; nothing was sent", []owedThing{}},
		{"not to be told", []owedThing{message}, untold, "What is owed in it cannot be told whole now; nothing was sent", []owedThing{}},
	} {
		err := closesByItselfRefusal("mail resolve", "c1", threadCard{Owed: c.owed, CannotTell: c.cannotTell})
		var r *refusal
		if !errors.As(err, &r) || r.code != codeThreadClosesByItself || r.exit != 2 ||
			!strings.HasPrefix(r.message, "mail resolve is not for a thread with the person. A thread closes by itself when nothing is owed. To keep it open, ask a question (") ||
			!strings.HasSuffix(r.message, c.says) {
			t.Errorf("%s: %v; want it to end with %q", c.name, err, c.says)
			continue
		}
		if !reflect.DeepEqual(r.fields, map[string]any{"owed": c.fields, "cannot_tell": c.cannotTell}) {
			t.Errorf("%s: the fields %+v", c.name, r.fields)
		}
	}
}

// A start is refused for a closed thread and on another Task than the
// thread's, and never for what cannot be told.
func TestCheckSpawnForThread(t *testing.T) {
	task := func(state string) *cardTask {
		return &cardTask{Item: "task-1", Read: taskRead, Name: ptr("The count"), State: &state}
	}
	open, closed := ptr(true), ptr(false)
	doing := forThreadParsed{doing: "Mends it"}
	on := func(task string, p forThreadParsed) forThreadParsed { p.task = task; return p }
	for _, c := range []struct {
		name string
		card *threadCard
		p    forThreadParsed
		code string
		says string
	}{
		{"no card", nil, doing, "", ""},
		{"an open thread", &threadCard{Open: open}, doing, "", ""},
		{"a thread that cannot be told", &threadCard{}, doing, "", ""},
		{"its own Task", &threadCard{Open: open, Task: task("in_progress")}, on("task-1", doing), "", ""},
		{"no Task given", &threadCard{Open: open, Task: task("in_progress")}, doing, "", ""},
		{"a Task, and the thread names none", &threadCard{Open: open}, on("task-2", doing), "", ""},
		{"another Task for a thread of its own", &threadCard{Open: open, Task: task("in_progress")}, on("task-2", forThreadParsed{title: "The review"}), "", ""},
		{"another Task", &threadCard{ConversationID: "c1", Open: open, Task: task("in_progress")}, on("task-2", doing), codeThreadOtherTask, "the Task of thread c1 is task-1, not task-2"},
		{"another Task, and it cannot be told", &threadCard{ConversationID: "c1", Task: task("in_progress")}, on("task-2", doing), codeThreadOtherTask, "Give --for-task task-1"},
		{"nothing owed", &threadCard{ConversationID: "c1", Open: closed}, doing, codeThreadClosed, "thread c1 is closed: nothing is owed in it."},
		{"nothing owed, and a thread of its own", &threadCard{ConversationID: "c1", Open: closed}, forThreadParsed{title: "The review"}, codeThreadClosed, "Open a thread for the work ("},
		{"its Task is done", &threadCard{ConversationID: "c1", Open: closed, Task: task("done")}, doing, codeThreadClosed, "its Task task-1 is not in progress (done)"},
		{"archived", &threadCard{ConversationID: "c1", Open: closed, Archived: true, Task: task("in_progress")}, doing, codeThreadClosed, "the person archived it"},
		{"moved", &threadCard{ConversationID: "c1", Open: closed, DroppedOrMoved: &threadEscape{"moved", "c2", "m1", true}}, doing, codeThreadClosed, "its matter moved to thread c2, so start the agent for that one"},
		{"held elsewhere", &threadCard{ConversationID: "c1", Open: closed, Task: &cardTask{Item: "task-1", Read: taskElsewhere, HeldBy: ptr("c3")}}, doing, codeThreadClosed, "its Task task-1 is the matter of thread c3"},
	} {
		err := checkSpawnForThread(c.card, c.p)
		if code := tieRefusalCode(t, err); code != c.code {
			t.Errorf("%s: refusal %q (%v); want %q", c.name, code, err, c.code)
		} else if err != nil && (!strings.Contains(err.Error(), c.says) || !strings.HasSuffix(err.Error(), "nothing was started")) {
			t.Errorf("%s: %v; want %q", c.name, err, c.says)
		}
	}
}

// The start asks for the card before anything runs, also with --preview.
func TestSpawnForThreadIsRefusedBeforeTheStart(t *testing.T) {
	previous := readSpawnCard
	t.Cleanup(func() { readSpawnCard = previous })
	asked := ""
	readSpawnCard = func(_ context.Context, conversationID string) *threadCard {
		asked = conversationID
		return &threadCard{ConversationID: conversationID, Open: ptr(false)}
	}
	for _, preview := range []bool{false, true} {
		asked = ""
		var out, errOut bytes.Buffer
		err := runSpawnForThread(t.Context(), &out, &errOut, forThreadParsed{present: true, conversationID: testParentUUID1, doing: "Mends it", preview: preview})
		if code := tieRefusalCode(t, err); code != codeThreadClosed || asked != testParentUUID1 || out.Len()+errOut.Len() != 0 {
			t.Errorf("preview %t: refusal %q (%v), asked for %q, said %s%s", preview, code, err, asked, &out, &errOut)
		}
	}
}

// Where threads close by themselves, the refusal of a thread with no parent
// names one agent, or the parent itself.
func TestOwnParentRefusal(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	with := func(change func(map[string]any)) messaging {
		record := leadRecord()
		record["workspace"] = map[string]any{"deployment": o.folder}
		change(record)
		return messaging{Home: agentSeat(t, record)}
	}
	started := func(record map[string]any) {
		record["spawnedBy"] = map[string]any{"instance": "starter-1", "home": "/k"}
	}
	under := func(record map[string]any) { started(record); record["parentInstance"] = "lead-1" }
	opens := func(record map[string]any) {
		under(record)
		record["forThread"] = map[string]any{"conversationId": testParentUUID1, "opensThread": true}
	}
	works := func(record map[string]any) {
		under(record)
		record["forThread"] = map[string]any{"conversationId": testParentUUID1, "opensThread": false}
	}
	nobody := func(record map[string]any) { record["parentInstance"], record["spawnedBy"] = nil, nil }
	for _, on := range []bool{true, false} {
		o.threadsClosing(t, on)
		for _, c := range []struct {
			name   string
			record func(map[string]any)
			says   string
		}{
			{"started for a thread, to open its own", opens, "needs its parent, the thread that you were started for: --parent " + testParentUUID1 + ";"},
			{"works for a thread of its lead", works, "Ask your coordinator, lead-1, for it;"},
			{"under a lead", under, "Ask your coordinator, lead-1, for it;"},
			{"started by an agent, under nobody", started, "Ask your coordinator, starter-1, for it;"},
			{"started by a person", nobody, "Ask your coordinator (kingsley) for it;"},
		} {
			if !on {
				c.says = "Ask your coordinator (kingsley) for it;"
			}
			err := checkNewThreadParent(t.Context(), with(c.record), "", func() (bool, error) { return true, nil })
			if code := tieRefusalCode(t, err); code != codeThreadNeedsParent || !strings.Contains(err.Error(), c.says) {
				t.Errorf("on %t, %s: %v; want %q", on, c.name, err, c.says)
			}
		}
	}
}

// The card in the few lines that an agent gets: never the message that it
// answers, and nothing at all where threads do not close by themselves.
func TestFormatTurnCard(t *testing.T) {
	card := threadCard{Title: "Fix the\ncount", ParentConversationID: ptr("c0"),
		Task:       &cardTask{Item: "task-1", Read: taskRead, Name: ptr("The count"), State: ptr("in_progress"), Step: ptr("Mend it")},
		Owed:       []owedThing{{Kind: owedMessage, ID: "m1"}, {owedTask, "task-1", "The count"}, {Kind: owedAgent, ID: "dev"}},
		CannotTell: []untoldThing{{owedThread, "it was not read in time"}}}
	want := `Thread: Fix the\x0acount
Under thread: c0
Task: task-1, in_progress: The count. Now: Mend it
Owed now, beside your answer: the Task task-1, which is in progress; the work of dev, which runs
Not known now: thread (it was not read in time)
` + threadsCloseRule + "\n"
	if said := card.turnText(); said != want {
		t.Errorf("the card:\n%s\nwant:\n%s", said, want)
	}
	want = "Task task-1, in_progress: The count. Now: Mend it. Owed: the Task task-1, which is in progress; the work of dev, which runs"
	if said := card.brief(); said != want {
		t.Errorf("in one line: %q; want %q", said, want)
	}
	card.reopened = true
	if said := card.turnText(); !strings.Contains(said, "\nThe person reopened this thread, and wrote nothing else.\n"+threadsCloseRule) {
		t.Errorf("the card after a reopen:\n%s", said)
	}
	long := strings.Repeat("é", 500)
	short := threadCard{Title: long, Owed: []owedThing{{Kind: owedPoint, Name: long}, {owedThread, "c2", long}}, CannotTell: []untoldThing{{owedAgent, long}}}
	if said := []rune(short.turnText()); len(said) > 4*nameMax+400 {
		t.Errorf("a card with long names has %d characters", len(said))
	}
	moved := threadCard{Owed: []owedThing{{Kind: owedMessage, ID: "m1"}}, DroppedOrMoved: &threadEscape{"moved", "c2", "m0", true}}
	want = "Thread: (untitled)\nOwed now, beside your answer: nothing\nIts matter moved to thread: c2\n" + threadsCloseRule + "\n"
	if said := moved.turnText(); said != want || moved.brief() != "Owed: nothing" {
		t.Errorf("a short card:\n%s\nwant:\n%s\nin one line: %q", said, want, moved.brief())
	}
}

// The answer for a turn: nothing where threads do not close by themselves, and
// by the file's text when its whole read came too late. The switch is on also in
// a thread without the person, which has no card, and when the person is not
// known: then the text says so, and no card says what is owed.
func TestTurnCardOf(t *testing.T) {
	folder := t.TempDir()
	says := func(rules string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(folder, orgDefinitionFile), []byte("organization: acme.com\n"+rules+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const on, off = "rules: { threads-close-by-themselves: true }", "rules: { threads-close-by-themselves: false }"
	for _, c := range []struct {
		name       string
		rules      string
		definition *orgDefinition
		err        error
		person     bool
		want       bool
	}{
		{"on", on, &orgDefinition{ThreadsCloseByThemselves: true}, nil, true, true},
		{"off", off, &orgDefinition{}, nil, true, false},
		{"no file", "", nil, nil, true, false},
		{"a file that is not valid", on, nil, errors.New("not valid"), true, false},
		{"on, read too late", on, nil, context.DeadlineExceeded, true, true},
		{"off, read too late", off, nil, context.DeadlineExceeded, true, false},
		{"a comment, read too late", "# " + on, nil, context.DeadlineExceeded, true, false},
	} {
		says(c.rules)
		answer := turnCardOf(threadCard{Title: "The count", withPerson: c.person}, cardReads{folder: folder, organisation: func() (*orgDefinition, error) { return c.definition, c.err }})
		if answer.ThreadsClose != c.want || (answer.Card != nil) != c.want || (answer.Text != "") != c.want || formatTurnCard(answer) != answer.Text {
			t.Errorf("%s: %+v", c.name, answer)
		}
	}
	says(on)
	reads := cardReads{folder: folder, organisation: func() (*orgDefinition, error) { return &orgDefinition{ThreadsCloseByThemselves: true}, nil }}
	if answer := turnCardOf(threadCard{Title: "To an agent"}, reads); !reflect.DeepEqual(answer, turnCard{ThreadsClose: true}) {
		t.Errorf("a thread without the person: %+v", answer)
	}
	unknown := threadCard{Title: "The count", personUnknown: true, CannotTell: []untoldThing{{owedMessage, "who the person is, is not known now"}}}
	if answer := turnCardOf(unknown, reads); !answer.ThreadsClose || answer.Card != nil || answer.Brief != "" || !strings.Contains(answer.Text, "Not known now: message (who the person is, is not known now)\n") {
		t.Errorf("the person is not known: %+v", answer)
	}
}

// On the real service: with the switch off nothing changes; with it on, an
// agent neither closes its thread with the person nor holds it open, and
// nothing is sent when it tries. The person, and a thread between two agents,
// are not touched.
func TestThreadsCloseOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	person := h.w.person.Person.StableID
	seat, lead := h.newSeat("lead")
	o := newCoordinatorsOrg(t, "")
	o.answer(t, "rows", []any{})
	record := leadRecord()
	record["instance"], record["topLevelThreads"] = "lead", true
	record["workspace"] = map[string]any{"deployment": o.folder}
	writeAgentRecord(t, seat.Root, record)
	open := func(subject string) string {
		t.Helper()
		return lead("send", "--to-did", person, "--subject", subject, "--body", "I start.").thread(t).ConversationID
	}
	mails := func(thread string) int {
		t.Helper()
		return len(lead("show", "--conversation-id", thread).thread(t).Messages)
	}
	turn := func(thread string) turnCard {
		t.Helper()
		run := runCommandLine(t, h.w.op.stack.TXTResolver(), seat.Root, "thread", "card", "--turn", "--conversation-id", thread)
		var answer turnCard
		if err := json.Unmarshal(run.stdout, &answer); err != nil || run.exit != 0 {
			t.Fatalf("the turn's card: exit %d, %v: %s %s", run.exit, err, run.stdout, run.stderr)
		}
		return answer
	}

	// Off: as before.
	before := open("Before the switch")
	lead("state", "waiting", "--conversation-id", before).refused(t, codeWaitingNamesNothing)
	lead("state", "waiting", "--on", "task:task-1", "--conversation-id", before).ok(t)
	lead("send", "--conversation-id", before, "--body", "state: idle").thread(t)
	if answer := turn(before); answer.ThreadsClose || answer.Card != nil {
		t.Fatalf("the turn's card with the switch off: %+v", answer)
	}
	lead("resolve", before).ok(t)

	o.threadsClosing(t, true)
	thread := open("Fix the count")
	question := lead("ask", "--conversation-id", thread, "--choice", "Yes", "--body", "Go?").thread(t).MessageID
	said := h.person("send", "--conversation-id", thread, "--body", "Let me think.").thread(t).MessageID
	count := mails(thread)
	for name, run := range map[string]commandRun{
		"a resolve":              lead("resolve", thread),
		"a drop":                 lead("resolve", thread, "--dropped", "Not needed"),
		"waiting on a Task":      lead("state", "waiting", "--on", "task:task-1", "--conversation-id", thread),
		"waiting on nothing":     lead("state", "waiting", "--conversation-id", thread),
		"idle":                   lead("state", "idle", "--conversation-id", thread),
		"an idle line by hand":   lead("send", "--conversation-id", thread, "--body", "state: idle"),
		"a waiting line by hand": lead("reply", said, "--body", "state: waiting\non: task:task-1"),
	} {
		run.refused(t, codeThreadClosesByItself)
		if !strings.Contains(string(run.stdout), `"owed":[{"kind":"question","id":"`+question+`"}]`) {
			t.Errorf("%s: the refusal lists other debts: %s", name, run.stdout)
		}
	}
	if got := mails(thread); got != count {
		t.Fatalf("the refused acts sent %d mails", got-count)
	}
	if answer := turn(thread); !answer.ThreadsClose || answer.Card == nil || debtsSaid(answer.Card.Owed, nil) != "question "+question+", message "+said {
		t.Fatalf("the turn's card: %+v", answer)
	}
	lead("state", "working", "--conversation-id", thread).ok(t)
	lead("send", "--conversation-id", thread, "--body", "The state: waiting is no more.").thread(t)

	// Nothing owed: the refusal says that it closes, and the card that it did.
	lead("withdraw", question).thread(t)
	refused := lead("resolve", thread)
	refused.refused(t, codeThreadClosesByItself)
	if !strings.Contains(string(refused.stdout), "Nothing more is owed in it, so it closes by itself") {
		t.Fatalf("the refusal with nothing owed: %s", refused.stdout)
	}
	if card := turn(thread).Card; card == nil || card.Open == nil || *card.Open {
		t.Fatalf("the card with nothing owed: %+v; want the thread closed", card)
	}

	// The person archives it: the agent asks elsewhere, until they write again.
	parent := open("The app")
	child := lead("send", "--to-did", person, "--subject", "The list", "--parent", parent, "--body", "It starts.").thread(t).ConversationID
	h.person("resolve", child).thread(t)
	refused = lead("ask", "--conversation-id", child, "--choice", "Yes", "--body", "Go?")
	refused.refused(t, codeThreadArchived)
	if !strings.Contains(string(refused.stdout), "--parent "+parent) {
		t.Fatalf("the refusal names no other way: %s", refused.stdout)
	}
	h.person("reopen", child).thread(t)
	if answer := turn(child); !strings.Contains(answer.Text, "The person reopened this thread") || answer.Card == nil || answer.Card.Open == nil || !*answer.Card.Open {
		t.Fatalf("the turn's card after a reopen: %+v", answer)
	}
	lead("ask", "--conversation-id", child, "--choice", "Yes", "--body", "Go?").thread(t)

	// The person answers in words. The agent closes its question by them, and
	// works on: the message is owed until its answer.
	question = lead("ask", "--conversation-id", thread, "--choice", "Yes", "--body", "Go now?").thread(t).MessageID
	said = h.person("send", "--conversation-id", thread, "--body", "Yes. Start a developer for it.").thread(t).MessageID
	lead("answered", question, "--by", said).thread(t)
	if card := turn(thread).Card; card == nil || debtsSaid(card.Owed, card.CannotTell) != "message "+said || checkSpawnForThread(card, forThreadParsed{doing: "Mends it"}) != nil {
		t.Fatalf("the card in the turn on the person's words: %+v", card)
	}
	lead("send", "--conversation-id", thread, "--body", "It starts.").thread(t)

	// The start of an agent reads the card as this agent does.
	t.Setenv(standinghome.EnvVar, seat.Root)
	defer withTeamServiceResolver(h.w.op.stack.TXTResolver())()
	if card := defaultReadSpawnCard(ctx, thread); tieRefusalCode(t, checkSpawnForThread(card, forThreadParsed{doing: "Mends it"})) != codeThreadClosed {
		t.Fatalf("a start for a closed thread: %+v", card)
	}
	if card := defaultReadSpawnCard(ctx, child); card == nil || checkSpawnForThread(card, forThreadParsed{doing: "Mends it"}) != nil {
		t.Fatalf("a start for an open thread: %+v", card)
	}
	if card := defaultReadSpawnCard(ctx, testParentUUID1); card != nil {
		t.Fatalf("the card of a thread that is not there: %+v", card)
	}

	// Between two agents, all is as before.
	agents := lead("send", "--to", "helper", "--subject", "To an agent", "--body", "Hello.").thread(t).ConversationID
	lead("state", "waiting", "--on", "task:task-1", "--conversation-id", agents).ok(t)
	if answer := turn(agents); !answer.ThreadsClose || answer.Card != nil || answer.Text != "" {
		t.Fatalf("the turn's card of a thread between agents: %+v", answer)
	}
	lead("resolve", agents).ok(t)
}
