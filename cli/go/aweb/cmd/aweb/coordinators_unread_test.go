//go:build unix

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// refusedWith runs a command that must be refused with code, exit 2, and gives
// the refusal's words.
func (a channelAgent) refusedWith(t *testing.T, code string, args ...string) string {
	t.Helper()
	exit, out, _ := a.run(append(args, "--json")...)
	var refused struct {
		Error struct{ Code, Message string }
	}
	if err := json.Unmarshal([]byte(out), &refused); err != nil || exit != 2 || refused.Error.Code != code {
		t.Fatalf("aweb coordinators %q: exit %d, %q, %v; want exit 2 and %s", args, exit, out, err, code)
	}
	return refused.Error.Message
}

// unread is the agent's unread lines, as the bridge asks for them.
func (a channelAgent) unread(t *testing.T, args ...string) coordinatorUnread {
	t.Helper()
	var unread coordinatorUnread
	a.answers(t, &unread, append([]string{"unread"}, args...)...)
	return unread
}

func (u coordinatorUnread) texts() []string {
	texts := []string{}
	for _, line := range u.Lines {
		texts = append(texts, line.Text)
	}
	return texts
}

func TestCoordinatorsPostTakesEachKind(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	first, second := o.agent(t, "planner-1", true), o.agent(t, "planner-2", true)
	at(t, "2026-01-02T03:04:00Z")
	want := ""
	for _, kind := range []string{"took", "done", "update", "decision", "question"} {
		if out := first.says(t, "post", "The export", "--kind", kind, "--task", "task-1"); out != "Posted: "+kind+"  \"The export\"  task task-1\n" {
			t.Fatalf("post --kind %s: %q", kind, out)
		}
		want += "2026-01-02 03:04Z  planner-1  " + kind + "  \"The export\"  task task-1\n"
	}
	if out := second.says(t, "read"); out != want {
		t.Fatalf("read: %q; want %q", out, want)
	}
	var read coordinatorRead
	second.answers(t, &read, "read", "--all")
	if len(read.Lines) != 5 || read.Lines[3].Kind != "decision" || read.Lines[4].Kind != "question" || read.Lines[4].V != 1 {
		t.Fatalf("read --all --json: %+v", read)
	}

	before := o.lines(t)
	first.refusedWith(t, "line_kind_invalid", "post", "The export", "--kind", "order")
	first.refusedWith(t, "line_kind_invalid", "post", "The export", "--kind", "")
	if code, _, _ := first.run("post", "The export", "--kind", "update", "--done"); code != 2 {
		t.Fatalf("--done with --kind: exit %d", code)
	}
	for _, kind := range []string{"update", "decision", "question"} {
		if said := first.refusedWith(t, "coordinator_line_invalid", "post", strings.Repeat("é", 501), "--kind", kind); !strings.Contains(said, "at most 500") {
			t.Fatalf("501 characters: %q", said)
		}
		first.refusedWith(t, "coordinator_line_invalid", "post", "Two\nlines", "--kind", kind)
	}
	first.refusedWith(t, "coordinator_line_invalid", "post", strings.Repeat("é", 201), "--kind", "done")
	if o.lines(t) != before {
		t.Fatalf("a refused post wrote something: %q", o.lines(t))
	}
	for _, kind := range []string{"update", "decision", "question"} {
		first.says(t, "post", strings.Repeat("é", 500), "--kind", kind)
	}
}

// The line of --body-file is held to the same rules, and no shell reads it.
func TestCoordinatorsPostReadsTheLineFromAFile(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	first := o.agent(t, "planner-1", true)
	file := filepath.Join(t.TempDir(), "line")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("The person: \"`date` and $HOME\"\n")
	const want = `The person: "` + "`date`" + ` and $HOME"`
	var posted struct{ Posted coordinatorLine }
	first.answers(t, &posted, "post", "--body-file", file, "--kind", "decision")
	if posted.Posted.Text != want || posted.Posted.Kind != "decision" {
		t.Fatalf("post --body-file: %+v", posted.Posted)
	}
	first.answers(t, &posted, "take", "--body-file", file)
	if posted.Posted.Text != want || posted.Posted.Kind != "took" {
		t.Fatalf("take --body-file: %+v", posted.Posted)
	}

	before := o.lines(t)
	write("Two\nlines\n")
	first.refusedWith(t, "coordinator_line_invalid", "post", "--body-file", file)
	write("\n")
	first.refusedWith(t, "coordinator_line_invalid", "post", "--body-file", file)
	write(strings.Repeat("é", 201))
	first.refusedWith(t, "coordinator_line_invalid", "post", "--body-file", file)
	for _, args := range [][]string{{"post", "The page", "--body-file", file}, {"post"}, {"take"}, {"post", "--body-file", file + ".none"}, {"post", "--body-file", ""}} {
		if code, _, errOut := first.run(args...); code == 0 || errOut == "" {
			t.Fatalf("aweb coordinators %q: exit %d, %q", args, code, errOut)
		}
	}
	if o.lines(t) != before {
		t.Fatalf("a refused post wrote something: %q", o.lines(t))
	}
}

// An update, a decision and a question change nothing of who holds what, and
// nothing of who is warm.
func TestCoordinatorsHoldsAndWarmTakeNoOtherKind(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner")
	first, second := o.agent(t, "planner-1", true), o.agent(t, "planner-2", true)
	var started warmAnswer
	first.answers(t, &started, "warm", "--ensure")
	warm := o.agent(t, started.Warm.Agent, true)
	at(t, "2026-01-02T03:04:00Z")
	first.says(t, "post", "The page", "--thread", threadA)
	for _, kind := range []string{"update", "decision", "question"} {
		first.says(t, "post", "The page is ready", "--thread", threadA, "--kind", kind)
		second.says(t, "post", "The page is ready", "--kind", kind)
		warm.says(t, "post", "The page is ready", "--kind", kind)
	}
	o.answer(t, "rows", []any{row("planner-1", "idle"), row("planner-2", "idle"), row(started.Warm.Agent, "idle")})
	wantSame(t, "holds", first.held(t), map[string][]string{"planner-1": {"The page"}})
	o.answer(t, "rows", []any{row(started.Warm.Agent, "idle")})
	if out := first.says(t, "holds"); out != "No coordinator holds anything.\n1 agent that ended is not shown.\n" {
		t.Fatalf("holds with the agents ended: %q", out)
	}
	var now warmAnswer
	first.answers(t, &now, "warm")
	if now.Warm == nil || now.Warm.Agent != started.Warm.Agent {
		t.Fatalf("the warm coordinator after an update: %+v", now)
	}
}

// A kind that only a later client knows is skipped and counted, as an older
// client does with the three of this one.
func TestCoordinatorsSkipAKindOfALaterClient(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner")
	first, second := o.agent(t, "planner-1", true), o.agent(t, "planner-2", true)
	first.says(t, "post", "The page")
	path := filepath.Join(o.folder, ".aweb-coordinators", "lines.jsonl")
	later := strings.Replace(o.lines(t), `"kind":"took"`, `"kind":"later"`, 1)
	if err := os.WriteFile(path, []byte(o.lines(t)+later), 0o600); err != nil {
		t.Fatal(err)
	}
	o.answer(t, "rows", []any{row("planner-1", "idle")})
	var holds coordinatorHolds
	second.answers(t, &holds, "holds")
	if len(holds.Holds) != 1 || len(holds.Holds[0].Lines) != 1 || holds.Unreadable != 1 {
		t.Fatalf("holds: %+v", holds)
	}
	if unread := second.unread(t); len(unread.Lines) != 1 || unread.Unreadable != 1 {
		t.Fatalf("unread: %+v", unread)
	}
	if out := second.says(t, "unread"); !strings.HasSuffix(out, "1 line could not be read, and is skipped.\n") {
		t.Fatalf("unread as text: %q", out)
	}
	var read coordinatorRead
	second.answers(t, &read, "read")
	if len(read.Lines) != 1 || read.Unreadable != 1 {
		t.Fatalf("read: %+v", read)
	}
}

// The bridge gets the unread lines, the questions first, and they stay unread
// until it hands the mark back.
func TestCoordinatorsUnreadIsMarkedOnlyWhenGiven(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner")
	first, second := o.agent(t, "planner-1", true), o.agent(t, "planner-2", true)
	watch := filepath.Join(o.folder, ".aweb-coordinators", "lines.jsonl")
	if unread := second.unread(t); unread.Lines == nil || len(unread.Lines) != 0 || unread.Mark != "" || unread.Watch != watch || unread.Text != "" {
		t.Fatalf("with no channel yet: %+v", unread)
	}
	at(t, "2026-01-02T03:04:00Z")
	first.says(t, "post", "The page is live", "--kind", "update", "--task", "task-1")
	first.says(t, "post", "Who has the export?", "--kind", "question")
	second.says(t, "post", "Its own", "--kind", "question")

	unread := second.unread(t)
	wantSame(t, "unread", unread.texts(), []string{"Who has the export?", "The page is live"})
	if unread.Questions != 1 || unread.Older != 0 || unread.Rest != "" || unread.Watch != watch || unread.Mark == "" {
		t.Fatalf("unread: %+v", unread)
	}
	if want := "2026-01-02 03:04Z  planner-1  question  \"Who has the export?\"\n2026-01-02 03:04Z  planner-1  update  \"The page is live\"  task task-1\n"; unread.Text != want {
		t.Fatalf("its text: %q; want %q", unread.Text, want)
	}
	// The turn ended in an error: the next one has them again, with what came
	// meanwhile.
	first.says(t, "post", "The export waits", "--kind", "decision")
	wantSame(t, "unread again", second.unread(t).texts(), []string{"Who has the export?", "The page is live", "The export waits"})
	after := second.unread(t, "--given", unread.Mark)
	wantSame(t, "after the mark", after.texts(), []string{"The export waits"})
	if after.Questions != 0 {
		t.Fatalf("a question that was given wakes again: %+v", after)
	}

	// The agent read by itself in the turn: an earlier mark takes nothing back.
	wantSame(t, "read in the turn", second.texts(t), []string{"The export waits"})
	wantSame(t, "an earlier mark", second.unread(t, "--given", unread.Mark).texts(), []string{})
	first.says(t, "post", "The export is live", "--kind", "update")
	for _, mark := range []string{"no mark", "-1", "7", "999999"} {
		wantSame(t, "a mark that the store does not know", second.unread(t, "--given", mark).texts(), []string{"The export is live"})
	}
	if out := second.says(t, "unread"); !strings.HasSuffix(out, "  planner-1  update  \"The export is live\"\n") {
		t.Fatalf("unread as text: %q", out)
	}

	// The channel began again: what is new in it is unread, and a mark of it is
	// taken, though it is a smaller one.
	if err := os.RemoveAll(filepath.Join(o.folder, ".aweb-coordinators")); err != nil {
		t.Fatal(err)
	}
	first.says(t, "post", "New", "--kind", "update")
	unread = second.unread(t)
	wantSame(t, "a channel that began again", unread.texts(), []string{"New"})
	wantSame(t, "its mark", second.unread(t, "--given", unread.Mark).texts(), []string{})
}

// One turn has at most 20 lines, the questions before the others and the
// newest of each, and its mark is after all of them.
func TestCoordinatorsUnreadHasALimit(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner")
	second := o.agent(t, "planner-2", true)
	post := func(stamp, agent, kind, text string) {
		t.Helper()
		store := coordinatorFile{filepath.Join(o.folder, coordinatorsDir)}
		if err := store.Append(coordinatorLine{V: 1, At: stamp, Agent: agent, Soul: "planner", Kind: kind, Text: text}); err != nil {
			t.Fatal(err)
		}
	}
	post("2026-01-01T00:00:00Z", "planner-1", kindQuestion, "An old question")
	post("2026-01-02T01:00:00Z", "planner-1", kindQuestion, "A question")
	for n := range 25 {
		post("2026-01-02T02:00:00Z", "planner-1", kindUpdate, fmt.Sprintf("Update %d", n))
		post("2026-01-02T02:00:00Z", "planner-2", kindUpdate, "Its own")
	}
	at(t, "2026-01-02T03:00:00Z")
	unread := second.unread(t)
	want := []string{"A question"}
	for n := 6; n < 25; n++ {
		want = append(want, fmt.Sprintf("Update %d", n))
	}
	wantSame(t, "20 lines", unread.texts(), want)
	// The question of the day before starts no turn, and has no place before
	// the others.
	if unread.Questions != 1 || unread.Older != 7 || unread.Rest != "aweb coordinators read --all --limit 52" {
		t.Fatalf("unread: %d questions, %d older, %q", unread.Questions, unread.Older, unread.Rest)
	}
	if out := second.says(t, "unread"); !strings.HasSuffix(out, "7 older lines not shown: aweb coordinators read --all --limit 52 shows them.\n") {
		t.Fatalf("unread as text: %q", out)
	}
	if all := second.texts(t, "--all", "--limit", "52"); all[0] != "An old question" {
		t.Fatalf("the command for the rest starts at %q", all[0])
	}
	if after := second.unread(t, "--given", unread.Mark); len(after.Lines) != 0 || after.Older != 0 {
		t.Fatalf("one turn leaves %+v", after)
	}
}

// A line reaches an agent by itself when the team's file names its soul for
// the warm coordinators, or while it holds something; no other one, which can
// still read.
func TestCoordinatorsUnreadIsForWhoCoordinates(t *testing.T) {
	o := newCoordinatorsOrg(t, "planner", "assistant")
	planner, assistant := o.agent(t, "planner-1", true), o.agentOf(t, "assistant", "assistant-1", true)
	desk, engineer := o.agentOf(t, "desk", "desk-1", true), o.agentOf(t, "engineer", "engineer-1", false)
	planner.says(t, "post", "Who has the export?", "--kind", "question")
	assistant.says(t, "post", "The trip is booked", "--kind", "update")

	wantSame(t, "the other soul's channel", assistant.unread(t).texts(), []string{})
	none := desk.unread(t)
	if none.Lines == nil || len(none.Lines) != 0 || none.Questions != 0 || none.Mark != "" || none.Watch == "" {
		t.Fatalf("an agent that does not coordinate: %+v", none)
	}
	engineer.refusedWith(t, "not_a_coordinator", "unread")

	// What came before its first line is still unread for it.
	desk.says(t, "post", "The export", "--task", "task-1")
	holding := desk.unread(t)
	wantSame(t, "an agent that holds something", holding.texts(), []string{"Who has the export?"})
	desk.says(t, "post", "The export is there", "--task", "task-1", "--done")
	planner.says(t, "post", "The page is live", "--kind", "update")
	wantSame(t, "after its done line", desk.unread(t, "--given", holding.Mark).texts(), []string{})
	wantSame(t, "its own read", desk.texts(t), []string{"The page is live"})

	// With no setting, only who holds something.
	o.names(t, "")
	wantSame(t, "no setting", planner.unread(t).texts(), []string{})
	planner.says(t, "post", "The page")
	wantSame(t, "no setting, and it holds something", planner.unread(t).texts(), []string{"The trip is booked", "The export", "The export is there"})

	o.answer(t, "definition", map[string]any{"valid": false, "problems": []any{map[string]any{}}, "definition": nil})
	planner.refusedWith(t, "definition_invalid", "unread")
}

// An agent asks at most three questions in an hour, whatever others ask, and
// may say everything else.
func TestCoordinatorsQuestionLimit(t *testing.T) {
	o := newCoordinatorsOrg(t, "")
	first, second := o.agent(t, "planner-1", true), o.agent(t, "planner-2", true)
	start := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	after := func(minutes int) { at(t, start.Add(time.Duration(minutes)*time.Minute).Format(time.RFC3339)) }
	for _, minutes := range []int{0, 10, 20} {
		after(minutes)
		first.says(t, "post", "Who has the export?", "--kind", "question")
	}
	after(59)
	before := o.lines(t)
	if said := first.refusedWith(t, "question_limit", "post", "Who has it?", "--kind", "question"); !strings.Contains(said, "at 04:00:00Z") {
		t.Fatalf("the refusal: %q", said)
	}
	if o.lines(t) != before {
		t.Fatalf("a refused question was posted: %q", o.lines(t))
	}
	first.says(t, "post", "The export waits", "--kind", "update")
	second.says(t, "post", "Who has the page?", "--kind", "question")
	after(60)
	first.says(t, "post", "Who has it?", "--kind", "question")
	if said := first.refusedWith(t, "question_limit", "post", "And now?", "--kind", "question"); !strings.Contains(said, "at 04:10:00Z") {
		t.Fatalf("the next refusal: %q", said)
	}
}
