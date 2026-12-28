package main

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// awayTo is the line of a thread that moved to id.
func awayTo(id string) threadEscape { return threadEscape{"moved", id, "v1", true} }

// debtsSaid is what debts gives, short: `kind id-or-name` for each thing that
// is owed, then `?kind` for each that cannot be told.
func debtsSaid(owed []owedThing, untold []untoldThing) string {
	var said []string
	for _, thing := range owed {
		id := thing.ID
		if id == "" {
			id = thing.Name
		}
		said = append(said, thing.Kind+" "+id)
	}
	for _, thing := range untold {
		said = append(said, "?"+thing.Kind)
	}
	return strings.Join(said, ", ")
}

// The one rule: each debt alone, none, what was not read, and what takes the
// debts away.
func TestDebts(t *testing.T) {
	runs := func(name, state, thread string) statusRow {
		row := statusRow{Instance: name, LiveState: state, SpawnInProgress: state == ""}
		row.ForThread = &struct {
			ConversationID string `json:"conversationId"`
		}{thread}
		return row
	}
	read := func(state string) cardTask {
		return cardTask{Item: "task-1", Read: taskRead, Name: ptr("Fix the count"), State: &state}
	}
	points := []string{"One", "Two"}
	question := countedThread{question: "q1"}
	child := func(id string, thread countedThread) *countedThread {
		thread.id, thread.parent, thread.title = id, "t", "Title "+id
		return &thread
	}
	for name, c := range map[string]struct {
		root      countedThread
		task      cardTask
		under     []*countedThread
		agents    []statusRow
		agentsErr error
		want      string
	}{
		"nothing":                                 {},
		"an open question":                        {root: question, want: "question q1"},
		"questions that cannot be told":           {root: countedThread{unknown: "m1 cannot be checked"}, want: "?question"},
		"the person's message":                    {root: countedThread{personSide: personSide{message: "m1"}}, want: "message m1"},
		"no known person":                         {root: countedThread{personSide: personSide{messageUnknown: "who"}}, want: "?message"},
		"a Task in progress, and points":          {root: countedThread{task: "task-1", points: points}, task: read("in_progress"), want: "task task-1"},
		"a Task to do, and points":                {root: countedThread{task: "task-1", points: points}, task: read("todo")},
		"a Task that waits":                       {root: countedThread{task: "task-1"}, task: read("waiting")},
		"a Task that is done, and points":         {root: countedThread{task: "task-1", points: points}, task: read("done")},
		"a Task that was dropped":                 {root: countedThread{task: "task-1"}, task: read("dropped")},
		"open points, and no Task":                {root: countedThread{points: points}, want: "point One, point Two"},
		"open points, and no Task reader":         {root: countedThread{task: "task-1", points: points}, task: cardTask{Read: taskNoReader}, want: "point One, point Two"},
		"open points, and no such item":           {root: countedThread{task: "task-1", points: points}, task: cardTask{Read: taskNotFound}, want: "point One, point Two"},
		"a Task whose read failed, and points":    {root: countedThread{task: "task-1", points: points}, task: cardTask{Read: taskReadFails, why: "down"}, want: "?task"},
		"a Task that a newer thread holds":        {root: countedThread{task: "task-1", points: points}, task: read("in_progress"), under: []*countedThread{{id: "u", task: "task-1", began: time.Unix(9, 0)}}},
		"the same, and its read failed":           {root: countedThread{task: "task-1", points: points}, task: cardTask{Read: taskReadFails}, under: []*countedThread{{id: "u", task: "task-1", began: time.Unix(9, 0)}}},
		"a Task that an older thread names":       {root: countedThread{task: "task-1", began: time.Unix(9, 0)}, task: read("in_progress"), under: []*countedThread{{id: "u", task: "task-1", began: time.Unix(8, 0)}}, want: "task task-1"},
		"a Task that a newer, moved thread names": {root: countedThread{task: "task-1"}, task: read("in_progress"), under: []*countedThread{{id: "u", task: "task-1", began: time.Unix(9, 0), personSide: personSide{escape: awayTo("v")}}}, want: "task task-1"},
		"a Task that an archived thread holds":    {root: countedThread{task: "task-1"}, task: read("in_progress"), under: []*countedThread{{id: "u", task: "task-1", began: time.Unix(9, 0), personSide: personSide{archived: true}}}},
		"a Task of two threads of one time":       {root: countedThread{task: "task-1"}, task: read("in_progress"), under: []*countedThread{{id: "s", task: "task-1"}}, want: "task task-1"},
		"agents": {agents: []statusRow{runs("a", "working", "t"), runs("b", "idle", "t"), runs("c", "stopped", "t"), runs("me", "working", "t"), runs("d", "working", "u")},
			want: "agent a, agent b"},
		"an agent whose start is on its way": {agents: []statusRow{runs("a", "", "t")}, want: "?agent"},
		"agents that were not read":          {agentsErr: errors.New("no status"), want: "?agent"},
		"threads under it": {under: []*countedThread{child("a", question), child("b", countedThread{}), child("c", countedThread{resolved: true}), child("d", countedThread{question: "q2", resolved: true})},
			want: "thread a, thread d"},
		"a thread under it that moved":            {under: []*countedThread{child("a", countedThread{question: "q2", personSide: personSide{escape: awayTo("v")}})}},
		"a thread under it that was archived":     {under: []*countedThread{child("a", countedThread{question: "q2", personSide: personSide{archived: true}})}},
		"a thread under it that cannot be told":   {under: []*countedThread{child("a", countedThread{unknown: "no"})}, want: "?thread"},
		"a thread under it with an agent":         {under: []*countedThread{child("a", countedThread{})}, agents: []statusRow{runs("b", "working", "a")}, want: "thread a"},
		"a thread two under it":                   {under: []*countedThread{child("a", countedThread{}), {id: "b", parent: "a", question: "q2"}}, want: "thread a"},
		"a thread under one that moved":           {under: []*countedThread{child("a", countedThread{personSide: personSide{escape: awayTo("v")}}), {id: "b", parent: "a", question: "q2"}}},
		"threads in a loop":                       {under: []*countedThread{child("a", countedThread{}), {id: "b", parent: "a"}, {id: "a", parent: "b"}}},
		"it moved, and all is owed":               {root: countedThread{question: "q1", points: points, unknown: "no", personSide: personSide{escape: awayTo("v")}}, agents: []statusRow{runs("a", "working", "t")}, under: []*countedThread{child("a", question)}},
		"the person archived it, and all is owed": {root: countedThread{question: "q1", points: points, personSide: personSide{archived: true}}, agents: []statusRow{runs("a", "working", "t")}, under: []*countedThread{child("a", question)}},
		"all of it, in the order of the rule":     {root: countedThread{question: "q1", points: points, personSide: personSide{message: "m1"}}, agents: []statusRow{runs("a", "working", "t")}, under: []*countedThread{child("a", question)}, want: "question q1, message m1, point One, point Two, agent a, thread a"},
	} {
		c.root.id = "t"
		tree := &threadTree{threads: append([]*countedThread{&c.root}, c.under...), agents: c.agents, agentsErr: c.agentsErr, self: "me", tasks: map[string]cardTask{"task-1": c.task}}
		owed, untold := tree.debts(&c.root)
		if got := debtsSaid(owed, untold); got != c.want || owed == nil || untold == nil {
			t.Errorf("%s: %q; want %q, and never null", name, got, c.want)
		}
		open := opens(owed, untold)
		if closed, unknown := c.want == "", strings.HasPrefix(c.want, "?"); (open == nil) != unknown || open != nil && *open == closed {
			t.Errorf("%s: open is %v", name, open)
		}
	}
}

// What is read of the Task system for a card: the thread's own Task, and those
// of the threads under it that can change the count.
func TestTasksToRead(t *testing.T) {
	root := &countedThread{id: "t", task: "one"}
	under := func(id, parent, task string) *countedThread {
		return &countedThread{id: id, parent: parent, task: task, began: time.Unix(1, 0)}
	}
	asks, moved := under("b", "t", "asks"), under("c", "t", "moved")
	asks.question, moved.escape = "q", awayTo("v")
	for name, c := range map[string]struct {
		threads []*countedThread
		want    string
	}{
		"its own":                   {nil, "one"},
		"those under it":            {[]*countedThread{under("a", "t", "two"), under("d", "a", "three"), under("e", "u", "four"), asks, moved}, "one two three"},
		"its own, held elsewhere":   {[]*countedThread{under("u", "", "one")}, ""},
		"one Task of two threads":   {[]*countedThread{under("a", "t", "two"), under("b", "t", "two")}, "one two"},
		"held by a thread under it": {[]*countedThread{under("a", "t", "one")}, "one"},
	} {
		tree := &threadTree{threads: append([]*countedThread{root}, c.threads...)}
		if got := strings.Join(tree.tasksToRead(root), " "); got != c.want {
			t.Errorf("%s: %q; want %q", name, got, c.want)
		}
	}
}

// What the person's own acts, and the ends of the agent's turns, say of a
// thread. The person's first mail is m0, and the agent's points update is m1.
func TestPersonSide(t *testing.T) {
	person, agent, other, binding := stateWorld()
	const moved = "11111111-2222-3333-4444-555555555555"
	says := func(id, body string) awid.InboxMessage { return plainMailOf(id, person, agent, body) }
	answers := func(id, body string) awid.InboxMessage { return plainMailOf(id, agent, person, body) }
	act := func(id string, from, to threadIdentity, kind string) awid.InboxMessage {
		return threadMailOf(id, from, to, awid.ThreadAct{Act: kind, Choices: []string{"Yes"}, Question: "q", Choice: 1, Text: "Yes", By: "p"})
	}
	with := func(row awid.InboxMessage, change func(*awid.InboxMessage)) awid.InboxMessage {
		change(&row)
		return row
	}
	hidden := func(row *awid.InboxMessage) { row.DecryptError, row.Body = "no key", "" }
	unchecked := func(row *awid.InboxMessage) { row.VerificationStatus = awid.VerificationStale }
	failed := func(row *awid.InboxMessage) { row.VerificationStatus = awid.Failed }
	mismatch := func(row *awid.InboxMessage) { row.VerificationStatus = awid.IdentityMismatch }
	unsigned := func(row *awid.InboxMessage) { row.VerificationStatus = awid.Unverified }
	renames := func(title string) awid.ThreadLine {
		return awid.ThreadLine{Key: awid.LineTitle, Value: awid.LineValue(title)}
	}
	resolved := act("r", person, agent, awid.ThreadResolve)
	at := time.Date(2026, 12, 19, 10, 1, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		rows   []awid.InboxMessage
		person string
		now    time.Time
		want   personSide
	}{
		"a message, and lines of the agent":                             {rows: []awid.InboxMessage{answers("m2", "task: task-1"), answers("m3", "title: The count")}, want: personSide{message: "m0"}},
		"its answer":                                                    {rows: []awid.InboxMessage{answers("m2", "Done.")}},
		"a message after the answer":                                    {rows: []awid.InboxMessage{answers("m2", "Done."), says("m3", "And this?")}, want: personSide{message: "m3"}},
		"a rename after the answer":                                     {rows: []awid.InboxMessage{answers("m2", "Done."), says("m3", "title: My count")}},
		"a rename that its signed field names too":                      {rows: []awid.InboxMessage{answers("m2", "Done."), typedMailOf("m3", person, agent, renames("My count"), "title: My count")}},
		"a body that reads as a rename, and a field that says no":       {rows: []awid.InboxMessage{answers("m2", "Done."), typedMailOf("m3", person, agent, renames("Something else"), "title: My count")}, want: personSide{message: "m3"}},
		"a check mail after the answer":                                 {rows: []awid.InboxMessage{answers("m2", "Done."), says("m3", " [check] \r\nthree things")}},
		"a message that starts as a link":                               {rows: []awid.InboxMessage{answers("m2", "Done."), says("m3", "[Check](https://example.com)")}, want: personSide{message: "m3"}},
		"a choice":                                                      {rows: []awid.InboxMessage{answers("m2", "Done."), act("m3", person, agent, awid.ThreadAnswer)}, want: personSide{message: "m3"}},
		"a message that cannot be decrypted":                            {rows: []awid.InboxMessage{answers("m2", "Done."), with(says("m3", "Hi"), hidden)}, want: personSide{message: "m3"}},
		"a message with a failed signature":                             {rows: []awid.InboxMessage{answers("m2", "Done."), with(says("m3", "Hi"), failed)}},
		"a mail with an identity mismatch":                              {rows: []awid.InboxMessage{answers("m2", "Done."), with(says("m3", "Hi"), mismatch)}},
		"such a mail ends no turn":                                      {rows: []awid.InboxMessage{with(says("m2", "Hi"), mismatch)}, want: personSide{message: "m0"}},
		"such a mail reopens nothing":                                   {rows: []awid.InboxMessage{resolved, with(says("m3", "Hi"), mismatch)}, want: personSide{archived: true}},
		"a mail with no signature":                                      {rows: []awid.InboxMessage{answers("m2", "Done."), with(says("m3", "Hi"), unsigned)}},
		"a mail with no signature ends no turn":                         {rows: []awid.InboxMessage{with(says("m2", "Hi"), unsigned)}, want: personSide{message: "m0"}},
		"a mail with no signature reopens nothing":                      {rows: []awid.InboxMessage{resolved, with(says("m3", "Hi"), unsigned)}, want: personSide{archived: true}},
		"a message not to be checked now":                               {rows: []awid.InboxMessage{answers("m2", "Done."), with(says("m3", "Hi"), unchecked)}, want: personSide{message: "m3"}},
		"a question of the agent ends its turn":                         {rows: []awid.InboxMessage{act("m2", agent, person, awid.ThreadAsk)}},
		"read ends the turn on its message":                             {rows: []awid.InboxMessage{answers("m2", "state: read")}},
		"working, a moment ago":                                         {rows: []awid.InboxMessage{answers("m2", "state: working")}, want: personSide{message: "m0"}},
		"working on the message that came while the first was answered": {rows: []awid.InboxMessage{says("m2", "And this?"), answers("m3", "Done."), answers("m4", "state: working")}, want: personSide{message: "m2"}},
		"the same, long ago":                                            {rows: []awid.InboxMessage{says("m2", "And this?"), answers("m3", "Done."), answers("m4", "state: working")}, now: at.Add(time.Hour)},
		"an answer that cannot be decrypted":                            {rows: []awid.InboxMessage{with(answers("m2", "Done."), hidden)}, want: personSide{messageUnknown: "message m2 cannot be decrypted"}},
		"the same, before the message":                                  {rows: []awid.InboxMessage{with(answers("m2", "Done."), hidden), says("m3", "And this?")}, want: personSide{message: "m3"}},
		"the same, and then an answer":                                  {rows: []awid.InboxMessage{with(answers("m2", "Done."), hidden), answers("m3", "More.")}},
		"archived":                                                      {rows: []awid.InboxMessage{resolved}, want: personSide{archived: true}},
		"archived, and the agent wrote":                                 {rows: []awid.InboxMessage{resolved, answers("m3", "Done."), act("m4", agent, person, awid.ThreadReopen)}, want: personSide{archived: true}},
		"archived, and the person wrote":                                {rows: []awid.InboxMessage{resolved, says("m3", "One more.")}, want: personSide{message: "m3"}},
		"archived, and reopened":                                        {rows: []awid.InboxMessage{resolved, act("m3", person, agent, awid.ThreadReopen)}, want: personSide{message: "m3", reopened: true}},
		"archived, not to be checked now":                               {rows: []awid.InboxMessage{answers("m2", "Done."), with(resolved, unchecked)}},
		"resolved by the agent":                                         {rows: []awid.InboxMessage{act("r", agent, person, awid.ThreadResolve)}},
		"moved":                                                         {rows: []awid.InboxMessage{answers("m2", "moved: "+moved)}, want: personSide{message: "m0", escape: threadEscape{"moved", moved, "m2", true}}},
		"moved, and the person wrote":                                   {rows: []awid.InboxMessage{answers("m2", "moved: "+moved), says("m3", "No.")}, want: personSide{message: "m3", escape: threadEscape{"moved", moved, "m2", false}}},
		"moved, and renamed":                                            {rows: []awid.InboxMessage{answers("m2", "Done."), answers("m3", "moved: "+moved), says("m4", "title: Old")}, want: personSide{escape: threadEscape{"moved", moved, "m3", true}}},
		"moved, then dropped":                                           {rows: []awid.InboxMessage{answers("m2", "Done."), answers("m3", "moved: "+moved), answers("m4", "dropped: Not needed")}, want: personSide{escape: threadEscape{"moved", moved, "m3", true}}},
		"moved, by no party":                                            {rows: []awid.InboxMessage{answers("m2", "Done."), plainMailOf("m3", other, person, "moved: "+moved)}},
		"moved, and the person reopened":                                {rows: []awid.InboxMessage{answers("m2", "moved: "+moved), act("m3", person, agent, awid.ThreadReopen)}, want: personSide{message: "m3", reopened: true, escape: threadEscape{"moved", moved, "m2", false}}},
		"the same, answered":                                            {rows: []awid.InboxMessage{answers("m2", "moved: "+moved), act("m3", person, agent, awid.ThreadReopen), answers("m4", "I look again.")}, want: personSide{escape: threadEscape{"moved", moved, "m2", false}}},
		"reopened, and then a word":                                     {rows: []awid.InboxMessage{resolved, act("m3", person, agent, awid.ThreadReopen), says("m4", "It still fails.")}, want: personSide{message: "m4"}},
		"moved, and a check mail":                                       {rows: []awid.InboxMessage{answers("m2", "Done."), answers("m3", "moved: "+moved), says("m4", "[check]")}, want: personSide{escape: threadEscape{"moved", moved, "m3", true}}},
		"moved to itself":                                               {rows: []awid.InboxMessage{answers("m2", "Done."), answers("m3", "moved: thread")}},
		"dropped":                                                       {rows: []awid.InboxMessage{answers("m2", "Done."), answers("m3", "dropped: Not needed")}, want: personSide{escape: threadEscape{"dropped", "Not needed", "m3", true}}},
		"dropped, and the person wrote":                                 {rows: []awid.InboxMessage{answers("m2", "dropped: Not needed"), says("m3", "I want it.")}, want: personSide{message: "m3", escape: threadEscape{"dropped", "Not needed", "m2", false}}},
		"moved, the person wrote, dropped":                              {rows: []awid.InboxMessage{answers("m2", "moved: "+moved), says("m3", "No."), answers("m4", "dropped: Not needed")}, want: personSide{message: "m3", escape: threadEscape{"dropped", "Not needed", "m4", true}}},
		"the agent closes its question":                                 {rows: []awid.InboxMessage{answers("m2", "state: working"), act("m3", agent, person, awid.ThreadAnsweredBy)}, now: at.Add(time.Hour), want: personSide{message: "m0"}},
		"the agent takes its question back":                             {rows: []awid.InboxMessage{act("m3", agent, person, awid.ThreadWithdraw)}, want: personSide{message: "m0"}},
		"the agent reopens the thread":                                  {rows: []awid.InboxMessage{act("m3", agent, person, awid.ThreadReopen)}, want: personSide{message: "m0"}},
		"news of the agent":                                             {rows: []awid.InboxMessage{act("m3", agent, person, awid.ThreadUpdate)}, want: personSide{message: "m0"}},
		"news after its answer":                                         {rows: []awid.InboxMessage{answers("m2", "Done."), act("m3", agent, person, awid.ThreadUpdate)}},
		"such an act, and then the answer":                              {rows: []awid.InboxMessage{act("m3", agent, person, awid.ThreadAnsweredBy), answers("m4", "Started.")}},
		"such an act after the turn":                                    {rows: []awid.InboxMessage{answers("m2", "Done."), act("m3", agent, person, awid.ThreadWithdraw)}},
		"a person's own word in brackets":                               {rows: []awid.InboxMessage{answers("m2", "Done."), says("m3", "[bug] The list is empty")}, want: personSide{message: "m3"}},
		"a check mail with more on its line":                            {rows: []awid.InboxMessage{answers("m2", "Done."), says("m3", "[check] three things")}, want: personSide{message: "m3"}},
		"no known person":                                               {person: "none", want: personSide{messageUnknown: "who the person is, is not known now"}},
		"another person":                                                {person: "did:aw:somebody"},
	} {
		who, now := person.stableID, at
		if c.person != "" {
			who = strings.TrimSuffix(c.person, "none")
		}
		if !c.now.IsZero() {
			now = c.now
		}
		if got := personSideOf("thread", resolveRows(person, agent, c.rows...), who, binding, agent, now); got != c.want {
			t.Errorf("%s: %+v; want %+v", name, got, c.want)
		}
	}
	// The bridge's receipt ends the turn on the message that it names.
	receipt := func(answered string) awid.InboxMessage {
		return lineMail(t, readReceipt("state: read", answered), nil, "state: read")
	}
	const first, second = "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"
	for answered, want := range map[string]string{first: second, second: "", "aaaaaaaa-0000-4000-8000-000000000003": second} {
		rows := resolveRows(person, agent, says(first, "One"), says(second, "Two"), receipt(answered))
		if got := personSideOf("thread", rows, person.stableID, binding, agent, at); got.message != want {
			t.Errorf("a receipt for %s: %+v; want the message %q", answered, got, want)
		}
	}
	// It comes after the working line of its turn.
	rows := resolveRows(person, agent, says(first, "One"), answers("m3", "state: working"), receipt(first))
	if got := personSideOf("thread", rows, person.stableID, binding, agent, at); got != (personSide{}) {
		t.Errorf("a receipt after a working line: %+v; want nothing", got)
	}
}

// Expected to fail: a message of the person that this reader cannot decrypt
// has the status failed, and the count does not owe it yet.
func TestPersonSideOwesAMessageNotDecrypted(t *testing.T) {
	person, agent, _, binding := stateWorld()
	message := plainMailOf("m3", person, agent, "")
	message.VerificationStatus, message.DecryptError = awid.Failed, "encryption_key_missing"
	rows := resolveRows(person, agent, plainMailOf("m2", agent, person, "Done."), message)
	got := personSideOf("thread", rows, person.stableID, binding, agent, time.Now())
	if got.message == "m3" {
		t.Fatal("the message is owed now: take the skip out of this test")
	}
	t.Skipf("expected to fail: owed message %q; want m3", got.message)
}

// The reads of the Tasks run side by side, each one time.
func TestReadTasks(t *testing.T) {
	tree := &threadTree{}
	var items []string
	for i := range 9 {
		items = append(items, fmt.Sprint("task-", i))
	}
	tree.readTasks(items, func(item string) cardTask { return cardTask{Item: item, Read: taskNotFound} })
	want := map[string]cardTask{}
	for _, item := range items {
		want[item] = cardTask{Item: item, Read: taskNotFound}
	}
	if !reflect.DeepEqual(tree.tasks, want) {
		t.Fatalf("the Tasks: %+v", tree.tasks)
	}
}
