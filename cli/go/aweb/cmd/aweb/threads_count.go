package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// The one count of what is owed in a thread (docs/mail-and-chat.md, "A thread's
// card"), for the thread of a card and for each thread under it alike. The
// aweb app counts by the same rule (packages/data/src/record/owed.ts of
// github.com/awebai/aweb-ui, branch reyero).

// workingHolds is how long a `state: working` line says that a turn runs: the
// stream bridge sends it again every 2 minutes while its turn runs, and the app
// stops showing it after this time.
const workingHolds = 3 * time.Minute

// countedThread is what the count takes from the mail of one thread.
type countedThread struct {
	id, title, parent string
	// began is when its first mail was sent.
	began    time.Time
	resolved bool
	question string
	task     string
	points   []string
	// unknown says why its questions cannot be told, or "".
	unknown string
	personSide
}

// personSide is what the person's own acts and the end of the agent's turns
// say of a thread.
type personSide struct {
	// message is the person's newest message, while the agent's turn on it has
	// not ended, or "". messageUnknown says why that cannot be told, or "".
	message, messageUnknown string
	// reopened: that message is their reopen, and says no word.
	reopened bool
	// escape is the agent's newest dropped or moved line, or none. A moved line
	// that holds stays it, whatever the agent wrote after it.
	escape threadEscape
	// archived: the person resolved it, and said nothing in it since. No act of
	// the agent opens it again.
	archived bool
}

// threadEscape is a dropped or a moved line of a thread's agent, as a card
// gives it: Value is the reason, or the conversation that the matter moved to.
// Holds says that no message of the person came after it.
type threadEscape struct {
	Line      string `json:"line"`
	Value     string `json:"value"`
	MessageID string `json:"message_id"`
	Holds     bool   `json:"holds"`
}

// movedTo is the thread that the matter moved to, or "": the one rule for it,
// of the count and of a card. A message of the person after the line makes it
// stale.
func (e threadEscape) movedTo() string {
	if e.Line != "moved" || !e.Holds {
		return ""
	}
	return e.Value
}

func (s personSide) movedTo() string { return s.escape.movedTo() }

// checkMail is the first line of the mail that the aweb app writes itself from
// the person's address, and that is no word of the person. Any other word in
// brackets is the person's own.
const checkMail = "[check]"

// personSideOf reads rows, the whole mail of conversationID in the server's
// order, as reader. A message of the person is one of theirs that is no rename,
// no resolve and no check mail: their reopen and their answer are messages, and
// so is a mail whose signed field contradicts a body that reads as a rename. The
// agent's turn on it ends with the agent's next mail that is no line of the
// thread and no act that it does while it works (endsNoTurn), or with the
// stream bridge's `state: read`, which names the message that it ends. A
// `state: working` after that end says that a turn runs on another message: the
// one that came while the first was answered.
func personSideOf(conversationID string, rows []awid.InboxMessage, person string, pair [2]string, reader threadIdentity, now time.Time) personSide {
	if person == "" {
		return personSide{messageUnknown: "who the person is, is not known now"}
	}
	var side personSide
	place := map[string]int{}
	// ended is the place of the newest mail that the agent's ended turns had,
	// and last that of the newest mail that ended one: a receipt ends the turn
	// on the message that it names, and comes after it.
	said, archived, ended, last, worked, closed := -1, -1, -1, -1, -1, -1
	var moved, newest threadEscape
	movedAt, newestAt := -1, -1
	for i, row := range rows {
		if row.ConversationID != conversationID || row.MessageID == "" || row.VerificationStatus == awid.Failed {
			continue
		}
		act := row.ThreadAct()
		if isPersonSender(row, person) {
			switch {
			case act != nil && act.Act == awid.ThreadResolve:
				if row.VerificationStatus == awid.Verified || row.VerificationStatus == awid.VerifiedCustodial {
					archived = i
				}
			case act == nil && row.DecryptError == "" && (rowLineKey(row) != "" && isPersonRename(row.Body) || firstLine(row.Body) == checkMail):
			default:
				said, side.message, place[row.MessageID] = i, row.MessageID, i
				side.reopened = act != nil && act.Act == awid.ThreadReopen
			}
			continue
		}
		if namesPersonSender(row, person) {
			// Not counted as the person's, and it ends no turn.
			continue
		}
		if row.DecryptError != "" {
			closed = i
			continue
		}
		if act != nil && endsNoTurn(act.Act) {
			continue
		}
		key := ""
		if act == nil && agentLineCounts(row, person, pair, reader) {
			key = rowLineKey(row)
		}
		switch key {
		case "":
			ended, last = i, i
		case "dropped":
			if reason, ok := droppedLineOf(row.Body); ok {
				newest, newestAt = threadEscape{Line: key, Value: reason, MessageID: row.MessageID}, i
			}
		case "moved":
			if target, ok := movedLineOf(row.Body); ok && target != conversationID {
				moved, movedAt = threadEscape{Line: key, Value: target, MessageID: row.MessageID}, i
				newest, newestAt = moved, i
			}
		case "state":
			switch word, _, _, _ := stateLineOf(row.Body); word {
			case "read":
				at := i
				if line := row.ThreadLine(); line != nil && line.Answers != "" {
					var there bool
					if at, there = place[line.Answers]; !there {
						continue
					}
				}
				ended, last = max(ended, at), i
			case "working":
				if at, err := time.Parse(time.RFC3339Nano, row.CreatedAt); err == nil && now.Sub(at) < workingHolds {
					worked = i
				}
			}
		}
	}
	side.archived = archived > said
	switch {
	case side.archived || said < 0 || (said <= ended && worked <= last):
		side.message = ""
	case closed > said && closed > ended:
		side.message, side.messageUnknown = "", "message "+rows[closed].MessageID+" cannot be decrypted"
	}
	side.reopened = side.reopened && side.message != ""
	if side.escape = newest; movedAt > said {
		side.escape = moved
	}
	side.escape.Holds = newestAt > said
	return side
}

// endsNoTurn reports whether an agent does act while its turn on a message goes
// on: it closes its question by the person's words, takes a question back,
// reopens the thread, or gives news that answers nothing, and then works on.
func endsNoTurn(act string) bool {
	return act == awid.ThreadAnsweredBy || act == awid.ThreadWithdraw || act == awid.ThreadReopen || act == awid.ThreadUpdate
}

// firstLine is the first line of body, after the white space at its start.
func firstLine(body string) string {
	line, _, _ := strings.Cut(strings.ReplaceAll(strings.TrimSpace(body), "\r\n", "\n"), "\n")
	return strings.TrimSpace(line)
}

// countedThreadOf is what the count takes from rows, the whole mail of the
// thread id, and its state.
func countedThreadOf(id, title string, rows []awid.InboxMessage, state threadState, person string, reader threadIdentity, now time.Time) *countedThread {
	matter := matterOf(id, rows, person, state.partyPair(), reader)
	thread := &countedThread{id: id, title: title, parent: state.ParentConversationID, began: firstMailTime(rows), resolved: state.Resolved,
		points: matter.openPoints(), unknown: state.Unknown,
		personSide: personSideOf(id, rows, resolveThreadPersonID(rows, person), state.partyPair(), reader, now)}
	if matter.hasTask() {
		thread.task = matter.task
	}
	if open := state.open(); open != nil {
		thread.question = open.MessageID
	}
	return thread
}

// threadTree is a thread, the threads under it at any depth, and what was read
// around them. threads has every thread that was seen, in the order of the
// walk, since a thread that is under none of them can hold a Task.
type threadTree struct {
	threads []*countedThread
	// agents are the rows of the organisation's agents, and agentsErr why
	// there are none. self is the agent itself, which no thread counts.
	agents    []statusRow
	agentsErr error
	self      string
	tasks     map[string]cardTask
}

// under are the threads right under id.
func (t *threadTree) under(id string) []*countedThread {
	var found []*countedThread
	for _, thread := range t.threads {
		if thread.parent == id && thread.id != id {
			found = append(found, thread)
		}
	}
	return found
}

// holder is the one thread that owes the Task item: of the threads that name
// it and did not move, the one that began last, and of two at one time the one
// with the greater ID. An older thread that names it owes nothing for it.
func (t *threadTree) holder(item string) string {
	if item == "" {
		return ""
	}
	var held *countedThread
	for _, thread := range t.threads {
		if thread.task != item || thread.movedTo() != "" {
			continue
		}
		if held == nil || thread.began.After(held.began) || thread.began.Equal(held.began) && thread.id > held.id {
			held = thread
		}
	}
	if held == nil {
		return ""
	}
	return held.id
}

// cardTask is the Task of thread as a card says it.
func (t *threadTree) cardTask(thread *countedThread) *cardTask {
	if holder := t.holder(thread.task); holder != thread.id && holder != "" {
		return &cardTask{Item: thread.task, Read: taskElsewhere, HeldBy: &holder}
	}
	task := t.tasks[thread.task]
	return &task
}

// debts is what is owed in thread now, and what cannot be told:
//
//  1. an open question to the person;
//  2. a message of the person, until the agent's turn on it ends;
//  3. its Task is in progress, in the one thread that holds it (holder), or,
//     where no Task was read (it names none, the organisation names no reader,
//     or the Task system has no such item), its open points;
//  4. an agent that was started for it runs;
//  5. a thread under it is open, by this same count.
//
// Nothing is owed in a thread that moved, nor in one that the person archived.
// A dropped line changes nothing. A read that failed is never nothing owed.
func (t *threadTree) debts(thread *countedThread) ([]owedThing, []untoldThing) {
	return t.debtsBelow(thread, map[string]bool{})
}

func (t *threadTree) debtsBelow(thread *countedThread, above map[string]bool) ([]owedThing, []untoldThing) {
	owed, untold := []owedThing{}, []untoldThing{}
	if thread.movedTo() != "" || thread.archived {
		return owed, untold
	}
	if thread.unknown != "" {
		untold = append(untold, untoldThing{Kind: owedQuestion, Why: thread.unknown})
	}
	if thread.question != "" {
		owed = append(owed, owedThing{Kind: owedQuestion, ID: thread.question})
	}
	if thread.messageUnknown != "" {
		untold = append(untold, untoldThing{Kind: owedMessage, Why: thread.messageUnknown})
	}
	if thread.message != "" {
		owed = append(owed, owedThing{Kind: owedMessage, ID: thread.message})
	}
	task := t.tasks[thread.task]
	switch {
	case thread.task != "" && t.holder(thread.task) != thread.id:
	case thread.task == "" || task.Read == taskNoReader || task.Read == taskNotFound:
		for _, point := range thread.points {
			owed = append(owed, owedThing{Kind: owedPoint, Name: point})
		}
	case task.Read != taskRead:
		untold = append(untold, untoldThing{Kind: owedTask, Why: task.why})
	case *task.State == taskInProgress:
		owed = append(owed, owedThing{Kind: owedTask, ID: thread.task, Name: *task.Name})
	}
	agents, unknown := t.agentsFor(thread.id)
	untold = append(untold, unknown...)
	for _, agent := range agents {
		if agent.Runs != nil && *agent.Runs {
			owed = append(owed, owedThing{Kind: owedAgent, ID: agent.Name})
		}
	}
	above[thread.id] = true
	defer delete(above, thread.id)
	for _, child := range t.under(thread.id) {
		if above[child.id] {
			continue
		}
		switch open := opens(t.debtsBelow(child, above)); {
		case open == nil:
			untold = append(untold, untoldThing{Kind: owedThread, Why: "whether the thread under it, " + child.title + " (" + child.id + "), is open is not known now"})
		case *open:
			owed = append(owed, owedThing{Kind: owedThread, ID: child.id, Name: child.title})
		}
	}
	return owed, untold
}

// agentsFor is the agents that were started for the thread id.
func (t *threadTree) agentsFor(id string) ([]cardAgent, []untoldThing) {
	if t.agentsErr != nil {
		return []cardAgent{}, []untoldThing{{Kind: owedAgent, Why: untoldWhy(t.agentsErr)}}
	}
	return cardAgentsIn(t.agents, id, t.self)
}

// opens reports whether a thread with these debts is open: true when
// something is owed, nil when nothing is and something cannot be told.
func opens(owed []owedThing, untold []untoldThing) *bool {
	open := len(owed) > 0
	if !open && len(untold) > 0 {
		return nil
	}
	return &open
}

// tasksToRead are the items whose state the card of root needs: root's own,
// first, unless another thread holds it, and that of each thread under it that
// holds its Task. A thread under it that is open by its own mail needs none.
func (t *threadTree) tasksToRead(root *countedThread) []string {
	var items []string
	asked := map[string]bool{}
	ask := func(item string) {
		if item != "" && !asked[item] {
			asked[item], items = true, append(items, item)
		}
	}
	if holder := t.holder(root.task); holder == root.id || holder == "" {
		ask(root.task)
	}
	seen := map[string]bool{}
	var visit func(thread *countedThread)
	visit = func(thread *countedThread) {
		if seen[thread.id] || thread.movedTo() != "" || thread.archived {
			return
		}
		seen[thread.id] = true
		if thread != root && (thread.question != "" || thread.message != "") {
			return
		}
		if t.holder(thread.task) == thread.id {
			ask(thread.task)
		}
		for _, child := range t.under(thread.id) {
			visit(child)
		}
	}
	visit(root)
	return items
}

// tasksAtOnce is how many items of the Task system are read at one time.
const tasksAtOnce = 4

// readTasks reads the items through read, some at a time.
func (t *threadTree) readTasks(items []string, read func(item string) cardTask) {
	t.tasks = make(map[string]cardTask, len(items))
	found := make([]cardTask, len(items))
	sideBySide(len(items), tasksAtOnce, func(i int) { found[i] = read(items[i]) })
	for i, item := range items {
		t.tasks[item] = found[i]
	}
}

// sideBySide runs do for each of 0 to count-1, at most atOnce at one time, and
// ends when all have ended.
func sideBySide(count, atOnce int, do func(i int)) {
	slots := make(chan struct{}, atOnce)
	var all sync.WaitGroup
	for i := range count {
		slots <- struct{}{}
		all.Go(func() {
			defer func() { <-slots }()
			do(i)
		})
	}
	all.Wait()
}

// started runs read now, beside the caller, and gives its answer, or ctx's
// error once ctx ends: a read that does not heed ctx holds nobody.
func started[T any](ctx context.Context, read func() (T, error)) func() (T, error) {
	var value T
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		value, err = read()
	}()
	return func() (T, error) {
		select {
		case <-done:
			return value, err
		case <-ctx.Done():
		}
		select {
		case <-done:
			return value, err
		default:
			var none T
			return none, ctx.Err()
		}
	}
}

// untoldWhy says on one line why a read gave nothing.
func untoldWhy(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "it was not read in time"
	}
	return oneLineError(err)
}
