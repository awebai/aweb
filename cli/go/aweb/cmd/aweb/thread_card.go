package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// A thread's card (docs/mail-and-chat.md, "A thread's card"): what the thread
// is about, and what is owed in it now. One rule counts what is owed (owedIn):
// a thread is open exactly while something is owed in it. The card only
// reads: it sends nothing, marks nothing read and refuses nothing.

// What a read of the thread's Task came to.
const (
	taskRead      = "read"
	taskNoReader  = "no_reader"
	taskNotFound  = "not_found"
	taskReadFails = "failed"
)

// The kinds of what is owed in a thread, and of what could not be told.
const (
	owedQuestion = "question"
	owedTask     = "task"
	owedPoint    = "point"
	owedAgent    = "agent"
	owedThread   = "thread"
)

type threadCard struct {
	ConversationID string `json:"conversation_id"`
	Title          string `json:"title"`
	// Resolved is the thread's state today, by its last resolve or reopen.
	// What is owed does not change it.
	Resolved             bool              `json:"resolved"`
	ParentConversationID *string           `json:"parent_conversation_id"`
	ParentCheck          *parentCheckState `json:"parent_check,omitempty"`
	Task                 *cardTask         `json:"task"`
	Question             *cardQuestion     `json:"question"`
	// OpenPoints are the points of the thread's own list that are not done.
	OpenPoints []string     `json:"open_points"`
	Agents     []cardAgent  `json:"agents"`
	Threads    []cardThread `json:"threads"`
	Owed       []owedThing  `json:"owed"`
	// DroppedOrMoved is the agent's newest dropped or moved line, or null. It
	// changes nothing in Owed.
	DroppedOrMoved *threadEscape `json:"dropped_or_moved"`
	// CannotTell is what could not be read: a thread with nothing in Owed and
	// something here is not a thread in which nothing is owed.
	CannotTell []untoldThing `json:"cannot_tell"`
}

// cardTask is the item that the thread's Task line names. Name, State and
// Reason are there only when Read is "read".
type cardTask struct {
	Item           string  `json:"item"`
	Read           string  `json:"read"`
	Name           *string `json:"name"`
	State          *string `json:"state"`
	WaitsForPerson bool    `json:"waits_for_person"`
	Reason         *string `json:"reason"`
}

type cardQuestion struct {
	MessageID string   `json:"message_id"`
	Text      *string  `json:"text"`
	Choices   []string `json:"choices"`
}

// cardAgent is an agent that was started for the thread. State and Runs are
// nil when they are not known: its start is still on its way, or nothing says
// its state.
type cardAgent struct {
	Name  string  `json:"name"`
	State *string `json:"state"`
	Runs  *bool   `json:"runs"`
}

type cardThread struct {
	ConversationID string `json:"conversation_id"`
	Title          string `json:"title"`
	Resolved       bool   `json:"resolved"`
}

// owedThing is one thing that is owed. ID is the question's message, the
// Task's item, the agent's name or the thread's conversation; a point has
// none. Name is what a person calls it.
type owedThing struct {
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// untoldThing is a kind of debt that could not be counted, and why.
type untoldThing struct {
	Kind string `json:"kind"`
	Why  string `json:"why"`
}

// owedIn is what is owed in card's thread now:
//
//  1. an open question to the person;
//  2. its Task is in progress, or, where no Task was read (it names none, the
//     organisation names no reader, or the Task system has no such item), its
//     open points;
//  3. an agent that was started for it runs;
//  4. a thread under it is open.
//
// A Task whose read failed is in cannot_tell, and its points say nothing.
func owedIn(card threadCard) []owedThing {
	owed := []owedThing{}
	if card.Question != nil {
		owed = append(owed, owedThing{Kind: owedQuestion, ID: card.Question.MessageID})
	}
	switch task := card.Task; {
	case task == nil || task.Read == taskNoReader || task.Read == taskNotFound:
		for _, point := range card.OpenPoints {
			owed = append(owed, owedThing{Kind: owedPoint, Name: point})
		}
	case task.State != nil && *task.State == taskInProgress:
		owed = append(owed, owedThing{Kind: owedTask, ID: task.Item, Name: *task.Name})
	}
	for _, agent := range card.Agents {
		if agent.Runs != nil && *agent.Runs {
			owed = append(owed, owedThing{Kind: owedAgent, ID: agent.Name})
		}
	}
	for _, thread := range card.Threads {
		if !thread.Resolved {
			owed = append(owed, owedThing{Kind: owedThread, ID: thread.ConversationID, Name: thread.Title})
		}
	}
	return owed
}

func newThreadCardCommand() *cobra.Command {
	var conversationID string
	command := &cobra.Command{
		Use:   "card --conversation-id <id>",
		Short: "What a thread of yours is about, and what is owed in it now",
		Long: "What a thread of yours is about, and what is owed in it now: its title, its parent, its Task,\n" +
			"the open question, the agents started for it, and the threads under it that you are in.\n\n" +
			"Owed is an open question to the person, a Task in progress (or, where no Task is read, an\n" +
			"open point), an agent started for the thread that runs, and an open thread under it. What\n" +
			"could not be read is said apart, and is never counted as done.\n\n" +
			"It only reads: it sends nothing, marks nothing read, and refuses nothing.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if conversationID = strings.TrimSpace(conversationID); conversationID == "" {
				return usage("give the thread: --conversation-id <id>")
			}
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysForReading)
			if err != nil {
				return err
			}
			defer c.Close()
			card, err := readThreadCard(ctx, c, conversationID)
			if err != nil {
				return err
			}
			return printOutput(cmd, card, formatThreadCard)
		},
	}
	command.Flags().StringVar(&conversationID, "conversation-id", "", "The thread")
	return command
}

// readThreadCard reads the thread, and then its Task, its agents and the
// threads under it at one time. Only a thread that cannot be read is an error.
func readThreadCard(ctx context.Context, c messaging, conversationID string) (threadCard, error) {
	rows, state, err := readThread(ctx, c, conversationID, nil)
	if err != nil {
		return threadCard{}, err
	}
	person := ""
	if hasAnyThreadLine(rows) {
		person = c.threadPersonID(ctx)
	}
	matter := matterOf(conversationID, rows, person, state.partyPair(), c.identity())
	card := threadCard{
		ConversationID: conversationID,
		Title:          threadTitle(rows, threadLines(person, state.partyPair(), c.identity())),
		OpenPoints:     append([]string{}, matter.openPoints()...),
		DroppedOrMoved: matter.escape,
	}
	var task, agents, threads []untoldThing
	record, recordErr := agentRecordOf(c.Home)
	var reads sync.WaitGroup
	if matter.hasTask() {
		reads.Go(func() { card.Task, task = readCardTask(ctx, record, recordErr, matter.task) })
	}
	reads.Go(func() { card.Agents, agents = readCardAgents(ctx, record, recordErr, conversationID) })
	// The messaging client reads one thing at a time.
	card.Threads, threads = readThreadsUnder(ctx, c, conversationID, rows)
	if loop, _ := walkThreadParents(ctx, c, conversationID, state.ParentConversationID, nil); loop {
		state.dropLoopParent()
	}
	reads.Wait()

	card.Resolved, card.ParentCheck = state.Resolved, state.ParentCheck
	if state.ParentConversationID != "" {
		card.ParentConversationID = &state.ParentConversationID
	}
	if open := state.open(); open != nil {
		card.Question = &cardQuestion{MessageID: open.MessageID, Text: open.Text, Choices: open.Choices}
	}
	card.CannotTell = []untoldThing{}
	if state.Unknown != "" {
		card.CannotTell = append(card.CannotTell, untoldThing{Kind: owedQuestion, Why: state.Unknown})
	}
	card.CannotTell = append(append(append(card.CannotTell, task...), agents...), threads...)
	card.Owed = owedIn(card)
	return card, nil
}

// titleMax is the longest title of a title line, in code points: an app cuts
// a longer one.
const titleMax = 60

// threadTitle is the thread's title: its newest counted `title: ` line, of its
// agent or the person's rename, or else the subject of its first mail.
func threadTitle(rows []awid.InboxMessage, isLine func(awid.InboxMessage) bool) string {
	title := ""
	if len(rows) > 0 {
		title = strings.TrimSpace(rows[0].Subject)
	}
	for _, row := range rows {
		if rowLineKey(row) != "title" || !isLine(row) {
			continue
		}
		if said := []rune(lineValue(row.Body, "title")); len(said) > 0 {
			title = strings.TrimSpace(string(said[:min(len(said), titleMax)]))
		}
	}
	return title
}

// readCardTask reads item through the reader that the agent's organisation
// names.
func readCardTask(ctx context.Context, record *agentRecord, recordErr error, item string) (*cardTask, []untoldThing) {
	task := &cardTask{Item: item, Read: taskNoReader}
	failed := func(err error) (*cardTask, []untoldThing) {
		task.Read = taskReadFails
		return task, []untoldThing{{Kind: owedTask, Why: oneLineError(err)}}
	}
	folder, err := cardFolder(record, recordErr)
	if err != nil {
		return failed(err)
	}
	reader, err := taskReaderOf(ctx, folder)
	if err != nil {
		return failed(err)
	}
	if len(reader) == 0 {
		return task, nil
	}
	found, err := readTask(ctx, reader, item)
	switch {
	case err != nil:
		return failed(err)
	case found == nil:
		task.Read = taskNotFound
	default:
		task.Read, task.Name, task.State = taskRead, &found.Name, &found.State
		task.WaitsForPerson, task.Reason = found.WaitsForPerson, found.Reason
	}
	return task, nil
}

// folder is the folder of the agent's organisation, or "" when there is no
// record or it names none.
func (r *agentRecord) folder() string {
	if r == nil {
		return ""
	}
	return strings.TrimSpace(r.Workspace.Deployment)
}

// cardFolder is the folder of the agent's organisation, for the Task and the
// agents of a card. With none, neither can be told.
func cardFolder(record *agentRecord, recordErr error) (string, error) {
	folder := record.folder()
	if recordErr == nil && folder == "" {
		recordErr = errors.New("no record beside this identity names an organization's folder")
	}
	return folder, recordErr
}

// readCardAgents reads the agents of the agent's organisation folder that were
// started for the thread.
func readCardAgents(ctx context.Context, record *agentRecord, recordErr error, conversationID string) ([]cardAgent, []untoldThing) {
	failed := func(err error) ([]cardAgent, []untoldThing) {
		return []cardAgent{}, []untoldThing{{Kind: owedAgent, Why: oneLineError(err)}}
	}
	folder, err := cardFolder(record, recordErr)
	if err != nil {
		return failed(err)
	}
	rows, err := agentsNow(ctx, folder)
	if err != nil {
		return failed(err)
	}
	return cardAgentsIn(rows, conversationID, record.Instance)
}

// cardAgentsIn is the agents of rows that were started for conversationID, but
// self, in the order of rows. One whose state is not known is said apart too.
func cardAgentsIn(rows []statusRow, conversationID, self string) ([]cardAgent, []untoldThing) {
	agents, untold := []cardAgent{}, []untoldThing(nil)
	for _, row := range rows {
		if row.ForThread == nil || row.ForThread.ConversationID != conversationID || row.Instance == "" || row.Instance == self {
			continue
		}
		agent := cardAgent{Name: row.Instance, State: liveStateSaid(row)}
		if agent.State == nil {
			untold = append(untold, untoldThing{Kind: owedAgent, Why: "whether " + agent.Name + " runs is not known now"})
		} else {
			runs := *agent.State == liveStateWorking || *agent.State == liveStateIdle
			agent.Runs = &runs
		}
		agents = append(agents, agent)
	}
	return agents, untold
}

func formatThreadCard(v any) string {
	card := v.(threadCard)
	var sb strings.Builder
	title := termtext.Line(card.Title)
	if title == "" {
		title = "(untitled)"
	}
	fmt.Fprintf(&sb, "%s\n  Conversation ID: %s\n", title, card.ConversationID)
	if card.ParentConversationID != nil {
		fmt.Fprintf(&sb, "  Parent: %s\n", termtext.Line(*card.ParentConversationID))
	}
	if card.ParentCheck != nil {
		sb.WriteString("  " + card.ParentCheck.text())
	}
	if card.Task != nil {
		fmt.Fprintf(&sb, "  Task: %s\n", card.Task.said())
	}
	for _, agent := range card.Agents {
		fmt.Fprintf(&sb, "  Agent started for it: %s (%s)\n", termtext.Line(agent.Name), termtext.Line(stateWord(agent.State)))
	}
	for _, thread := range card.Threads {
		state := "open"
		if thread.Resolved {
			state = "resolved"
		}
		fmt.Fprintf(&sb, "  Thread under it: %s (%s, %s)\n", termtext.Line(thread.Title), termtext.Line(thread.ConversationID), state)
	}
	if line := card.DroppedOrMoved; line != nil {
		fmt.Fprintf(&sb, "  Its agent said %s: %s (message %s", line.Line, termtext.Line(line.Value), termtext.Line(line.MessageID))
		if !line.Holds {
			sb.WriteString("; the person wrote after it")
		}
		sb.WriteString(")\n")
	}
	if card.Resolved {
		sb.WriteString("  This thread is resolved.\n")
	}
	if len(card.Owed) > 0 {
		sb.WriteString("Owed now:\n")
		for _, owed := range card.Owed {
			fmt.Fprintf(&sb, "  - %s\n", owed.said())
		}
	} else if len(card.CannotTell) == 0 {
		sb.WriteString("Nothing is owed now.\n")
	}
	if len(card.CannotTell) > 0 {
		sb.WriteString("Cannot tell now:\n")
		for _, untold := range card.CannotTell {
			fmt.Fprintf(&sb, "  - %s: %s\n", untold.Kind, termtext.Line(untold.Why))
		}
	}
	return sb.String()
}

func (t *cardTask) said() string {
	item := termtext.Line(t.Item)
	switch t.Read {
	case taskNoReader:
		return item + " (the organization names no Task reader)"
	case taskNotFound:
		return item + " (the Task system has no such item)"
	case taskReadFails:
		return item + " (its state cannot be told now)"
	}
	said := fmt.Sprintf("%s, %s: %s", item, *t.State, termtext.Line(*t.Name))
	if t.WaitsForPerson {
		said += " (it waits for the person)"
	}
	if t.Reason != nil {
		said += ". " + termtext.Line(*t.Reason)
	}
	return said
}

func (o owedThing) said() string {
	id, name := termtext.Line(o.ID), termtext.Line(o.Name)
	switch o.Kind {
	case owedQuestion:
		return "an answer to the open question " + id
	case owedTask:
		return "the Task " + id + ", which is in progress"
	case owedPoint:
		return "the point " + name
	case owedAgent:
		return "the work of " + id + ", which runs"
	}
	return "the open thread under it, " + name + " (" + id + ")"
}
