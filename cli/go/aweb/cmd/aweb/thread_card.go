package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// A thread's card (docs/mail-and-chat.md, "A thread's card"): what the thread
// is about, and what is owed in it now. One rule counts what is owed
// (threadTree.debts): a thread is open exactly while something is owed in it.
// The card only reads: it sends nothing, marks nothing read and refuses
// nothing.

// What a read of the thread's Task came to. Of a Task that is the matter of a
// newer thread (threadTree.holder) nothing is read.
const (
	taskRead      = "read"
	taskNoReader  = "no_reader"
	taskNotFound  = "not_found"
	taskReadFails = "failed"
	taskElsewhere = "elsewhere"
)

// The kinds of what is owed in a thread, and of what could not be told.
const (
	owedQuestion = "question"
	owedMessage  = "message"
	owedTask     = "task"
	owedPoint    = "point"
	owedAgent    = "agent"
	owedThread   = "thread"
)

type threadCard struct {
	ConversationID string `json:"conversation_id"`
	Title          string `json:"title"`
	// Resolved is the thread's state by its last resolve or reopen. What is
	// owed does not change it.
	Resolved bool `json:"resolved"`
	// Open is the thread's state by the count: true while something is owed
	// in it, and nil when nothing is and something cannot be told.
	Open *bool `json:"open"`
	// Archived: the person resolved it, and said nothing in it since.
	Archived             bool              `json:"archived"`
	ParentConversationID *string           `json:"parent_conversation_id"`
	ParentCheck          *parentCheckState `json:"parent_check,omitempty"`
	Task                 *cardTask         `json:"task"`
	Question             *cardQuestion     `json:"question"`
	// Message is the person's newest message, until the agent's turn on it
	// ends.
	Message *cardMessage `json:"message"`
	// OpenPoints are the points of the thread's own list that are not done.
	OpenPoints []string     `json:"open_points"`
	Agents     []cardAgent  `json:"agents"`
	Threads    []cardThread `json:"threads"`
	Owed       []owedThing  `json:"owed"`
	// DroppedOrMoved is the agent's newest dropped or moved line, or null
	// (personSide.escape). In a thread that moved, nothing is owed. A dropped
	// line changes nothing.
	DroppedOrMoved *threadEscape `json:"dropped_or_moved"`
	// CannotTell is what could not be read: a thread with nothing in Owed and
	// something here is not a thread in which nothing is owed.
	CannotTell []untoldThing `json:"cannot_tell"`
	// withPerson: the person is in the thread, and is not the reader.
	// personUnknown: who the person is, was not found.
	withPerson, personUnknown bool
	// reopened: Message is the person's reopen.
	reopened bool
}

// cardTask is the item that the thread's Task line names. Name, State, Step
// and Reason are there only when Read is "read". Step is the name of its first
// step in progress. HeldBy is the thread whose matter the Task is, when Read is
// "elsewhere".
type cardTask struct {
	Item           string  `json:"item"`
	Read           string  `json:"read"`
	Name           *string `json:"name"`
	State          *string `json:"state"`
	Step           *string `json:"step"`
	WaitsForPerson bool    `json:"waits_for_person"`
	Reason         *string `json:"reason"`
	HeldBy         *string `json:"held_by"`
	// why says what made its read fail.
	why string
}

type cardMessage struct {
	MessageID string `json:"message_id"`
}

// cardQuestion is the thread's open question. Of an ask of several, Parts has
// each with its choices, Choices is empty and Text says them all.
type cardQuestion struct {
	MessageID string               `json:"message_id"`
	Text      *string              `json:"text"`
	Choices   []string             `json:"choices"`
	Parts     []threadQuestionPart `json:"parts,omitempty"`
}

// cardAgent is an agent that was started for the thread. State and Runs are
// nil when they are not known: its start is still on its way, or nothing says
// its state.
type cardAgent struct {
	Name  string  `json:"name"`
	State *string `json:"state"`
	Runs  *bool   `json:"runs"`
}

// cardThread is a thread under it: Open and Resolved as in threadCard.
type cardThread struct {
	ConversationID string `json:"conversation_id"`
	Title          string `json:"title"`
	Open           *bool  `json:"open"`
	Resolved       bool   `json:"resolved"`
}

// owedThing is one thing that is owed. ID is the question's or the person's
// message, the Task's item, the agent's name or the thread's conversation; a
// point has none. Name is what a person calls it.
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

func newThreadCardCommand() *cobra.Command {
	var conversationID string
	var within time.Duration
	var turn bool
	command := &cobra.Command{
		Use:   "card --conversation-id <id>",
		Short: "What a thread of yours is about, and what is owed in it now",
		Long: "What a thread of yours is about, and what is owed in it now: its title, its parent, its Task,\n" +
			"the open question, the agents started for it, and the threads under it that you are in.\n\n" +
			"Owed is an open question to the person, a message of the person until your turn on it ends, a\n" +
			"Task in progress (or, where no Task is read, an open point), an agent started for the thread\n" +
			"that runs, and a thread under it in which something is owed. In a thread that moved, or that\n" +
			"the person archived, nothing is. What could not be read is said apart, and is never counted\n" +
			"as done.\n\n" +
			"It only reads: it sends nothing, marks nothing read, and refuses nothing.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if conversationID = strings.TrimSpace(conversationID); conversationID == "" {
				return usage("give the thread: --conversation-id <id>")
			}
			if within < 0 {
				return usage("--within is a time to wait, as 2s")
			}
			ctx := commandContext(cmd)
			if within > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, within)
				defer cancel()
			}
			if turn {
				if home, err := selectedMessagingHome(cmd); err != nil || !agentMayCloseThreads(home) {
					return errors.Join(err, printOutput(cmd, turnCard{}, formatTurnCard))
				}
			}
			c, err := newMessagingClient(ctx, cmd, keysForReading)
			if err != nil {
				return err
			}
			defer c.Close()
			card, reads, err := readThreadCard(ctx, c, conversationID)
			if err != nil {
				return err
			}
			if turn {
				return printOutput(cmd, turnCardOf(card, reads), formatTurnCard)
			}
			return printOutput(cmd, card, formatThreadCard)
		},
	}
	command.Flags().StringVar(&conversationID, "conversation-id", "", "The thread")
	command.Flags().DurationVar(&within, "within", 0, "Wait at most this long: what was not read by then is said as not known")
	command.Flags().BoolVar(&turn, "turn", false, "The short form that the stream bridge gives an agent at a turn's start; empty where threads do not close by themselves")
	_ = command.Flags().MarkHidden("turn")
	return command
}

// cardReads are the reads of a card that need nothing of its thread, started
// beside the read of the thread.
type cardReads struct {
	organisation func() (*orgDefinition, error)
	agents       func() ([]statusRow, error)
	// newest is the first page of the agent's threads, as the service lists
	// them (listMailThreadRows).
	newest func() (*awid.ConversationsResponse, error)
	// folder is the organisation's, or "", and self the agent's name.
	folder, self string
}

// startCardReads starts the reads of the organisation of c's agent, that of
// its newest threads, and that of the person, whom c then knows.
func startCardReads(ctx context.Context, c messaging) cardReads {
	record, recordErr := agentRecordOf(c.Home)
	folder, folderErr := cardFolder(record, recordErr)
	reads := cardReads{
		folder: folder,
		organisation: started(ctx, func() (*orgDefinition, error) {
			if folderErr != nil {
				return nil, folderErr
			}
			return organisationOf(ctx, folder)
		}),
		agents: started(ctx, func() ([]statusRow, error) {
			if folderErr != nil {
				return nil, folderErr
			}
			return agentsNow(ctx, folder)
		}),
		newest: started(ctx, func() (*awid.ConversationsResponse, error) {
			return listMailThreadRows(ctx, c, childPageSize, "")
		}),
	}
	if record != nil {
		reads.self = record.Instance
	}
	started(ctx, func() (string, error) { return c.threadPersonID(ctx), nil })
	return reads
}

// readThreadCard reads the thread and its card. Only a thread that cannot be
// read is an error.
func readThreadCard(ctx context.Context, c messaging, conversationID string) (threadCard, cardReads, error) {
	reads := startCardReads(ctx, c)
	fetched := fetchConversation(ctx, c, conversationID)
	rows, state, err := checkThread(ctx, c, conversationID, fetched, reads.indexed(conversationID))
	if err != nil {
		return threadCard{}, reads, err
	}
	return cardOf(ctx, c, conversationID, rows, state, reads), reads, nil
}

// indexed is the row of the thread conversationID among the agent's newest
// threads, or nil: its reader then looks for it.
func (r cardReads) indexed(conversationID string) *awid.ConversationItem {
	page, err := r.newest()
	if err != nil {
		return nil
	}
	for i := range page.Conversations {
		if page.Conversations[i].ConversationID == conversationID {
			return &page.Conversations[i]
		}
	}
	return nil
}

// cardOf is the card of the thread conversationID, whose whole mail is rows
// and whose state is state. The senders of its mails are checked one at a
// time; a read that checks none runs beside the others.
func cardOf(ctx context.Context, c messaging, conversationID string, rows []awid.InboxMessage, state threadState, reads cardReads) threadCard {
	known := c.threadPersonID(ctx)
	person, pair := resolveThreadPersonID(rows, known), state.partyPair()
	root := countedThreadOf(conversationID, threadTitle(rows, threadLines(known, pair, c.identity())), rows, state, person, c.identity(), time.Now())
	readItem := func(item string) cardTask { return readCardTask(ctx, reads.organisation, item) }
	// The thread's own Task is most often its own matter: it is read at once.
	own := started(ctx, func() (cardTask, error) {
		if root.task == "" {
			return cardTask{}, nil
		}
		return readItem(root.task), nil
	})
	tree := &threadTree{self: reads.self}
	withPerson := agentThreadWithPerson(c, rows, person)
	threads, untold := readThreadsUnder(ctx, c, root, person, withPerson, reads.newest)
	tree.threads = threads
	parents := map[string]string{}
	for _, thread := range threads[1:] {
		parents[thread.id] = thread.parent
	}
	if loop, _ := walkThreadParents(ctx, c, conversationID, state.ParentConversationID, parents, parentByRow); loop {
		state.dropLoopParent()
	}
	tree.readTasks(tree.tasksToRead(root), func(item string) cardTask {
		if item != root.task {
			return readItem(item)
		}
		task, err := own()
		if err != nil {
			return cardTask{Item: item, Read: taskReadFails, why: untoldWhy(err)}
		}
		return task
	})
	tree.agents, tree.agentsErr = reads.agents()

	card := threadCard{
		ConversationID: conversationID,
		Title:          root.title,
		Resolved:       state.Resolved,
		Archived:       root.archived,
		ParentCheck:    state.ParentCheck,
		OpenPoints:     append([]string{}, root.points...),
		Threads:        []cardThread{},
		withPerson:     withPerson,
		personUnknown:  person == "",
		reopened:       root.reopened,
	}
	if root.escape.Line != "" {
		card.DroppedOrMoved = &root.escape
	}
	if state.ParentConversationID != "" {
		card.ParentConversationID = &state.ParentConversationID
	}
	if open := state.open(); open != nil {
		card.Question = &cardQuestion{MessageID: open.MessageID, Text: open.Text, Choices: open.Choices, Parts: open.Parts}
	}
	if root.message != "" {
		card.Message = &cardMessage{MessageID: root.message}
	}
	if root.task != "" {
		card.Task = tree.cardTask(root)
	}
	card.Agents, _ = tree.agentsFor(conversationID)
	for _, thread := range tree.under(conversationID) {
		card.Threads = append(card.Threads, cardThread{ConversationID: thread.id, Title: thread.title, Open: opens(tree.debts(thread)), Resolved: thread.resolved})
	}
	card.Owed, card.CannotTell = tree.debts(root)
	if root.movedTo() == "" && !root.archived {
		card.CannotTell = append(card.CannotTell, untold...)
	}
	card.Open = opens(card.Owed, card.CannotTell)
	return card
}

// movedTo is the thread that the card's matter moved to, or "".
func (c threadCard) movedTo() string {
	if c.DroppedOrMoved == nil {
		return ""
	}
	return c.DroppedOrMoved.movedTo()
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
func readCardTask(ctx context.Context, organisation func() (*orgDefinition, error), item string) cardTask {
	task := cardTask{Item: item, Read: taskNoReader}
	definition, err := organisation()
	if err == nil && (definition == nil || len(definition.TaskReader) == 0) {
		return task
	}
	var found *taskItem
	if err == nil {
		found, err = readTask(ctx, definition.TaskReader, item)
	}
	switch {
	case err != nil:
		task.Read, task.why = taskReadFails, untoldWhy(err)
	case found == nil:
		task.Read = taskNotFound
	default:
		task.Read, task.Name, task.State, task.Step = taskRead, &found.Name, &found.State, found.step()
		task.WaitsForPerson, task.Reason = found.WaitsForPerson, found.Reason
	}
	return task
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
		fmt.Fprintf(&sb, "  Thread under it: %s (%s, %s)\n", termtext.Line(thread.Title), termtext.Line(thread.ConversationID), openSaid(thread.Open))
	}
	if line := card.DroppedOrMoved; line != nil {
		fmt.Fprintf(&sb, "  Its agent said %s: %s (message %s", line.Line, termtext.Line(line.Value), termtext.Line(line.MessageID))
		if !line.Holds {
			sb.WriteString("; the person wrote after it")
		}
		sb.WriteString(")\n")
	}
	if card.Archived {
		sb.WriteString("  The person archived this thread.\n")
	} else if card.Resolved {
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

// openSaid is a thread's state by the count, in the text of a command.
func openSaid(open *bool) string {
	switch {
	case open == nil:
		return "state not known"
	case *open:
		return "open"
	}
	return "closed"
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
	case taskElsewhere:
		return item + " (the matter of thread " + termtext.Line(*t.HeldBy) + ")"
	}
	said := fmt.Sprintf("%s, %s: %s", item, *t.State, termtext.Line(*t.Name))
	if t.Step != nil {
		said += ". Now: " + termtext.Line(*t.Step)
	}
	if t.WaitsForPerson {
		said += " (it waits for the person)"
	}
	if t.Reason != nil {
		said += ". " + termtext.Line(*t.Reason)
	}
	return said
}

func (o owedThing) said() string {
	id, name := termtext.Line(o.ID), cutText(termtext.Line(o.Name), nameMax)
	switch o.Kind {
	case owedQuestion:
		return "an answer to the open question " + id
	case owedMessage:
		return "an answer to the person's message " + id
	case owedTask:
		return "the Task " + id + ", which is in progress"
	case owedPoint:
		return "the point " + name
	case owedAgent:
		return "the work of " + id + ", which runs"
	}
	return "the open thread under it, " + name + " (" + id + ")"
}
