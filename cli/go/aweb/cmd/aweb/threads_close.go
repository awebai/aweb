package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// Threads that close by themselves (docs/mail-and-chat.md, "Threads that close
// by themselves"). An organisation switches it on in its aweb-org.yaml
// (`rules: { threads-close-by-themselves: true }`). A thread with the person is
// then open exactly while something is owed in it (threadTree.debts), and no act of an
// agent closes it or keeps it open: those acts are refused here. With the
// switch off, nothing here refuses, and nothing is read for it.

// threadsCloseKey is the switch's key in the organisation's file.
const threadsCloseKey = "threads-close-by-themselves"

const (
	codeThreadClosesByItself = "thread_closes_by_itself"
	codeThreadArchived       = "thread_archived"
	codeThreadMoved          = "thread_moved"
	codeThreadClosed         = "thread_closed"
	codeThreadOtherTask      = "thread_other_task"
)

// threadsClose reports whether the organisation of folder has the switch on.
// A file without the key's name is off with no further read, and one that
// cannot be read, or is not valid, counts as off: a thread's state is then said
// by its agent, as before.
func threadsClose(ctx context.Context, folder string) bool {
	if !mayCloseThreads(folder) {
		return false
	}
	definition, err := (&coordinator{folder: folder}).definition(ctx)
	return err == nil && definition.ThreadsCloseByThemselves
}

// mayCloseThreads reports whether the organisation's file of folder has the
// switch's name in it.
func mayCloseThreads(folder string) bool {
	if folder == "" {
		return false
	}
	source, err := os.ReadFile(filepath.Join(folder, orgDefinitionFile))
	return err == nil && bytes.Contains(source, []byte(threadsCloseKey))
}

// switchLine is the switch, on, in the text of the organisation's file, as the
// stream bridge reads it too (threadsClose of its stream-bridge.mjs).
var switchLine = regexp.MustCompile(`(?im)^[^#\n]*\b` + threadsCloseKey + `["']?\s*:\s*true\b`)

// saysThreadsClose reports whether the text of folder's file has the switch on:
// for a card whose time ended before the file was read as a whole.
func saysThreadsClose(folder string) bool {
	if folder == "" {
		return false
	}
	source, err := os.ReadFile(filepath.Join(folder, orgDefinitionFile))
	return err == nil && switchLine.Match(source)
}

// agentThreadsClose is threadsClose of the organisation of the agent whose
// seat home is home. A home that is no agent's has no organisation: off.
func agentThreadsClose(ctx context.Context, home standinghome.Home) bool {
	record, err := agentRecordOf(home)
	return err == nil && threadsClose(ctx, record.folder())
}

// agentMayCloseThreads is agentThreadsClose as far as the file's text says it,
// with no read of the organisation: false is certain.
func agentMayCloseThreads(home standinghome.Home) bool {
	record, err := agentRecordOf(home)
	return err == nil && mayCloseThreads(record.folder())
}

// checkAgentCloses refuses what, an agent's own act that would close its
// thread with the person or keep it open (`mail resolve`, a waiting or an idle
// line), where threads close by themselves. It asks nothing of a person's act,
// nor of a thread that the person is not in or whose person is not known.
func checkAgentCloses(ctx context.Context, c messaging, conversationID, what string, rows []awid.InboxMessage) error {
	if c.person != nil || !agentThreadsClose(ctx, c.Home) || !agentThreadWithPerson(c, rows, resolveThreadPersonID(rows, c.threadPersonID(ctx))) {
		return nil
	}
	return closesByItselfRefusal(what, conversationID)
}

// checkRowCloses is checkAgentCloses from the thread's row alone, before the
// thread is read. It refuses only when the row names the person: else the whole
// thread says whether they are in it.
func checkRowCloses(ctx context.Context, c messaging, conversationID, what string) error {
	if c.person != nil || !agentThreadsClose(ctx, c.Home) {
		return nil
	}
	person, self := c.threadPersonID(ctx), c.identity()
	if person == "" || person == self.stableID || person == self.did || findConversationWithPeer(ctx, c, conversationID, person) == nil {
		return nil
	}
	return closesByItselfRefusal(what, conversationID)
}

// agentThreadWithPerson reports whether rows, the mail of a thread of c, is
// with person, and c is not the person itself.
func agentThreadWithPerson(c messaging, rows []awid.InboxMessage, person string) bool {
	self := c.identity()
	return person != "" && self.stableID != person && self.did != person && personInThread(rows, person)
}

// checkLineCloses is checkWordCloses of body, an agent's mail into
// conversationID, when it is a state line. A new thread has nothing to close.
func checkLineCloses(ctx context.Context, c messaging, body, conversationID string) error {
	word, _, _, ok := stateLineOf(body)
	if !ok || conversationID == unknownConversation {
		return nil
	}
	return checkWordCloses(ctx, c, word, conversationID)
}

// closesThread reports whether the state line of word says how a thread ends,
// or that it goes on with nobody at work in it. working and read do not.
func closesThread(word string) bool { return word == "waiting" || word == "idle" }

// checkWordCloses is checkAgentCloses of an agent's state line of word into
// conversationID. It reads the thread only for a word that closesThread.
func checkWordCloses(ctx context.Context, c messaging, word, conversationID string) error {
	if !closesThread(word) || c.person != nil || !agentThreadsClose(ctx, c.Home) {
		return nil
	}
	what := "state: " + word
	if err := checkRowCloses(ctx, c, conversationID, what); err != nil {
		return err
	}
	rows, _, err := readThread(ctx, c, conversationID, nil)
	if err != nil {
		return err
	}
	return checkAgentCloses(ctx, c, conversationID, what, rows)
}

// closesByItselfRefusal refuses what in a thread with the person. It names the
// command that lists what is owed, and reads none of it: what is owed changes
// nothing in the refusal.
func closesByItselfRefusal(what, conversationID string) error {
	return refuse(codeThreadClosesByItself, "%s is not for a thread with the person. A thread closes by itself when nothing is owed. To keep it open, ask a question (aweb thread ask --conversation-id %s) or name its Task (aweb mail send --conversation-id %s --task <slug>). aweb thread card --conversation-id %s says what is owed now; nothing was sent",
		what, conversationID, conversationID, conversationID)
}

// checkStands refuses what, a mail of the agent, in a thread that the person
// archived, or whose matter moved, where threads close by themselves: the person
// would not see it there.
func (t personThread) checkStands(ctx context.Context, what string) error {
	if !agentThreadsClose(ctx, t.c.Home) {
		return nil
	}
	side := personSideOf(t.conversationID, t.rows, t.person, t.state.partyPair(), t.c.identity(), time.Now())
	if side.archived {
		parent := "none"
		if t.state.ParentConversationID != "" {
			parent = t.state.ParentConversationID
		}
		r := refuse(codeThreadArchived, "the person archived this thread, and would not see %s in it. Open a new thread under the same parent: aweb thread open --title \"<title>\" --parent %s --task <slug|none>; nothing was sent", what, parent)
		r.fields = map[string]any{"parent_conversation_id": nullable(t.state.ParentConversationID)}
		return r
	}
	if moved := side.movedTo(); moved != "" {
		r := refuse(codeThreadMoved, "the matter of this thread moved to thread %s, and the person would not see %s here. Send it there, with --conversation-id %s; nothing was sent", moved, what, moved)
		r.fields = map[string]any{"moved_to": moved}
		return r
	}
	return nil
}

// checkSpawnForThread refuses a start for a thread that is closed by the
// count, and a start on another Task than the thread's, where threads close by
// themselves. It refuses nothing that it cannot tell: not when card is nil
// (readSpawnCard), nor when what is owed in the thread cannot be told whole.
func checkSpawnForThread(card *threadCard, p forThreadParsed) error {
	if card == nil {
		return nil
	}
	if card.Task != nil && p.doing != "" && p.task != "" && p.task != card.Task.Item {
		r := refuse(codeThreadOtherTask, "the Task of thread %s is %s, not %s. Give --for-task %s, or open a thread for %s and start the agent for that one; nothing was started",
			card.ConversationID, card.Task.Item, p.task, card.Task.Item, p.task)
		r.fields = map[string]any{"task": card.Task.Item}
		return r
	}
	if card.Open == nil || *card.Open {
		return nil
	}
	why := "nothing is owed in it"
	switch {
	case card.movedTo() != "":
		why = "its matter moved to thread " + card.movedTo() + ", so start the agent for that one"
	case card.Archived:
		why = "the person archived it"
	case card.Task != nil && card.Task.HeldBy != nil:
		why = "its Task " + card.Task.Item + " is the matter of thread " + *card.Task.HeldBy + ", so start the agent for that one"
	case card.Task != nil && card.Task.State != nil:
		why = "its Task " + card.Task.Item + " is not in progress (" + *card.Task.State + ")"
	}
	r := refuse(codeThreadClosed, "thread %s is closed: %s. Open a thread for the work (aweb thread open --title \"<title>\" --parent <conversation_id|none> --task <slug>), or name this one's Task, one that is in progress (aweb mail send --conversation-id %s --task <slug>); nothing was started",
		card.ConversationID, why, card.ConversationID)
	r.fields = map[string]any{"for_thread": card.ConversationID}
	return r
}

// spawnCardTime is how long a start waits for the card of its thread.
const spawnCardTime = "15s"

// readSpawnCard gives the card of the thread that an agent is started for.
// When nil, defaultReadSpawnCard is used; tests may set this hook.
var readSpawnCard func(ctx context.Context, conversationID string) *threadCard

// defaultReadSpawnCard is the card, as the identity that starts the agent reads
// it, or nil: where threads do not close by themselves, in a thread that is not
// with the person, and when that identity cannot read the thread now.
func defaultReadSpawnCard(ctx context.Context, conversationID string) *threadCard {
	var out, errOut bytes.Buffer
	if runCLIContext(ctx, []string{"--json", "thread", "card", "--turn", "--within", spawnCardTime, "--conversation-id", conversationID}, &out, &errOut) != 0 {
		return nil
	}
	var answer turnCard
	if json.Unmarshal(out.Bytes(), &answer) != nil {
		return nil
	}
	return answer.Card
}

// turnCard is the answer of `thread card --turn`: what the stream bridge asks
// at the start and at the end of an agent's turn on a mail of its thread.
// ThreadsClose is the organisation's switch, and nothing else. Card is there only
// for a thread with the person, where threads close by themselves: with the
// switch on and no Card, what is owed cannot be told. Text is the card in the few lines that an agent gets, and Brief
// its Task and what is owed in one line, which the bridge keeps from a turn's
// end: the card of the next turn's start has less time.
type turnCard struct {
	ThreadsClose bool        `json:"threads_close_by_themselves"`
	Text         string      `json:"text,omitempty"`
	Brief        string      `json:"brief,omitempty"`
	Card         *threadCard `json:"card,omitempty"`
}

// turnCardOf is the answer for card, of an agent whose organisation is read by
// reads.
func turnCardOf(card threadCard, reads cardReads) turnCard {
	definition, err := reads.organisation()
	on := err == nil && definition != nil && definition.ThreadsCloseByThemselves
	if errors.Is(err, context.DeadlineExceeded) {
		on = saysThreadsClose(reads.folder)
	}
	switch {
	case !on:
		return turnCard{}
	case card.personUnknown:
		return turnCard{ThreadsClose: true, Text: card.turnText()}
	case !card.withPerson:
		return turnCard{ThreadsClose: true}
	}
	return turnCard{ThreadsClose: true, Text: card.turnText(), Brief: card.brief(), Card: &card}
}

// owedBeside is what is owed in the card's thread beside the person's message,
// which the agent's turn answers: that one is owed until the turn's end.
func (c threadCard) owedBeside() string {
	var owed []string
	for _, thing := range c.Owed {
		if thing.Kind != owedMessage {
			owed = append(owed, thing.said())
		}
	}
	return cmp.Or(strings.Join(owed, "; "), "nothing")
}

// brief is the card's Task and what is owed, in one line.
func (c threadCard) brief() string {
	said := "Owed: " + c.owedBeside()
	if c.Task != nil {
		said = "Task " + c.Task.said() + ". " + said
	}
	return said
}

func formatTurnCard(v any) string { return v.(turnCard).Text }

// turnText is the card in the few lines that an agent gets at the start of its
// turn.
func (c threadCard) turnText() string {
	var text strings.Builder
	line := func(name, value string) { fmt.Fprintf(&text, "%s: %s\n", name, value) }
	line("Thread", cmp.Or(cutText(termtext.Line(c.Title), nameMax), "(untitled)"))
	if c.ParentConversationID != nil {
		line("Under thread", termtext.Line(*c.ParentConversationID))
	}
	if c.Task != nil {
		line("Task", c.Task.said())
	}
	line("Owed now, beside your answer", c.owedBeside())
	var untold []string
	for _, thing := range c.CannotTell {
		untold = append(untold, thing.Kind+" ("+cutText(termtext.Line(thing.Why), nameMax)+")")
	}
	if len(untold) > 0 {
		line("Not known now", strings.Join(untold, "; "))
	}
	if moved := c.movedTo(); moved != "" {
		line("Its matter moved to thread", termtext.Line(moved))
	}
	if c.reopened {
		text.WriteString("The person reopened this thread, and wrote nothing else.\n")
	}
	text.WriteString(threadsCloseRule + "\n")
	return text.String()
}

// threadsCloseRule is what an agent is told of its threads with the person.
const threadsCloseRule = "The thread closes by itself when nothing is owed: send no resolve, no waiting state and no idle state. To keep it open, ask a question or name its Task."
