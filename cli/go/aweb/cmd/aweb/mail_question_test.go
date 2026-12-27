package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// threadRun is a run's answer that has a thread.
type threadRun struct {
	MessageID      string              `json:"message_id"`
	ConversationID string              `json:"conversation_id"`
	Messages       []awid.InboxMessage `json:"messages"`
	Thread         threadState         `json:"thread"`
}

func (r commandRun) thread(t *testing.T) threadRun {
	t.Helper()
	if r.exit != 0 {
		t.Fatalf("exit %d: %s %s", r.exit, r.stdout, r.stderr)
	}
	var out threadRun
	if err := json.Unmarshal(r.stdout, &out); err != nil {
		t.Fatalf("answer %s: %v", r.stdout, err)
	}
	return out
}

func (r commandRun) refused(t *testing.T, code string) {
	t.Helper()
	if r.exit == 0 || !strings.Contains(string(r.stdout), `"code":"`+code+`"`) {
		t.Fatalf("exit %d: %s; want %s", r.exit, r.stdout, code)
	}
}

// personAndHelper is a person and their agent "helper" on the real service:
// the mail command of each, and the check that both read the same of a thread.
func personAndHelper(t *testing.T, ctx context.Context) (w personTeamWorld, agent, person func(...string) commandRun, both func(conversation, resolvedBy string, questions ...threadQuestion)) {
	t.Helper()
	return personAndHelperIn(t, ctx, newPersonTeamWorld(t, ctx))
}

// personAndHelperIn is personAndHelper in the world start, which nobody has
// connected to yet.
func personAndHelperIn(t *testing.T, ctx context.Context, start personTeamWorld) (w personTeamWorld, agent, person func(...string) commandRun, both func(conversation, resolvedBy string, questions ...threadQuestion)) {
	t.Helper()
	w = start.connected(t, ctx)
	prompts := new(int)
	w.asPerson(t, prompts)
	t.Chdir(canonicalDir(t))
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, seat, "helper")
	agent = func(args ...string) commandRun {
		return runCommandLine(t, w.op.stack.TXTResolver(), seat.Root, append([]string{"mail"}, args...)...)
	}
	// The person's read of a parent line checks the agent's ID against the
	// registry of the agent's domain, which the test stack's DNS names.
	resolver := w.op.stack.TXTResolver()
	person = func(args ...string) commandRun {
		defer withTeamServiceResolver(resolver)()
		return w.personRun(t, prompts, append([]string{"mail"}, args...)...)
	}
	both = func(conversation, resolvedBy string, questions ...threadQuestion) {
		t.Helper()
		want := threadState{Resolved: resolvedBy != "", ResolvedBy: resolvedBy, Questions: append([]threadQuestion{}, questions...)}
		for who, run := range map[string]commandRun{"agent": agent("show", "--conversation-id", conversation, "--limit", "1"), "person": person("show", "--conversation-id", conversation)} {
			if got := run.thread(t).Thread; !reflect.DeepEqual(got, want) {
				t.Fatalf("the %s reads %+v; want %+v", who, got, want)
			}
		}
	}
	return w, agent, person, both
}

// An agent sets, clears, and updates a thread's parent on the real service via
// mail send --parent (new thread, conversation-id only, conversation-id with
// body) and mail ask --parent; both participants read parent_conversation_id
// and hidden unread counts consistently.
func TestAgentThreadParentSendAndAsk(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, person, _ := personAndHelper(t, ctx)

	parent1 := agent("send", "--to-did", w.person.Person.StableID, "--subject", "Parent 1", "--body", "Top thread 1.").thread(t).ConversationID
	parent2 := agent("send", "--to-did", w.person.Person.StableID, "--subject", "Parent 2", "--body", "Top thread 2.").thread(t).ConversationID
	// Drain initial unread mail for the person.
	_ = person("inbox").inbox(t)

	// 1. New thread with --parent sends "parent: <id>" FIRST and then the message.
	child := agent("send", "--to-did", w.person.Person.StableID, "--subject", "Child", "--body", "Work starts.", "--parent", parent1).thread(t)
	shown := person("show", "--conversation-id", child.ConversationID).thread(t)
	if len(shown.Messages) != 2 || shown.Messages[0].Body != "parent: "+parent1 || shown.Messages[1].Body != "Work starts." {
		t.Fatalf("child messages: %+v", shown.Messages)
	}
	if shown.Thread.ParentConversationID != parent1 {
		t.Fatalf("person reads parent %q, want %q", shown.Thread.ParentConversationID, parent1)
	}
	if got := agent("show", "--conversation-id", child.ConversationID).thread(t).Thread.ParentConversationID; got != parent1 {
		t.Fatalf("agent reads parent %q, want %q", got, parent1)
	}
	// Plain `mail threads` (no --state) and `mail inbox --count-only` exclude the hidden parent line.
	var countOut struct {
		UnreadCount int `json:"unread_count"`
	}
	if r := person("inbox", "--count-only"); r.exit != 0 || json.Unmarshal(r.stdout, &countOut) != nil || countOut.UnreadCount != 1 {
		t.Fatalf("person inbox --count-only: exit=%d stdout=%s (want 1)", r.exit, r.stdout)
	}
	var plainThreads awid.ConversationsResponse
	if r := person("threads"); r.exit != 0 || json.Unmarshal(r.stdout, &plainThreads) != nil {
		t.Fatalf("person plain threads: exit=%d stdout=%s", r.exit, r.stdout)
	}
	for _, item := range plainThreads.Conversations {
		if item.ConversationID == child.ConversationID {
			if item.UnreadCount != 1 || item.LastMessagePreview != "Work starts." {
				t.Fatalf("plain threads child summary: unread=%d preview=%q, want (1, %q)", item.UnreadCount, item.LastMessagePreview, "Work starts.")
			}
		}
	}

	// 2. --conversation-id with --parent none and no body sends only the parent line and clears parent_conversation_id.
	cleared := agent("send", "--conversation-id", child.ConversationID, "--parent", "none").thread(t)
	if cleared.ConversationID != child.ConversationID {
		t.Fatalf("cleared conversation_id=%q, want %q", cleared.ConversationID, child.ConversationID)
	}
	if got := person("show", "--conversation-id", child.ConversationID).thread(t).Thread.ParentConversationID; got != "" {
		t.Fatalf("parent after none: %q, want empty", got)
	}

	// 3. --conversation-id with body and --parent sends the message and then the parent line.
	_ = agent("send", "--conversation-id", child.ConversationID, "--body", "Re-parented.", "--parent", parent2).thread(t)
	reparented := person("show", "--conversation-id", child.ConversationID).thread(t)
	if reparented.Thread.ParentConversationID != parent2 {
		t.Fatalf("parent after re-parent: %q, want %q", reparented.Thread.ParentConversationID, parent2)
	}

	// 4. mail ask --subject ... --parent sends the parent line first and then the question; question stays open.
	asked := agent("ask", "--subject", "Approve", "--body", "Sign off?", "--choice", "Yes", "--choice", "No", "--parent", parent1).thread(t)
	if asked.Thread.ParentConversationID != parent1 {
		t.Fatalf("ask thread parent %q, want %q", asked.Thread.ParentConversationID, parent1)
	}
	if len(asked.Thread.Questions) != 1 || asked.Thread.Questions[0].State != questionOpen {
		t.Fatalf("ask question state: %+v, want open", asked.Thread.Questions)
	}
}

// An agent asks its person, on the real service: both read the same of the
// question, from its asking to its answer, and of one withdrawn.
func TestAgentAsksItsPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, person, both := personAndHelper(t, ctx)

	// An agent with no person leaves its question unsent.
	w.agentRun(t, "mail", "ask", "--subject", "Colour", "--body", "Which?", "--choice", "Red").refused(t, "no_person")
	if got := person("inbox").inbox(t); len(got.Messages) != 0 {
		t.Fatalf("a refused question was sent: %+v", got.Messages)
	}

	questionText := "The page needs one colour."
	ask := agent("ask", "--subject", "Colour", "--body", questionText, "--choice", "Red", "--choice", "Blue <é>")
	asked := ask.thread(t)
	t.Logf("ask JSON: %s", ask.stdout)
	conversation := asked.ConversationID
	question := threadQuestion{MessageID: asked.MessageID, To: w.person.Person.StableID, V: 2, Text: &questionText, Choices: []string{"Red", "Blue <é>"}, State: questionOpen}
	both(conversation, "", question)
	got := message(t, person("inbox").inbox(t), asked.MessageID)
	if got.Body != "The page needs one colour.\n\n1. Red\n2. Blue <é>\n" || got.VerificationStatus != awid.Verified {
		t.Fatalf("the person received %+v", got)
	}
	shown := func(messages ...awid.InboxMessage) string {
		return formatMailInbox(&awid.InboxResponse{Messages: messages}, inboxContinuation{mailSelection: mailSelection{team: w.op.teamID}})
	}
	if text := shown(got); !strings.Contains(text, "To answer the question, run this with the number of your choice in place of N:\n\n  aweb mail answer --team "+w.op.teamID+" "+asked.MessageID+" N\n") {
		t.Fatalf("the inbox does not say how to answer:\n%s", text)
	}
	if text := shown(got, got); !strings.Contains(text, "aweb mail answer --team "+w.op.teamID+" MESSAGE_ID N\n") {
		t.Fatalf("the inbox does not say how to answer one of two questions:\n%s", text)
	}
	unchecked := got
	unchecked.VerificationStatus = awid.VerificationStale
	if text := shown(unchecked); strings.Contains(text, "aweb mail answer") {
		t.Fatalf("the inbox offers to answer a question that cannot be checked:\n%s", text)
	}
	agent("ask", "--conversation-id", conversation, "--body", "And?", "--choice", "Yes").refused(t, "question_open")
	agent("resolve", conversation).refused(t, "question_open")
	agent("answer", asked.MessageID, "1").refused(t, "not_asked")

	// The asker's own words leave its question open.
	note := agent("send", "--conversation-id", conversation, "--body", "Take your time.").thread(t)
	if note.MessageID == "" || note.ConversationID != conversation {
		t.Fatalf("the asker's plain mail: %+v, want a message in %s", note, conversation)
	}
	both(conversation, "", question)
	// Only the person's own words can answer it.
	agent("answered", asked.MessageID, "--by", note.MessageID).refused(t, "not_their_words")
	// mail answered is the asker's act: it has no person flags, as mail
	// withdraw has none.
	if run := person("answered", asked.MessageID, "--by", note.MessageID); run.exit == 0 {
		t.Fatalf("the person closed the agent's question: %s", run.stdout)
	}

	answered := person("answer", asked.MessageID, "2").thread(t)
	question.State, question.Choice, question.ClosedBy = questionAnswered, 2, answered.MessageID
	if answered.MessageID == "" || !reflect.DeepEqual(answered.Thread.Questions, []threadQuestion{question}) {
		t.Fatalf("the answer: %+v", answered)
	}
	both(conversation, "", question)
	if got := message(t, agent("inbox").inbox(t), answered.MessageID); got.Body != "2. Blue <é>" || got.FromStableID != w.person.Person.StableID {
		t.Fatalf("the agent received %+v", got)
	}
	// The same answer again is that answer; another is refused.
	if again := person("answer", asked.MessageID, "2").thread(t); again.MessageID != "" || !reflect.DeepEqual(again.Thread, answered.Thread) {
		t.Fatalf("the answer again: %+v", again)
	}
	person("answer", asked.MessageID, "1").refused(t, "question_closed")
	agent("withdraw", asked.MessageID).refused(t, "question_closed")

	// Either resolves it and either reopens it; meanwhile nothing is asked.
	resolved := agent("resolve", conversation).thread(t)
	if resolved.MessageID == "" || resolved.Thread.ResolvedBy != resolved.MessageID {
		t.Fatalf("resolved: %+v", resolved)
	}
	both(conversation, resolved.MessageID, question)
	agent("ask", "--conversation-id", conversation, "--body", "And?", "--choice", "Yes").refused(t, "thread_resolved")
	if got := person("reopen", conversation).thread(t); got.Thread.Resolved {
		t.Fatalf("reopened: %+v", got)
	}
	both(conversation, "", question)

	secondText := "And the size?"
	second := agent("ask", "--conversation-id", conversation, "--body", secondText, "--choice", "Big").thread(t)
	if second.ConversationID != conversation {
		t.Fatalf("asked in %s, want %s", second.ConversationID, conversation)
	}
	if run := person("withdraw", second.MessageID); run.exit == 0 {
		t.Fatalf("the person withdrew the agent's question: %s", run.stdout)
	}
	withdrawn := agent("withdraw", second.MessageID, "--body", "I found it.").thread(t)
	closed := threadQuestion{MessageID: second.MessageID, To: w.person.Person.StableID, V: 2, Text: &secondText, Choices: []string{"Big"}, State: questionWithdrawn, ClosedBy: withdrawn.MessageID}
	both(conversation, "", question, closed)
	person("answer", second.MessageID, "1").refused(t, "question_closed")

	var listed struct {
		Conversations []threadRun `json:"conversations"`
	}
	run := person("threads", "--state")
	if err := json.Unmarshal(run.stdout, &listed); err != nil || run.exit != 0 || len(listed.Conversations) != 1 ||
		listed.Conversations[0].ConversationID != conversation || len(listed.Conversations[0].Thread.Questions) != 2 {
		t.Fatalf("the person's threads: %v %s", err, run.stdout)
	}

	// A person can start an ordinary thread, and the agent continues it.
	started := person("send", "--to", "helper", "--subject", "Schedule", "--body", "When can we start?").thread(t)
	if started.MessageID == "" || started.ConversationID == "" || started.ConversationID == conversation {
		t.Fatalf("the person's new thread: %+v", started)
	}
	continued := agent("send", "--conversation-id", started.ConversationID, "--body", "Tomorrow.").thread(t)
	if continued.MessageID == "" || continued.ConversationID != started.ConversationID {
		t.Fatalf("the agent's continuation: %+v, want a message in %s", continued, started.ConversationID)
	}
	both(started.ConversationID, "")
	resolve := person("resolve", started.ConversationID)
	ordinary := resolve.thread(t)
	t.Logf("ordinary resolve JSON: %s", resolve.stdout)
	if ordinary.MessageID == "" || ordinary.Thread.ResolvedBy != ordinary.MessageID {
		t.Fatalf("the resolved ordinary thread: %+v", ordinary)
	}
	both(started.ConversationID, ordinary.MessageID)
	received := message(t, agent("show", "--message-id", ordinary.Thread.ResolvedBy).inbox(t), ordinary.Thread.ResolvedBy)
	if received.FromStableID != w.person.Person.StableID || received.CreatedAt == "" {
		t.Fatalf("the referenced resolution mail: %+v", received)
	}
	if again := agent("resolve", started.ConversationID).thread(t); again.MessageID != "" || again.Thread.ResolvedBy != ordinary.MessageID {
		t.Fatalf("the repeated resolve: %+v", again)
	}
	person("send", "--conversation-id", started.ConversationID, "--body", "Thanks.").thread(t)
	both(started.ConversationID, ordinary.MessageID)
	agent("reopen", started.ConversationID).thread(t)
	both(started.ConversationID, "")
	// A new list each time: a decode into the old one keeps what a row leaves out.
	listed.Conversations = nil
	run = person("threads", "--state")
	if err := json.Unmarshal(run.stdout, &listed); err != nil || run.exit != 0 || len(listed.Conversations) != 2 {
		t.Fatalf("the person's threads after the ordinary send: %v %s", err, run.stdout)
	}
	byID := make(map[string]threadState, 2)
	for _, item := range listed.Conversations {
		byID[item.ConversationID] = item.Thread
	}
	want := threadState{Questions: []threadQuestion{}}
	if !reflect.DeepEqual(byID[started.ConversationID], want) {
		t.Fatalf("the ordinary thread has state %+v, want %+v", byID[started.ConversationID], want)
	}

	// A question is not asked of a thread with somebody else.
	other := agent("send", "--to", "seat", "--subject", "Other", "--body", "Hello").thread(t)
	agent("ask", "--conversation-id", other.ConversationID, "--body", "Which?", "--choice", "Red").refused(t, "not_your_person")

	// The signed mail still reads if its conversation binding is ambiguous.
	before := person("show", "--conversation-id", started.ConversationID).thread(t)
	addFixtureThreadParticipant(t, ctx, w.op.stack, started.ConversationID, didOf(newKey(t)))
	listed.Conversations = nil
	run = person("threads", "--state")
	if err := json.Unmarshal(run.stdout, &listed); err != nil || run.exit != 0 {
		t.Fatalf("list with an ambiguous participant binding: %v %s", err, run.stdout)
	}
	for _, item := range listed.Conversations {
		byID[item.ConversationID] = item.Thread
	}
	if state := byID[started.ConversationID]; state.Unknown == "" || state.Resolved {
		t.Fatalf("the list should expose unavailable state: %+v", state)
	}
	person("resolve", started.ConversationID).refused(t, "thread_unknown")
	agent("reopen", started.ConversationID).refused(t, "thread_unknown")
	for _, run := range []commandRun{
		person("show", "--conversation-id", started.ConversationID),
		agent("show", "--conversation-id", started.ConversationID),
	} {
		shown := run.thread(t)
		if shown.Thread.Unknown == "" || shown.Thread.Resolved || len(shown.Messages) != len(before.Messages) ||
			shown.Messages[0].Body != "When can we start?" {
			t.Fatalf("the ambiguous thread should keep its mail and refuse changes: %+v", shown)
		}
	}
}

// The person's words do not close a question: the agent that asked closes it
// with them (mail answered), and a typed number takes no choice. Both read it
// answered in words, closed by the person's mail and named by the agent's act.
// A retry of the act under its ID sends nothing again.
func TestPersonAnswersInWords(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, person, both := personAndHelper(t, ctx)

	text := "Which shape?"
	asked := agent("ask", "--subject", "Shape", "--body", text, "--choice", "Round", "--choice", "Square").thread(t)
	conversation := asked.ConversationID
	open := threadQuestion{MessageID: asked.MessageID, To: w.person.Person.StableID, V: 2, Text: &text, Choices: []string{"Round", "Square"}, State: questionOpen}
	words := person("reply", asked.MessageID, "--body", "2").thread(t)
	if words.MessageID == "" || words.ConversationID != conversation {
		t.Fatalf("the reply in words: %+v, want a message in %s", words, conversation)
	}
	// Words leave the question open.
	both(conversation, "", open)
	if got := message(t, agent("inbox").inbox(t), words.MessageID); got.Body != "2" || got.FromStableID != w.person.Person.StableID {
		t.Fatalf("the agent received %+v", got)
	}
	if run := person("answered", asked.MessageID, "--by", words.MessageID); run.exit == 0 {
		t.Fatalf("the person closed the agent's question: %s", run.stdout)
	}
	note := agent("send", "--conversation-id", conversation, "--body", "Let me check.").thread(t)
	agent("answered", asked.MessageID, "--by", note.MessageID).refused(t, "not_their_words")
	agent("answered", asked.MessageID, "--by", asked.MessageID).refused(t, "not_their_words")

	m := newMessageID(t)
	closing := []string{"answered", asked.MessageID, "--by", words.MessageID, "--message-id", m}
	// The act again must sign in a later second than the act: a repeat in
	// the same second is the same signed bytes, which the service answers as
	// it answered the act (sent), as docs/mail-and-chat.md says.
	apart := &secondApart{}
	closingRun := apart.runs(agent)
	result(t, closingRun(closing...), resultSent, m)
	inWords := open
	inWords.State, inWords.ClosedBy, inWords.AnsweredByAct = questionAnswered, words.MessageID, m
	both(conversation, "", inWords)
	if got := message(t, person("inbox").inbox(t), m); !strings.HasPrefix(got.Body, "Your message of ") || got.ThreadAct() == nil {
		t.Fatalf("the person received %+v", got)
	}
	if again := result(t, closingRun(closing...), resultSentBefore, m); again["conversation_id"] != conversation {
		t.Fatalf("the act, again: %v", again)
	}
	more := person("send", "--conversation-id", conversation, "--body", "Square, I mean.").thread(t)
	failure(t, agent("answered", asked.MessageID, "--by", more.MessageID, "--message-id", m), resultConflict, m)
	// The same act again is that act; another is refused.
	if again := agent("answered", asked.MessageID, "--by", words.MessageID).thread(t); again.MessageID != "" || !reflect.DeepEqual(again.Thread.Questions, []threadQuestion{inWords}) {
		t.Fatalf("the act again: %+v", again)
	}
	agent("answered", asked.MessageID, "--by", more.MessageID).refused(t, "question_closed")
	person("answer", asked.MessageID, "2").refused(t, "question_closed")
	agent("withdraw", asked.MessageID).refused(t, "question_closed")
	if shown := person("show", "--conversation-id", conversation); !strings.Contains(string(shown.stdout), words.MessageID) {
		t.Fatalf("the person's thread does not name the words' mail: %s", shown.stdout)
	}
	afterWords := person("resolve", conversation).thread(t)
	if afterWords.MessageID == "" || afterWords.Thread.ResolvedBy != afterWords.MessageID {
		t.Fatalf("resolved after an answer in words: %+v", afterWords)
	}
	both(conversation, afterWords.MessageID, inWords)
}

// The person asked may resolve over their open question: it is dropped, which
// no reader takes for an answer. The asker is still kept from it.
func TestPersonDropsTheirQuestion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, person, both := personAndHelper(t, ctx)

	text := "Which font?"
	asked := agent("ask", "--subject", "Font", "--body", text, "--choice", "Serif").thread(t)
	conversation := asked.ConversationID
	open := threadQuestion{MessageID: asked.MessageID, To: w.person.Person.StableID, V: 2, Text: &text, Choices: []string{"Serif"}, State: questionOpen}
	agent("resolve", conversation).refused(t, "question_open")
	agent("reopen", conversation).refused(t, "question_open")
	if again := person("reopen", conversation).thread(t); again.MessageID != "" || again.Thread.Resolved || again.Thread.open() == nil {
		t.Fatalf("the person's reopen of an open thread: %+v", again)
	}
	both(conversation, "", open)

	over := person("resolve", conversation).thread(t)
	if over.MessageID == "" || over.Thread.ResolvedBy != over.MessageID {
		t.Fatalf("the person's resolve over their open question: %+v", over)
	}
	dropped := open
	dropped.State, dropped.ClosedBy = questionDropped, over.MessageID
	both(conversation, over.MessageID, dropped)
	if got := message(t, agent("show", "--message-id", over.MessageID).inbox(t), over.MessageID); got.Body != "Resolved." || got.FromStableID != w.person.Person.StableID {
		t.Fatalf("the agent reads the resolution as %+v", got)
	}
	person("answer", asked.MessageID, "1").refused(t, "question_closed")
	agent("withdraw", asked.MessageID).refused(t, "question_closed")
	var listed struct {
		Conversations []threadRun `json:"conversations"`
	}
	run := person("threads", "--state")
	if err := json.Unmarshal(run.stdout, &listed); err != nil || run.exit != 0 || len(listed.Conversations) != 1 ||
		!reflect.DeepEqual(listed.Conversations[0].Thread, threadState{Resolved: true, ResolvedBy: over.MessageID, Questions: []threadQuestion{dropped}}) {
		t.Fatalf("the person's threads: %v %s", err, run.stdout)
	}

	// A dropped question stays dropped: the thread reopens with none open,
	// and the agent may ask again.
	agent("reopen", conversation).thread(t)
	both(conversation, "", dropped)
	againText := "Serif or sans?"
	again := agent("ask", "--conversation-id", conversation, "--body", againText, "--choice", "Serif", "--choice", "Sans").thread(t)
	both(conversation, "", dropped, threadQuestion{MessageID: again.MessageID, To: w.person.Person.StableID, V: 2, Text: &againText, Choices: []string{"Serif", "Sans"}, State: questionOpen})
}

// Add a third participant to the fixture-owned database so list, show and
// actions exercise a conflict between the stored binding and the signed mail.
func addFixtureThreadParticipant(t *testing.T, ctx context.Context, stack realStack, conversationID, did string) {
	t.Helper()
	fixtureSQL(t, ctx, stack, "aweb", `INSERT INTO {{tables.conversation_participants}}
		(conversation_id, did, alias, transport_hint) VALUES ($1::text::uuid, $2, 'extra participant', 'mail')`, conversationID, did)
}

// fixtureSQL runs one statement with text arguments on a schema of the stack's
// own disposable database.
func fixtureSQL(t *testing.T, ctx context.Context, stack realStack, schema, statement string, args ...string) {
	t.Helper()
	if !strings.HasPrefix(stack.Database, "aw_command_") {
		t.Fatal("expected a disposable stack database")
	}
	project := filepath.Join(processDirectory, "../../../../../server")
	script := `
import asyncio
import os
import sys

from pgdbm import AsyncDatabaseManager, DatabaseConfig

async def main():
    database, schema, statement, *args = sys.argv[1:]
    db = AsyncDatabaseManager(DatabaseConfig(
        host=os.environ["PGHOST"], port=int(os.environ.get("PGPORT", 5432)),
        user=os.environ.get("PGUSER", "postgres"),
        password=os.environ.get("PGPASSWORD", "postgres"),
        database=database, schema=schema, min_connections=1, max_connections=1,
    ))
    await db.connect()
    try:
        await db.execute(statement, *args)
    finally:
        await db.disconnect()

asyncio.run(main())
`
	cmd := exec.CommandContext(ctx, "uv", append([]string{"run", "--offline", "--frozen", "--project", project, "python", "-c", script, stack.Database, schema, statement}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", statement, err, out)
	}
}

// threadMailOf is a mail the server would show, with an act signed as the
// client signs it.
func threadMailOf(id string, from, to threadIdentity, act awid.ThreadAct) awid.InboxMessage {
	payload := awid.CanonicalJSON(&awid.MessageEnvelope{FromDID: from.did, FromStableID: from.stableID, ToDID: to.did, ToStableID: to.stableID,
		Type: "mail", MessageID: id, ConversationID: "thread", ThreadAct: &act})
	return awid.InboxMessage{MessageID: id, ConversationID: "thread", FromDID: from.did, FromStableID: from.stableID, SignedPayload: payload, VerificationStatus: awid.Verified}
}

func TestThreadProjectionUsesSignedMail(t *testing.T) {
	person, agent, other := threadIdentity{"did:key:person", "did:aw:person"}, threadIdentity{"did:key:agent", ""}, threadIdentity{"did:key:other", ""}
	binding := [2]string{person.id(), agent.id()}
	ask := threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Red", "Blue"}})
	text := "1. Red\n2. Blue\nEarlier notes.\nWhich colour?"
	body, err := json.Marshal(text + "\n\n1. Red\n2. Blue\n")
	if err != nil {
		t.Fatal(err)
	}
	ask.SignedPayload = strings.Replace(ask.SignedPayload, `"body":""`, `"body":`+string(body), 1)
	ask.Body = "A different display body."
	state := threadStateOf("thread", []awid.InboxMessage{ask}, binding)
	if q := state.open(); q == nil || q.Text == nil || *q.Text != text || q.To != person.stableID {
		t.Fatalf("verified ask projection: %+v", q)
	}
	ask.SignedPayload = strings.Replace(ask.SignedPayload, `2. Blue\n"`, `2. Green\n"`, 1)
	state = threadStateOf("thread", []awid.InboxMessage{ask}, binding)
	if q := state.open(); q == nil || q.Text != nil || !reflect.DeepEqual(q.Choices, []string{"Red", "Blue"}) {
		t.Fatalf("signed ask with an unexpected body: %+v", q)
	}

	ordinary := threadMailOf("m", person, agent, awid.ThreadAct{})
	resolve := threadMailOf("r", person, agent, awid.ThreadAct{Act: awid.ThreadResolve})
	for _, rejected := range []awid.InboxMessage{
		threadMailOf("r", other, agent, awid.ThreadAct{Act: awid.ThreadResolve}),
		threadMailOf("r", person, other, awid.ThreadAct{Act: awid.ThreadResolve}),
	} {
		if got := threadStateOf("thread", []awid.InboxMessage{ordinary, rejected}, binding); got.Resolved {
			t.Fatalf("resolve outside the signed pair: %+v", got)
		}
	}
	unverified := ordinary
	unverified.VerificationStatus = awid.Failed
	if got := threadStateOf("thread", []awid.InboxMessage{unverified, resolve}, binding); got.Resolved || got.Unknown == "" {
		t.Fatalf("unverified mail established participants: %+v", got)
	}
	if got := threadStateOf("thread", []awid.InboxMessage{ordinary, resolve}, binding); got.ResolvedBy != resolve.MessageID {
		t.Fatalf("verified pair's resolve was lost: %+v", got)
	}
	conflict := threadMailOf("bad-first", other, agent, awid.ThreadAct{})
	unrelatedResolve := threadMailOf("bad-resolve", other, agent, awid.ThreadAct{Act: awid.ThreadResolve})
	if got := threadStateOf("thread", []awid.InboxMessage{conflict, ordinary, unrelatedResolve}, binding); got.Resolved || got.Unknown == "" {
		t.Fatalf("conflicting participant evidence should be unavailable: %+v", got)
	}
	if got := threadStateOf("thread", []awid.InboxMessage{ordinary, resolve}, [2]string{}); got.Resolved || got.Unknown == "" {
		t.Fatalf("missing participant evidence should be unavailable: %+v", got)
	}
}

// What a thread's state is when its mail crosses or cannot be checked.
func TestThreadState(t *testing.T) {
	agent, person, other := threadIdentity{"did:key:agent", ""}, threadIdentity{"did:key:person", "did:aw:person"}, threadIdentity{"did:key:other", "did:aw:other"}
	ask := threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"A", "B"}})
	answer := threadMailOf("a", person, agent, awid.ThreadAct{Act: awid.ThreadAnswer, Question: "q", Choice: 2, Text: "B"})
	withdraw := threadMailOf("w", agent, person, awid.ThreadAct{Act: awid.ThreadWithdraw, Question: "q"})
	as := func(message awid.InboxMessage, status awid.VerificationStatus) awid.InboxMessage {
		message.VerificationStatus = status
		return message
	}
	raw := func(message awid.InboxMessage, old, new string) awid.InboxMessage {
		if !strings.Contains(message.SignedPayload, old) {
			t.Fatalf("%s has no %s", message.SignedPayload, old)
		}
		message.SignedPayload = strings.Replace(message.SignedPayload, old, new, 1)
		return message
	}
	named := func(id string, message awid.InboxMessage) awid.InboxMessage {
		message = raw(message, `"message_id":"`+message.MessageID+`"`, `"message_id":"`+id+`"`)
		message.MessageID = id
		return message
	}
	elsewhere := func(message awid.InboxMessage) awid.InboxMessage {
		message = raw(message, `"conversation_id":"thread"`, `"conversation_id":"other"`)
		message.ConversationID = "other"
		return message
	}
	resolve := threadMailOf("r", person, agent, awid.ThreadAct{Act: awid.ThreadResolve})
	reopen := threadMailOf("o", person, agent, awid.ThreadAct{Act: awid.ThreadReopen})
	// words is a plain mail: it signs no act.
	words := func(id string, from, to threadIdentity) awid.InboxMessage {
		payload := awid.CanonicalJSON(&awid.MessageEnvelope{FromDID: from.did, FromStableID: from.stableID, ToDID: to.did, ToStableID: to.stableID,
			Type: "mail", MessageID: id, ConversationID: "thread", Body: "Neither."})
		return awid.InboxMessage{MessageID: id, ConversationID: "thread", FromDID: from.did, FromStableID: from.stableID, SignedPayload: payload, VerificationStatus: awid.Verified}
	}
	theirs, asker := words("m", person, agent), words("n", agent, person)
	// An answer that is no act (a field nobody knows, a name twice or in
	// capitals) is the person's plain mail: their words, and no choice.
	for name, c := range map[string]struct {
		messages []awid.InboxMessage
		want     string
	}{
		"another thread's mail":        {[]awid.InboxMessage{ask, elsewhere(answer)}, "q open"},
		"another thread's resolve":     {[]awid.InboxMessage{ask, answer, elsewhere(resolve)}, "q answered 2 a"},
		"a question shown again":       {[]awid.InboxMessage{ask, answer, ask}, "q answered 2 a"},
		"a resolve shown again":        {[]awid.InboxMessage{ask, answer, resolve, reopen, resolve}, "q answered 2 a"},
		"asked":                        {[]awid.InboxMessage{ask}, "q open"},
		"answered, then withdrawn":     {[]awid.InboxMessage{ask, answer, withdraw}, "q answered 2 a"},
		"withdrawn, then answered":     {[]awid.InboxMessage{ask, withdraw, answer}, "q withdrawn 0 w"},
		"two asked":                    {[]awid.InboxMessage{ask, named("q2", ask)}, "q open"},
		"answered twice":               {[]awid.InboxMessage{ask, answer, named("a2", answer)}, "q answered 2 a"},
		"another's answer":             {[]awid.InboxMessage{ask, threadMailOf("a", other, agent, *act(answer))}, "q open"},
		"the asker's answer":           {[]awid.InboxMessage{ask, threadMailOf("a", agent, person, *act(answer))}, "q open"},
		"the person's withdrawal":      {[]awid.InboxMessage{ask, threadMailOf("w", person, agent, *act(withdraw))}, "q open"},
		"another choice's words":       {[]awid.InboxMessage{ask, raw(answer, `"B"`, `"A"`)}, "q open"},
		"a choice it lacks":            {[]awid.InboxMessage{ask, raw(answer, `"choice":2`, `"choice":3`)}, "q open"},
		"another thread's answer":      {[]awid.InboxMessage{ask, raw(answer, `"conversation_id":"thread"`, `"conversation_id":"other"`)}, "q open"},
		"an old answer, sent again":    {[]awid.InboxMessage{ask, raw(answer, `"message_id":"a"`, `"message_id":"b"`)}, "q open"},
		"a field nobody knows":         {[]awid.InboxMessage{ask, raw(answer, `"act":"answer"`, `"act":"answer","also":"x"`)}, "q answered 0 a"},
		"a name twice":                 {[]awid.InboxMessage{ask, raw(answer, `"choice":2`, `"choice":1,"choice":2`)}, "q answered 0 a"},
		"a name in capitals":           {[]awid.InboxMessage{ask, raw(answer, `"choice"`, `"Choice"`)}, "q answered 0 a"},
		"two acts in one":              {[]awid.InboxMessage{ask, raw(answer, `"thread_act":`, `"thread_act":{"act":"resolve"},"thread_act":`)}, "q open"},
		"a failed answer":              {[]awid.InboxMessage{ask, as(answer, awid.Failed)}, "q open"},
		"an answer of any thread":      {[]awid.InboxMessage{ask, as(answer, awid.VerifiedLegacy)}, "q open"},
		"an answer not checked yet":    {[]awid.InboxMessage{ask, as(answer, awid.VerificationStale), withdraw}, "q open unknown"},
		"an answer by an old key":      {[]awid.InboxMessage{ask, as(answer, awid.IdentityMismatch)}, "q open unknown"},
		"a question not checked yet":   {[]awid.InboxMessage{as(ask, awid.Unverified), answer}, "unknown"},
		"a question with a hosted key": {[]awid.InboxMessage{as(ask, awid.VerifiedCustodial)}, "q open"},
		"resolved":                     {[]awid.InboxMessage{ask, answer, threadMailOf("r", person, agent, awid.ThreadAct{Act: awid.ThreadResolve})}, "q answered 2 a resolved"},
		"resolved while open":          {[]awid.InboxMessage{ask, resolve}, "q dropped 0 r resolved"},
		"resolve to another recipient": {[]awid.InboxMessage{ask, threadMailOf("r", person, other, awid.ThreadAct{Act: awid.ThreadResolve})}, "q open"},
		"dropped with a hosted key":    {[]awid.InboxMessage{ask, as(resolve, awid.VerifiedCustodial)}, "q dropped 0 r resolved"},
		"dropped, then a choice":       {[]awid.InboxMessage{ask, resolve, answer}, "q dropped 0 r resolved"},
		"dropped, then withdrawn":      {[]awid.InboxMessage{ask, resolve, withdraw}, "q dropped 0 r resolved"},
		"dropped, then their words":    {[]awid.InboxMessage{ask, resolve, theirs}, "q dropped 0 r resolved"},
		"dropped, reopened, asked":     {[]awid.InboxMessage{ask, resolve, reopen, named("q2", ask)}, "q dropped 0 r q2 open"},
		"the asker resolves over it":   {[]awid.InboxMessage{ask, threadMailOf("r", agent, person, awid.ThreadAct{Act: awid.ThreadResolve})}, "q open"},
		"another resolves over it":     {[]awid.InboxMessage{ask, threadMailOf("r", other, agent, awid.ThreadAct{Act: awid.ThreadResolve})}, "q open"},
		"reopened while open":          {[]awid.InboxMessage{ask, reopen}, "q open"},
		"a failed drop":                {[]awid.InboxMessage{ask, as(resolve, awid.Failed)}, "q open"},
		"a drop not checked yet":       {[]awid.InboxMessage{ask, as(resolve, awid.VerificationStale), answer}, "q open unknown"},
		"resolved by another":          {[]awid.InboxMessage{ask, answer, threadMailOf("r", other, agent, awid.ThreadAct{Act: awid.ThreadResolve})}, "q answered 2 a"},
		"asked once resolved":          {[]awid.InboxMessage{ask, answer, threadMailOf("r", agent, person, awid.ThreadAct{Act: awid.ThreadResolve}), named("q2", ask)}, "q answered 2 a resolved"},
		"the person's words":           {[]awid.InboxMessage{ask, theirs}, "q answered 0 m"},
		"their words by a hosted key":  {[]awid.InboxMessage{ask, as(theirs, awid.VerifiedCustodial)}, "q answered 0 m"},
		"their words, then a choice":   {[]awid.InboxMessage{ask, theirs, answer}, "q answered 0 m"},
		"their words, then withdrawn":  {[]awid.InboxMessage{ask, theirs, withdraw}, "q answered 0 m"},
		"their words, then resolved":   {[]awid.InboxMessage{ask, theirs, resolve}, "q answered 0 m resolved"},
		"their words, then the next":   {[]awid.InboxMessage{ask, theirs, named("q2", ask)}, "q answered 0 m q2 open"},
		"their words before it":        {[]awid.InboxMessage{theirs, ask}, "q open"},
		"old words shown again":        {[]awid.InboxMessage{theirs, ask, theirs}, "q open"},
		"withdrawn, then their words":  {[]awid.InboxMessage{ask, withdraw, theirs}, "q withdrawn 0 w"},
		"the asker's words":            {[]awid.InboxMessage{ask, asker}, "q open"},
		"another's words":              {[]awid.InboxMessage{ask, words("m", other, agent)}, "q open"},
		"words to another recipient":   {[]awid.InboxMessage{ask, words("m", person, other)}, "q open"},
		"another thread's words":       {[]awid.InboxMessage{ask, elsewhere(theirs)}, "q open"},
		"their failed words":           {[]awid.InboxMessage{ask, as(theirs, awid.Failed)}, "q open"},
		"their words of any thread":    {[]awid.InboxMessage{ask, as(theirs, awid.VerifiedLegacy)}, "q open"},
		"their words not checked yet":  {[]awid.InboxMessage{ask, as(theirs, awid.VerificationStale), withdraw}, "q open unknown"},
		"their words by an old key":    {[]awid.InboxMessage{ask, as(theirs, awid.IdentityMismatch)}, "q open unknown"},
		"the asker's, not checked yet": {[]awid.InboxMessage{ask, as(asker, awid.VerificationStale), answer}, "q answered 2 a"},
	} {
		if state := threadStateOf("thread", c.messages, [2]string{}); said(state) != c.want {
			t.Errorf("%s: %q, want %q", name, said(state), c.want)
		}
	}
}

// What a v2 question comes to: the person's words leave it open, and the
// asker's answered_by act closes it with them when it counts.
// mail answered is the asker's act: an agent that did not ask the question,
// and the person, are refused not_yours, before the version is looked at.
func TestAnsweredIsTheAskersAct(t *testing.T) {
	agent, person, other := threadIdentity{"did:key:agent", ""}, threadIdentity{"did:key:person", "did:aw:person"}, threadIdentity{"did:key:other", "did:aw:other"}
	for name, c := range map[string]struct {
		v    int
		self threadIdentity
		want string
	}{
		"the asker":             {awid.ThreadAskV2, agent, ""},
		"another agent":         {awid.ThreadAskV2, other, "not_yours"},
		"the person":            {awid.ThreadAskV2, person, "not_yours"},
		"the asker of v1":       {0, agent, "question_v1"},
		"another agent, of v1":  {0, other, "not_yours"},
		"the asker's other key": {awid.ThreadAskV2, threadIdentity{"did:key:agent2", ""}, "not_yours"},
	} {
		ask := threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"A", "B"}, V: c.v})
		state := threadStateOf("thread", []awid.InboxMessage{ask}, [2]string{})
		question := state.question("q")
		if question == nil {
			t.Fatalf("%s: no question in %+v", name, state)
		}
		err := answeredCheck(question, c.self)
		var r *refusal
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != "" && (!errors.As(err, &r) || r.code != c.want || r.exit != 2):
			t.Errorf("%s: %v; want %s", name, err, c.want)
		}
	}
}

func TestThreadStateV2(t *testing.T) {
	agent, person, other := threadIdentity{"did:key:agent", ""}, threadIdentity{"did:key:person", "did:aw:person"}, threadIdentity{"did:key:other", "did:aw:other"}
	ask := threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"A", "B"}, V: awid.ThreadAskV2})
	ask1 := threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"A", "B"}})
	answer := threadMailOf("a", person, agent, awid.ThreadAct{Act: awid.ThreadAnswer, Question: "q", Choice: 2, Text: "B"})
	withdraw := threadMailOf("w", agent, person, awid.ThreadAct{Act: awid.ThreadWithdraw, Question: "q"})
	resolve := threadMailOf("r", person, agent, awid.ThreadAct{Act: awid.ThreadResolve})
	by := func(id, words string, from, to threadIdentity) awid.InboxMessage {
		return threadMailOf(id, from, to, awid.ThreadAct{Act: awid.ThreadAnsweredBy, Question: "q", By: words})
	}
	answeredBy := by("b", "m", agent, person)
	as := func(message awid.InboxMessage, status awid.VerificationStatus) awid.InboxMessage {
		message.VerificationStatus = status
		return message
	}
	words := func(id string, from, to threadIdentity) awid.InboxMessage {
		payload := awid.CanonicalJSON(&awid.MessageEnvelope{FromDID: from.did, FromStableID: from.stableID, ToDID: to.did, ToStableID: to.stableID,
			Type: "mail", MessageID: id, ConversationID: "thread", Body: "B, please."})
		return awid.InboxMessage{MessageID: id, ConversationID: "thread", FromDID: from.did, FromStableID: from.stableID, SignedPayload: payload, VerificationStatus: awid.Verified}
	}
	theirs, asker := words("m", person, agent), words("n", agent, person)
	elsewhere := theirs
	elsewhere.ConversationID = "other"
	elsewhere.SignedPayload = strings.Replace(elsewhere.SignedPayload, `"conversation_id":"thread"`, `"conversation_id":"other"`, 1)
	noChoice := threadMailOf("m", person, agent, awid.ThreadAct{Act: awid.ThreadAnswer, Question: "q", Choice: 3, Text: "C"})
	// The person's rename is a line, not words (the fork's lines): a mail
	// whose signature covers its one title line (Task task-hermione-100).
	rename := theirs
	rename.Body = "title: The new name"
	rename.SignedPayload = strings.Replace(rename.SignedPayload, `"body":"B, please."`, `"body":"title: The new name"`, 1)
	if !strings.Contains(rename.SignedPayload, `"body":"title: The new name"`) {
		t.Fatalf("the rename's signed payload does not hold its body: %s", rename.SignedPayload)
	}
	for name, c := range map[string]struct {
		messages []awid.InboxMessage
		want     string
	}{
		"asked":                              {[]awid.InboxMessage{ask}, "q open"},
		"their words leave it open":          {[]awid.InboxMessage{ask, theirs}, "q open"},
		"their words not checked yet":        {[]awid.InboxMessage{ask, as(theirs, awid.VerificationStale)}, "q open"},
		"their words by an old key":          {[]awid.InboxMessage{ask, as(theirs, awid.IdentityMismatch), answer}, "q answered 2 a"},
		"a choice after their words":         {[]awid.InboxMessage{ask, theirs, answer}, "q answered 2 a"},
		"answered by their words":            {[]awid.InboxMessage{ask, theirs, answeredBy}, "q answered 0 m by b"},
		"by their words with a hosted key":   {[]awid.InboxMessage{ask, as(theirs, awid.VerifiedCustodial), answeredBy}, "q answered 0 m by b"},
		"a hosted key's act":                 {[]awid.InboxMessage{ask, theirs, as(answeredBy, awid.VerifiedCustodial)}, "q answered 0 m by b"},
		"answered by, then a choice":         {[]awid.InboxMessage{ask, theirs, answeredBy, answer}, "q answered 0 m by b"},
		"a choice, then answered by":         {[]awid.InboxMessage{ask, theirs, answer, answeredBy}, "q answered 2 a"},
		"answered by twice":                  {[]awid.InboxMessage{ask, theirs, answeredBy, by("b2", "m", agent, person)}, "q answered 0 m by b"},
		"answered by, then resolved":         {[]awid.InboxMessage{ask, theirs, answeredBy, resolve}, "q answered 0 m by b resolved"},
		"their words, then resolved":         {[]awid.InboxMessage{ask, theirs, resolve}, "q dropped 0 r resolved"},
		"their words, then withdrawn":        {[]awid.InboxMessage{ask, theirs, withdraw}, "q withdrawn 0 w"},
		"withdrawn, then answered by":        {[]awid.InboxMessage{ask, theirs, withdraw, answeredBy}, "q withdrawn 0 w"},
		"by the asker's words":               {[]awid.InboxMessage{ask, asker, by("b", "n", agent, person)}, "q open"},
		"by another's words":                 {[]awid.InboxMessage{ask, words("m", other, agent), answeredBy}, "q open"},
		"by words to another":                {[]awid.InboxMessage{ask, words("m", person, other), answeredBy}, "q open"},
		"by words before the question":       {[]awid.InboxMessage{theirs, ask, answeredBy}, "q open"},
		"by words after the act":             {[]awid.InboxMessage{ask, answeredBy, theirs}, "q open"},
		"by a mail not in the thread":        {[]awid.InboxMessage{ask, by("b", "x", agent, person)}, "q open"},
		"by another thread's words":          {[]awid.InboxMessage{ask, elsewhere, answeredBy}, "q open"},
		"by the question":                    {[]awid.InboxMessage{ask, by("b", "q", agent, person)}, "q open"},
		"by an act of the person":            {[]awid.InboxMessage{ask, noChoice, answeredBy}, "q open"},
		"by the person's rename":             {[]awid.InboxMessage{ask, rename, answeredBy}, "q open"},
		"by their failed words":              {[]awid.InboxMessage{ask, as(theirs, awid.Failed), answeredBy}, "q open"},
		"by their words of any thread":       {[]awid.InboxMessage{ask, as(theirs, awid.VerifiedLegacy), answeredBy}, "q open"},
		"by their words not checked yet":     {[]awid.InboxMessage{ask, as(theirs, awid.VerificationStale), answeredBy, withdraw}, "q open unknown"},
		"by their words by an old key":       {[]awid.InboxMessage{ask, as(theirs, awid.IdentityMismatch), answeredBy}, "q open unknown"},
		"the person's answered by":           {[]awid.InboxMessage{ask, theirs, by("b", "m", person, agent)}, "q open"},
		"another's answered by":              {[]awid.InboxMessage{ask, theirs, by("b", "m", other, person)}, "q open"},
		"an answered by to another":          {[]awid.InboxMessage{ask, theirs, by("b", "m", agent, other)}, "q open"},
		"an answered by of another question": {[]awid.InboxMessage{ask, theirs, threadMailOf("b", agent, person, awid.ThreadAct{Act: awid.ThreadAnsweredBy, Question: "z", By: "m"})}, "q open"},
		"a failed answered by":               {[]awid.InboxMessage{ask, theirs, as(answeredBy, awid.Failed)}, "q open"},
		"an answered by not checked yet":     {[]awid.InboxMessage{ask, theirs, as(answeredBy, awid.VerificationStale), answer}, "q open unknown"},
		"v1: their words close it":           {[]awid.InboxMessage{ask1, theirs}, "q answered 0 m"},
		"v1: answered by counts for nothing": {[]awid.InboxMessage{ask1, theirs, answeredBy}, "q answered 0 m"},
		"v1: by failed words":                {[]awid.InboxMessage{ask1, as(theirs, awid.Failed), answeredBy}, "q open"},
	} {
		state := threadStateOf("thread", c.messages, [2]string{})
		if said(state) != c.want {
			t.Errorf("%s: %q, want %q", name, said(state), c.want)
		}
		want := 2
		if strings.HasPrefix(name, "v1") {
			want = 1
		}
		for _, question := range state.Questions {
			if question.V != want {
				t.Errorf("%s: question %s is of v%d; want v%d", name, question.MessageID, question.V, want)
			}
		}
	}
}

// What the answered command takes as the person's words: only their own
// mail to the asker, after the question, that counts.
// TestThreadActV2Derivation reads each thread of the shared vectors as both
// participants do: each mail with the status its reader's checks gave it.
func TestThreadActV2Derivation(t *testing.T) {
	checkActThreads(t, "../../../../../docs/vectors/thread-act-v2.json")
}

// The same for an ask of several questions.
func TestThreadActV3Derivation(t *testing.T) {
	checkActThreads(t, "../../../../../docs/vectors/thread-act-v3.json")
}

func checkActThreads(t *testing.T, file string) {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	type party struct {
		DID      string `json:"did"`
		StableID string `json:"stable_id"`
	}
	var vectors struct {
		Agent    party `json:"agent"`
		Person   party `json:"person"`
		Other    party `json:"other"`
		Messages []struct {
			Name           string `json:"name"`
			From           string `json:"from"`
			MessageID      string `json:"message_id"`
			ConversationID string `json:"conversation_id"`
			SignedPayload  string `json:"signed_payload"`
		} `json:"messages"`
		Threads []struct {
			Name string `json:"name"`
			Mail []struct {
				Message string                  `json:"message"`
				Status  awid.VerificationStatus `json:"status"`
			} `json:"mail"`
			Questions []struct {
				MessageID     string  `json:"message_id"`
				V             int     `json:"v"`
				State         string  `json:"state"`
				Choice        *int    `json:"choice"`
				ClosedBy      *string `json:"closed_by"`
				AnsweredByAct *string `json:"answered_by_act"`
				// Answers are those to each of several questions.
				Answers []awid.ThreadQuestionAnswer `json:"answers"`
			} `json:"questions"`
			Resolved   bool    `json:"resolved"`
			ResolvedBy *string `json:"resolved_by"`
			Unknown    bool    `json:"unknown"`
		} `json:"threads"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	parties := map[string]party{"agent": vectors.Agent, "person": vectors.Person, "other": vectors.Other}
	mails := map[string]awid.InboxMessage{}
	for _, m := range vectors.Messages {
		sender, ok := parties[m.From]
		if !ok {
			t.Fatalf("%s: from %q", m.Name, m.From)
		}
		mails[m.Name] = awid.InboxMessage{MessageID: m.MessageID, ConversationID: m.ConversationID, FromDID: sender.DID, FromStableID: sender.StableID, SignedPayload: m.SignedPayload}
	}
	text := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	if len(vectors.Threads) == 0 {
		t.Fatal("no threads")
	}
	for _, thread := range vectors.Threads {
		var messages []awid.InboxMessage
		conversation := ""
		for _, mail := range thread.Mail {
			message, ok := mails[mail.Message]
			if !ok {
				t.Fatalf("%s: no message %q", thread.Name, mail.Message)
			}
			message.VerificationStatus = mail.Status
			conversation = message.ConversationID
			messages = append(messages, message)
		}
		got := threadStateOf(conversation, messages, [2]string{vectors.Agent.StableID, vectors.Person.StableID})
		if got.Resolved != thread.Resolved || got.ResolvedBy != text(thread.ResolvedBy) || (got.Unknown != "") != thread.Unknown || len(got.Questions) != len(thread.Questions) {
			t.Errorf("%s: %+v", thread.Name, got)
			continue
		}
		for i, want := range thread.Questions {
			q, choice := got.Questions[i], 0
			if want.Choice != nil {
				choice = *want.Choice
			}
			if q.MessageID != want.MessageID || q.V != want.V || q.State != want.State || q.Choice != choice ||
				q.ClosedBy != text(want.ClosedBy) || q.AnsweredByAct != text(want.AnsweredByAct) {
				t.Errorf("%s: question %+v; want %+v", thread.Name, q, want)
			}
			var answers []awid.ThreadQuestionAnswer
			for _, part := range q.Parts {
				if part.Answer != nil {
					answers = append(answers, *part.Answer)
				}
			}
			if !reflect.DeepEqual(answers, want.Answers) || (len(q.Parts) > 0) != (want.V == awid.ThreadAskV3) {
				t.Errorf("%s: the answers %+v; want %+v", thread.Name, answers, want.Answers)
			}
		}
	}
}

func TestTheirWords(t *testing.T) {
	agent, person, other := threadIdentity{"did:key:agent", ""}, threadIdentity{"did:key:person", "did:aw:person"}, threadIdentity{"did:key:other", "did:aw:other"}
	ask := threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"A"}, V: awid.ThreadAskV2})
	words := func(id string, from, to threadIdentity, status awid.VerificationStatus) awid.InboxMessage {
		payload := awid.CanonicalJSON(&awid.MessageEnvelope{FromDID: from.did, FromStableID: from.stableID, ToDID: to.did, ToStableID: to.stableID,
			Type: "mail", MessageID: id, ConversationID: "thread", Body: "A."})
		return awid.InboxMessage{MessageID: id, ConversationID: "thread", FromDID: from.did, FromStableID: from.stableID, SignedPayload: payload, VerificationStatus: status}
	}
	thread := []awid.InboxMessage{
		words("early", person, agent, awid.Verified), ask,
		words("m", person, agent, awid.Verified),
		words("custodial", person, agent, awid.VerifiedCustodial),
		words("mine", agent, person, awid.Verified),
		words("theirs-to-another", person, other, awid.Verified),
		words("failed", person, agent, awid.Failed),
		words("stale", person, agent, awid.VerificationStale),
		threadMailOf("act", person, agent, awid.ThreadAct{Act: awid.ThreadResolve}),
	}
	elsewhere := words("elsewhere", person, agent, awid.Verified)
	elsewhere.ConversationID = "other"
	elsewhere.SignedPayload = strings.Replace(elsewhere.SignedPayload, `"conversation_id":"thread"`, `"conversation_id":"other"`, 1)
	// The person's rename is a line, not words (the fork's lines): a mail
	// whose signature covers its one title line (Task task-hermione-100).
	rename := words("rename", person, agent, awid.Verified)
	rename.Body = "title: The new name"
	rename.SignedPayload = strings.Replace(rename.SignedPayload, `"body":"A."`, `"body":"title: The new name"`, 1)
	if !strings.Contains(rename.SignedPayload, `"body":"title: The new name"`) {
		t.Fatalf("the rename's signed payload does not hold its body: %s", rename.SignedPayload)
	}
	thread = append(thread, elsewhere, rename)
	state := threadStateOf("thread", thread[:2], [2]string{})
	question := state.question("q")
	for by, want := range map[string]int{
		"m": 0, "custodial": 0,
		"early": 2, "mine": 2, "theirs-to-another": 2, "failed": 2, "act": 2, "q": 2, "nowhere": 2, "elsewhere": 2, "rename": 2,
		"stale": exitUnknownOutcome,
	} {
		_, err := theirWords("thread", thread, question, by)
		var r *refusal
		switch {
		case want == 0 && err != nil:
			t.Errorf("%s: %v", by, err)
		case want != 0 && (!errors.As(err, &r) || r.code != "not_their_words" || r.exit != want):
			t.Errorf("%s: %v; want not_their_words, exit %d", by, err, want)
		}
	}
}

func act(message awid.InboxMessage) *awid.ThreadAct { return &message.ThreadAct().ThreadAct }

func said(state threadState) string {
	var parts []string
	for _, question := range state.Questions {
		parts = append(parts, question.MessageID, question.State)
		if question.ClosedBy != "" {
			parts = append(parts, fmt.Sprint(question.Choice), question.ClosedBy)
		}
		if question.AnsweredByAct != "" {
			parts = append(parts, "by", question.AnsweredByAct)
		}
	}
	if state.Resolved {
		parts = append(parts, "resolved")
	}
	if state.Unknown != "" {
		parts = append(parts, "unknown")
	}
	return strings.Join(parts, " ")
}

// The person that a command found already (mail ask) is the person of its
// threads, with no second read of who the agent answers to: this home cannot
// be read, and with no person set there is none.
func TestThePersonOfACommandIsReadOnce(t *testing.T) {
	c := messaging{Home: standinghome.Home{Root: filepath.Join(t.TempDir(), "none")}, personCache: &personIDCache{}}
	c.setPersonID(" did:aw:person ")
	if got := c.threadPersonID(t.Context()); got != "did:aw:person" {
		t.Fatalf("the person %q; want the one that the command found", got)
	}
	c.personCache = &personIDCache{}
	if got := c.threadPersonID(t.Context()); got != "" {
		t.Fatalf("the person %q of a home that cannot be read; want none", got)
	}
}
