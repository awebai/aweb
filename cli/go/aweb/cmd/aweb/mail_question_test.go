package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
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

// An agent asks its person, on the real service: both read the same of the
// question, from its asking to its answer, and of one withdrawn.
func TestAgentAsksItsPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	t.Chdir(canonicalDir(t))
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, seat, "helper")
	agent := func(args ...string) commandRun {
		return runCommandLine(t, w.op.stack.TXTResolver(), seat.Root, append([]string{"mail"}, args...)...)
	}
	person := func(args ...string) commandRun {
		return w.personRun(t, &prompts, append([]string{"mail"}, args...)...)
	}
	both := func(conversation, resolvedBy string, questions ...threadQuestion) {
		t.Helper()
		want := threadState{Resolved: resolvedBy != "", ResolvedBy: resolvedBy, Questions: append([]threadQuestion{}, questions...)}
		for who, run := range map[string]commandRun{"agent": agent("show", "--conversation-id", conversation, "--limit", "1"), "person": person("show", "--conversation-id", conversation)} {
			if got := run.thread(t).Thread; !reflect.DeepEqual(got, want) {
				t.Fatalf("the %s reads %+v; want %+v", who, got, want)
			}
		}
	}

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
	question := threadQuestion{MessageID: asked.MessageID, To: w.person.Person.StableID, Text: &questionText, Choices: []string{"Red", "Blue <é>"}, State: questionOpen}
	both(conversation, "", question)
	got := message(t, person("inbox").inbox(t), asked.MessageID)
	if got.Body != "The page needs one colour.\n\n1. Red\n2. Blue <é>\n" || got.VerificationStatus != awid.Verified {
		t.Fatalf("the person received %+v", got)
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
	closed := threadQuestion{MessageID: second.MessageID, To: w.person.Person.StableID, Text: &secondText, Choices: []string{"Big"}, State: questionWithdrawn, ClosedBy: withdrawn.MessageID}
	both(conversation, "", question, closed)
	person("answer", second.MessageID, "1").refused(t, "question_closed")

	// The person's words answer a question too: their next mail in its thread
	// closes it and takes no choice, even a typed number. The agent receives
	// the words as mail, and the thread can be resolved.
	thirdText := "And the shape?"
	third := agent("ask", "--conversation-id", conversation, "--body", thirdText, "--choice", "Round", "--choice", "Square").thread(t)
	person("resolve", conversation).refused(t, "question_open")
	words := person("reply", third.MessageID, "--body", "2").thread(t)
	if words.MessageID == "" || words.ConversationID != conversation {
		t.Fatalf("the reply in words: %+v, want a message in %s", words, conversation)
	}
	inWords := threadQuestion{MessageID: third.MessageID, To: w.person.Person.StableID, Text: &thirdText, Choices: []string{"Round", "Square"}, State: questionAnswered, ClosedBy: words.MessageID}
	both(conversation, "", question, closed, inWords)
	if got := message(t, agent("inbox").inbox(t), words.MessageID); got.Body != "2" || got.FromStableID != w.person.Person.StableID {
		t.Fatalf("the agent received %+v", got)
	}
	person("answer", third.MessageID, "2").refused(t, "question_closed")
	agent("withdraw", third.MessageID).refused(t, "question_closed")
	if shown := person("show", "--conversation-id", conversation); !strings.Contains(string(shown.stdout), words.MessageID) {
		t.Fatalf("the person's thread does not name the words' mail: %s", shown.stdout)
	}
	afterWords := person("resolve", conversation).thread(t)
	if afterWords.MessageID == "" || afterWords.Thread.ResolvedBy != afterWords.MessageID {
		t.Fatalf("resolved after an answer in words: %+v", afterWords)
	}
	both(conversation, afterWords.MessageID, question, closed, inWords)

	var listed struct {
		Conversations []threadRun `json:"conversations"`
	}
	run := person("threads", "--state")
	if err := json.Unmarshal(run.stdout, &listed); err != nil || run.exit != 0 || len(listed.Conversations) != 1 ||
		listed.Conversations[0].ConversationID != conversation || len(listed.Conversations[0].Thread.Questions) != 3 {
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

// Add a third participant to the fixture-owned database so list, show and
// actions exercise a conflict between the stored binding and the signed mail.
func addFixtureThreadParticipant(t *testing.T, ctx context.Context, stack realStack, conversationID, did string) {
	t.Helper()
	if !strings.HasPrefix(stack.Database, "aw_command_") {
		t.Fatal("expected a disposable stack database")
	}
	project := filepath.Join(processDirectory, "../../../../../server")
	query := `
import asyncio
import os
import sys
from uuid import UUID

from pgdbm import AsyncDatabaseManager, DatabaseConfig

async def main():
    database, conversation_id, did = sys.argv[1:]
    db = AsyncDatabaseManager(DatabaseConfig(
        host=os.environ["PGHOST"], port=int(os.environ.get("PGPORT", 5432)),
        user=os.environ.get("PGUSER", "postgres"),
        password=os.environ.get("PGPASSWORD", "postgres"),
        database=database, schema="aweb", min_connections=1, max_connections=1,
    ))
    await db.connect()
    try:
        await db.execute(
            """INSERT INTO {{tables.conversation_participants}}
               (conversation_id, did, alias, transport_hint)
               VALUES ($1, $2, 'extra participant', 'mail')""",
            UUID(conversation_id), did,
        )
    finally:
        await db.disconnect()

asyncio.run(main())
`
	cmd := exec.CommandContext(ctx, "uv", "run", "--offline", "--frozen", "--project", project, "python", "-c", query, stack.Database, conversationID, did)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("add participant to disposable database: %v: %s", err, out)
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
		"resolved while open":          {[]awid.InboxMessage{ask, threadMailOf("r", person, agent, awid.ThreadAct{Act: awid.ThreadResolve})}, "q open"},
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

func act(message awid.InboxMessage) *awid.ThreadAct { return &message.ThreadAct().ThreadAct }

func said(state threadState) string {
	var parts []string
	for _, question := range state.Questions {
		parts = append(parts, question.MessageID, question.State)
		if question.ClosedBy != "" {
			parts = append(parts, fmt.Sprint(question.Choice), question.ClosedBy)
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
