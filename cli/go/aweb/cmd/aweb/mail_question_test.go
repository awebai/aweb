package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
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
	both := func(conversation string, resolved bool, questions ...threadQuestion) {
		t.Helper()
		want := threadState{Resolved: resolved, Questions: questions}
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

	asked := agent("ask", "--subject", "Colour", "--body", "The page needs one colour.", "--choice", "Red", "--choice", "Blue <é>").thread(t)
	conversation := asked.ConversationID
	question := threadQuestion{MessageID: asked.MessageID, Choices: []string{"Red", "Blue <é>"}, State: questionOpen}
	both(conversation, false, question)
	got := message(t, person("inbox").inbox(t), asked.MessageID)
	if got.Body != "The page needs one colour.\n\n1. Red\n2. Blue <é>\n" || got.VerificationStatus != awid.Verified {
		t.Fatalf("the person received %+v", got)
	}
	agent("ask", "--conversation-id", conversation, "--body", "And?", "--choice", "Yes").refused(t, "question_open")
	agent("resolve", conversation).refused(t, "question_open")
	agent("answer", asked.MessageID, "1").refused(t, "not_asked")

	// Words, even a number, are no answer.
	if run := person("reply", asked.MessageID, "--body", "2"); run.exit != 0 {
		t.Fatalf("reply: %s", run.stdout)
	}
	both(conversation, false, question)

	answered := person("answer", asked.MessageID, "2").thread(t)
	question.State, question.Choice, question.ClosedBy = questionAnswered, 2, answered.MessageID
	if answered.MessageID == "" || !reflect.DeepEqual(answered.Thread.Questions, []threadQuestion{question}) {
		t.Fatalf("the answer: %+v", answered)
	}
	both(conversation, false, question)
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
	if got := agent("resolve", conversation).thread(t); !got.Thread.Resolved {
		t.Fatalf("resolved: %+v", got)
	}
	both(conversation, true, question)
	agent("ask", "--conversation-id", conversation, "--body", "And?", "--choice", "Yes").refused(t, "thread_resolved")
	if got := person("reopen", conversation).thread(t); got.Thread.Resolved {
		t.Fatalf("reopened: %+v", got)
	}
	both(conversation, false, question)

	second := agent("ask", "--conversation-id", conversation, "--body", "And the size?", "--choice", "Big").thread(t)
	if second.ConversationID != conversation {
		t.Fatalf("asked in %s, want %s", second.ConversationID, conversation)
	}
	if run := person("withdraw", second.MessageID); run.exit == 0 {
		t.Fatalf("the person withdrew the agent's question: %s", run.stdout)
	}
	withdrawn := agent("withdraw", second.MessageID, "--body", "I found it.").thread(t)
	closed := threadQuestion{MessageID: second.MessageID, Choices: []string{"Big"}, State: questionWithdrawn, ClosedBy: withdrawn.MessageID}
	both(conversation, false, question, closed)
	person("answer", second.MessageID, "1").refused(t, "question_closed")

	var listed struct {
		Conversations []threadRun `json:"conversations"`
	}
	run := person("threads", "--state")
	if err := json.Unmarshal(run.stdout, &listed); err != nil || run.exit != 0 || len(listed.Conversations) != 1 ||
		listed.Conversations[0].ConversationID != conversation || len(listed.Conversations[0].Thread.Questions) != 2 {
		t.Fatalf("the person's threads: %v %s", err, run.stdout)
	}

	// Mail is shown where what its thread has settled cannot be read, and
	// nothing that depends on it is sent.
	key := sha256.Sum256([]byte(didKeyOfHome(t, seat)))
	threads, err := awconfig.PathInUserState("threads")
	if err != nil {
		t.Fatal(err)
	}
	settled := filepath.Join(threads, hex.EncodeToString(key[:]), conversation)
	if err := os.MkdirAll(settled, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(settled, asked.MessageID+".json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := agent("show", "--conversation-id", conversation).thread(t); got.Thread.Unknown == "" || len(got.Messages) == 0 {
		t.Fatalf("the thread with a damaged file: %+v", got)
	}
	if run := agent("resolve", conversation); run.exit == 0 {
		t.Fatalf("resolved a thread that cannot be read: %s", run.stdout)
	}

	// A question is not asked of a thread with somebody else.
	other := agent("send", "--to", "seat", "--subject", "Other", "--body", "Hello").thread(t)
	agent("ask", "--conversation-id", other.ConversationID, "--body", "Which?", "--choice", "Red").refused(t, "not_your_person")
}

// threadMailOf is a mail the server would show, with an act signed as the
// client signs it.
func threadMailOf(id string, from, to threadIdentity, act awid.ThreadAct) awid.InboxMessage {
	payload := awid.CanonicalJSON(&awid.MessageEnvelope{FromDID: from.did, FromStableID: from.stableID, ToDID: to.did, ToStableID: to.stableID,
		Type: "mail", MessageID: id, ConversationID: "thread", ThreadAct: &act})
	return awid.InboxMessage{MessageID: id, ConversationID: "thread", FromDID: from.did, FromStableID: from.stableID, SignedPayload: payload, VerificationStatus: awid.Verified}
}

// What a thread's state is, and what saving it keeps, when its mail crosses
// or cannot be checked.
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
		"a field nobody knows":         {[]awid.InboxMessage{ask, raw(answer, `"act":"answer"`, `"act":"answer","also":"x"`)}, "q open"},
		"a name twice":                 {[]awid.InboxMessage{ask, raw(answer, `"choice":2`, `"choice":1,"choice":2`)}, "q open"},
		"a name in capitals":           {[]awid.InboxMessage{ask, raw(answer, `"choice"`, `"Choice"`)}, "q open"},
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
	} {
		if state, _ := threadStateOf("thread", c.messages, nil); said(state) != c.want {
			t.Errorf("%s: %q, want %q", name, said(state), c.want)
		}
	}

	// Once accepted, an answer stands: when its sender's key has changed
	// since. A server that then shows a withdrawal before it, or does not show
	// it, leaves the state unknown, never the other outcome.
	_, saved := threadStateOf("thread", []awid.InboxMessage{ask, answer}, nil)
	mismatch := []awid.InboxMessage{as(ask, awid.IdentityMismatch), as(answer, awid.IdentityMismatch)}
	for name, c := range map[string]struct {
		messages []awid.InboxMessage
		want     string
	}{
		"old keys":  {mismatch, "q answered 2 a"},
		"reordered": {[]awid.InboxMessage{ask, withdraw, answer}, "q withdrawn 0 w unknown"},
		"withheld":  {[]awid.InboxMessage{ask, withdraw}, "q withdrawn 0 w unknown"},
		"altered":   {[]awid.InboxMessage{ask, as(raw(answer, `"body":""`, `"body":"x"`), awid.IdentityMismatch)}, "q open unknown"},
	} {
		if state, _ := threadStateOf("thread", c.messages, saved); said(state) != c.want {
			t.Errorf("saved, %s: %q, want %q", name, said(state), c.want)
		}
	}
}

// What is saved is each act that has settled, and is read back; a later
// save adds to it.
func TestThreadIsSaved(t *testing.T) {
	agent, person := threadIdentity{"did:key:agent", ""}, threadIdentity{"did:key:person", "did:aw:person"}
	at := func(age time.Duration, message awid.InboxMessage) awid.InboxMessage {
		message.CreatedAt = time.Now().Add(-age).UTC().Format(time.RFC3339Nano)
		return message
	}
	const q, a = "11fa5443-b4e4-4640-844c-8648c491731b", "04aaafff-1551-496e-9fc8-b5cb071f7c40"
	ask := at(time.Hour, threadMailOf(q, agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"A"}}))
	answer := threadMailOf(a, person, agent, awid.ThreadAct{Act: awid.ThreadAnswer, Question: q, Choice: 1, Text: "A"})
	dir := filepath.Join(t.TempDir(), "thread")
	for _, c := range []struct {
		age   time.Duration
		saved int
	}{{time.Second, 1}, {time.Hour, 2}} {
		messages := []awid.InboxMessage{ask, at(c.age, answer)}
		saved, err := loadThread(dir)
		if err != nil {
			t.Fatal(err)
		}
		_, accepted := threadStateOf("thread", messages, saved)
		if err := saveThread(dir, saved, accepted, messages); err != nil {
			t.Fatal(err)
		}
		if saved, err = loadThread(dir); err != nil || len(saved) != c.saved {
			t.Fatalf("an answer %s old: %v, %v; want %d saved", c.age, saved, err, c.saved)
		}
		if c.saved == 2 && (saved[a].Closes != q || !reflect.DeepEqual(saved, accepted)) {
			t.Fatalf("saved %v, accepted %v", saved, accepted)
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
