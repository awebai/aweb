package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// Two conversation IDs that a test names as parents.
const (
	testParentUUID1 = "11111111-2222-4333-8444-555555555555"
	testParentUUID2 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
)

// plainMailOf is a signed plain mail of a thread, as threadMailOf is an act.
func plainMailOf(id string, from, to threadIdentity, body string) awid.InboxMessage {
	payload := awid.CanonicalJSON(&awid.MessageEnvelope{
		FromDID: from.did, FromStableID: from.stableID,
		ToDID: to.did, ToStableID: to.stableID,
		Type: "mail", MessageID: id, ConversationID: "thread", Body: body,
	})
	return awid.InboxMessage{
		MessageID: id, ConversationID: "thread",
		FromDID: from.did, FromStableID: from.stableID,
		Body: body, SignedPayload: payload, VerificationStatus: awid.Verified,
		CreatedAt: "2026-12-19T10:00:00Z",
	}
}

// helperWorld is personAndHelper's world, with each side's commands also in
// text, as a reader sees them.
type helperWorld struct {
	w                     personTeamWorld
	agent, person         func(...string) commandRun
	agentText, personText func(...string) commandRun
	// newAgent joins one more agent of the person to the team, under the
	// same machine, and gives its mail command, in JSON and in text.
	newAgent func(name string) (mail, mailText func(...string) commandRun)
	// newSeat is newAgent with the agent's seat as an agent's own:
	// <instance home>/.aweb-standing-seat, so that its record can be written
	// beside it (writeAgentRecord).
	newSeat func(name string) (seat standinghome.Home, mail func(...string) commandRun)
}

func newHelperWorld(t *testing.T, ctx context.Context, serviceEnv ...string) helperWorld {
	t.Helper()
	return newHelperWorldBehind(t, ctx, func(string) {}, serviceEnv...)
}

// newHelperWorldBehind is newHelperWorld with a proxy before the service
// (newPersonTeamWorldBehind).
func newHelperWorldBehind(t *testing.T, ctx context.Context, listens func(listener string), serviceEnv ...string) helperWorld {
	t.Helper()
	w := newPersonTeamWorldBehind(t, ctx, false, listens, serviceEnv...).connected(t, ctx)
	prompts := new(int)
	w.asPerson(t, prompts)
	t.Chdir(canonicalDir(t))
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, seat, "helper")
	resolver := w.op.stack.TXTResolver()
	text := func(args ...string) commandRun {
		var stdout, stderr bytes.Buffer
		exit := runCLI(args, &stdout, &stderr)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
	}
	mailOf := func(seat standinghome.Home) func(...string) commandRun {
		return func(args ...string) commandRun {
			return runCommandLine(t, resolver, seat.Root, append([]string{"mail"}, args...)...)
		}
	}
	mailTextOf := func(seat standinghome.Home) func(...string) commandRun {
		return func(args ...string) commandRun {
			t.Helper()
			previous := teamServiceResolver
			teamServiceResolver = resolver
			defer func() { teamServiceResolver = previous }()
			return text(append([]string{"--identity-home", seat.Root, "mail"}, args...)...)
		}
	}
	return helperWorld{
		w:     w,
		agent: mailOf(seat),
		newAgent: func(name string) (func(...string) commandRun, func(...string) commandRun) {
			t.Helper()
			other := w.person.seatUnderMachine(t, ctx, machine, machineID)
			joined(t, ctx, w.op, other, name)
			return mailOf(other), mailTextOf(other)
		},
		newSeat: func(name string) (standinghome.Home, func(...string) commandRun) {
			t.Helper()
			other := w.person.seatUnderMachineAt(t, ctx, machine, machineID, filepath.Join(canonicalDir(t), name, standinghome.SeatDirName))
			joined(t, ctx, w.op, other, name)
			return other, mailOf(other)
		},
		// The person's commands find the test stack's registry through its
		// DNS too: the person's read of a parent line checks the agent's ID
		// against the registry of the agent's domain (verifiedParentAgent).
		person: func(args ...string) commandRun {
			defer withTeamServiceResolver(resolver)()
			return w.personRun(t, prompts, append([]string{"mail"}, args...)...)
		},
		agentText: mailTextOf(seat),
		personText: func(args ...string) commandRun {
			t.Helper()
			defer withTeamServiceResolver(resolver)()
			return text(append(append([]string{"mail"}, args...), "--human", w.person.Person.StableID, "--human-domain", w.person.Domain)...)
		},
	}
}

// withTeamServiceResolver makes resolver the DNS of the commands that run
// until the function it gives back is called.
func withTeamServiceResolver(resolver awid.TXTResolver) func() {
	previous := teamServiceResolver
	teamServiceResolver = resolver
	return func() { teamServiceResolver = previous }
}

func (r commandRun) ok(t *testing.T) string {
	t.Helper()
	if r.exit != 0 {
		t.Fatalf("exit %d: %s %s", r.exit, r.stdout, r.stderr)
	}
	return string(r.stdout)
}

// threadItem is a thread of `mail threads --state --json`.
func threadItem(t *testing.T, run commandRun, conversation string) mailThreadItem {
	t.Helper()
	var page mailThreadsAnswer
	if run.exit != 0 || json.Unmarshal(run.stdout, &page) != nil {
		t.Fatalf("threads: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	for _, item := range page.Conversations {
		if item.ConversationID == conversation {
			return item
		}
	}
	t.Fatalf("thread %s is not listed: %s", conversation, run.stdout)
	return mailThreadItem{}
}

// One line of each key, as an agent writes it.
func everyLine(conversation string) []string {
	return []string{
		"parent: " + conversation,
		"view:\ngoal: Fix the unread count\nTwo of three steps are done.",
		"thinking: Let me look at the thread.",
		"points: Two to go\n<items boxes>\n  <item>One</item>\n  <item done>Two</item>\n</items>",
		"state: waiting for the review\non: task:fix-the-count",
		"starting: scratch-one | A better title",
		"title: A better title",
		"moved: " + conversation,
		"agent: scratch-two | Review of the fix",
		"task: task-d13-21",
		"dropped: The person chose another fix.",
	}
}

func TestThreadLineKey(t *testing.T) {
	for body, want := range map[string]string{
		"parent: " + testParentUUID1:               "parent",
		"thinking: Let me look.":                   "thinking",
		"points: Two to go\n<items boxes></items>": "points",
		"state: working":                           "state",
		"starting: scratch-a | A title":            "starting",
		"title: A better title":                    "title",
		"moved: " + testParentUUID2:                "moved",
		"agent: scratch-b | Review":                "agent",
		"task: task-d13-21":                        "task",
		"dropped: Another fix was chosen.":         "dropped",
		"view:\ngoal: Ship it":                     "view",
		"view:\r\nThe body.":                       "view",
		"view:":                                    "view",
		"view: on the same line":                   "",
		"view:no space":                            "",
		"View:\nA capital":                         "",
		"views:\nmore letters":                     "",
		" \r\n\tthinking: after white space":       "thinking",
		"thinking: ":                               "thinking",
		"thinking:no space":                        "",
		"thinking:":                                "",
		"Thinking: a capital":                      "",
		"thinkings: more letters":                  "",
		"I am thinking: about it":                  "",
		"A message.\nthinking: on its second line": "",
		"": "",
	} {
		if got := threadLineKey(body); got != want {
			t.Errorf("threadLineKey(%q) = %q, want %q", body, got, want)
		}
	}
	keys := map[string]bool{}
	for _, line := range everyLine(testParentUUID1) {
		keys[threadLineKey(line)] = true
	}
	if len(keys) != len(threadLineKeys) || keys[""] {
		t.Fatalf("everyLine covers %v; want one line of each of %v", keys, threadLineKeys)
	}
}

// A mail counts as a line only when it is verified, its signature binds its
// body, and it is the thread's agent's line to the person, or the person's
// rename (Task task-hermione-100). Every other mail is a message, also one
// that starts with a key.
func TestLineCounts(t *testing.T) {
	agent := threadIdentity{"did:key:agent", "did:aw:agent"}
	other := threadIdentity{"did:key:other", "did:aw:other"}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	withPerson := func() [2]string { return [2]string{agent.id(), person.id()} }
	betweenAgents := func() [2]string { return [2]string{agent.id(), other.id()} }
	noPair := func() [2]string { return [2]string{} }
	for _, line := range everyLine(testParentUUID1) {
		if !lineCounts(plainMailOf("m", agent, person, line), person.id(), withPerson, person) {
			t.Errorf("the agent's verified %q to the person is a message; want a line", line)
		}
		if lineCounts(plainMailOf("m", agent, person, line), "", withPerson, person) {
			t.Errorf("with no person known, %q is hidden; want it shown", line)
		}
		fromPerson := plainMailOf("m", person, agent, line)
		if want := threadLineKey(line) == "title"; lineCounts(fromPerson, person.id(), withPerson, agent) != want {
			t.Errorf("the person's %q: line=%v, want %v", line, !want, want)
		}
		// Between two agents every mail is a message, whatever the pair says.
		for _, pair := range []func() [2]string{betweenAgents, withPerson, noPair} {
			if lineCounts(plainMailOf("m", agent, other, line), person.id(), pair, agent) {
				t.Errorf("%q between two agents is hidden; want it shown", line)
			}
		}
		// A mail that is not verified, or whose signature does not bind its
		// body, is a message.
		for _, status := range []awid.VerificationStatus{awid.Unverified, awid.Failed, awid.VerifiedLegacy, awid.VerificationStale, ""} {
			unverified := plainMailOf("m", agent, person, line)
			unverified.VerificationStatus = status
			if lineCounts(unverified, person.id(), withPerson, person) {
				t.Errorf("%q that is %q is hidden; want it shown", line, status)
			}
		}
		rebodied := plainMailOf("m", agent, person, line)
		rebodied.Body = line + " (changed)"
		if lineCounts(rebodied, person.id(), withPerson, person) {
			t.Errorf("%q whose signature binds another body is hidden; want it shown", line)
		}
		// A third sender's verified line to the person, in the person's
		// thread with the agent, is a message.
		if lineCounts(plainMailOf("m", other, person, line), person.id(), withPerson, person) {
			t.Errorf("a third sender's verified %q to the person is hidden; want it shown", line)
		}
		// With no pair, only the reader's own line counts (stateLineFromParty).
		if !lineCounts(plainMailOf("m", agent, person, line), person.id(), noPair, agent) {
			t.Errorf("the reader's own %q to the person, with no pair, is a message; want a line", line)
		}
		if lineCounts(plainMailOf("m", agent, person, line), person.id(), noPair, person) {
			t.Errorf("another's %q, with no pair, is hidden; want it shown", line)
		}
	}
	// The row alone is never enough: an unsigned row addressed to the person
	// is a message.
	toPersonRow := awid.InboxMessage{MessageID: "m", ConversationID: "thread", FromStableID: agent.stableID, ToStableID: person.stableID,
		Body: "thinking: on the row", VerificationStatus: awid.Verified}
	if lineCounts(toPersonRow, person.id(), withPerson, person) {
		t.Error("an unsigned row addressed to the person is hidden; want it shown")
	}
	// The pair is asked only for an agent's verified line to the person.
	asked := 0
	ask := func() [2]string { asked++; return withPerson() }
	for _, msg := range []awid.InboxMessage{
		plainMailOf("m", agent, person, "Hello"), plainMailOf("m", person, agent, "title: New"),
		plainMailOf("m", agent, other, "thinking: x"), toPersonRow,
	} {
		lineCounts(msg, person.id(), ask, agent)
	}
	if asked != 0 {
		t.Errorf("the pair was asked %d times for mail whose count does not need it", asked)
	}
	thread := []awid.InboxMessage{plainMailOf("a", agent, other, "Hello"), plainMailOf("b", other, agent, "Hi")}
	if personInThread(thread, person.id()) {
		t.Error("a thread of two agents holds the person")
	}
	if !personInThread(append(thread, plainMailOf("c", person, agent, "Me too")), person.id()) {
		t.Error("a thread with a mail of the person does not hold the person")
	}
	for body, want := range map[string]bool{
		"title: New name":             true,
		"  title: New name \r\n":      true,
		"title: New name\nand more":   false,
		"title: New name\r\nand more": false,
		"title: ":                     false,
		"thinking: a person's words":  false,
		"Hello":                       false,
	} {
		if got := lineCounts(plainMailOf("m", person, agent, body), person.id(), withPerson, agent); got != want {
			t.Errorf("the person's %q: line=%v, want %v", body, got, want)
		}
	}
	unverifiedRename := plainMailOf("m", person, agent, "title: New name")
	unverifiedRename.VerificationStatus = awid.Unverified
	if lineCounts(unverifiedRename, person.id(), withPerson, agent) {
		t.Error("the person's rename that is not verified is hidden; want it shown")
	}
	unreadable := plainMailOf("m", agent, person, "thinking: secret")
	unreadable.DecryptError = "cannot decrypt"
	if lineCounts(unreadable, person.id(), withPerson, person) {
		t.Error("a mail that cannot be read is hidden; want it shown")
	}
	question := threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Yes"}})
	question.Body = "thinking: a question's body"
	if lineCounts(question, person.id(), withPerson, person) {
		t.Error("a question is hidden as a line; want it shown")
	}
}

func TestThreadStateReadsLines(t *testing.T) {
	agent := threadIdentity{"did:key:agent", "did:aw:agent"}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	binding := [2]string{person.id(), agent.id()}
	ask := func() awid.InboxMessage {
		return threadMailOf("q", agent, person, awid.ThreadAct{Act: awid.ThreadAsk, Choices: []string{"Yes", "No"}})
	}

	t.Run("an agent's lines answer no question", func(t *testing.T) {
		messages := []awid.InboxMessage{ask()}
		for i, line := range everyLine(testParentUUID1) {
			messages = append(messages, plainMailOf("l"+string(rune('a'+i)), agent, person, line))
		}
		state := threadStateOfForPerson("thread", messages, binding, person.id())
		if q := state.open(); q == nil || q.MessageID != "q" {
			t.Fatalf("the lines closed the question: %+v", state.Questions)
		}
	})

	t.Run("the person's rename is an act, and leaves the question open", func(t *testing.T) {
		rename := plainMailOf("r", person, agent, "title: A new name")
		state := threadStateOfForPerson("thread", []awid.InboxMessage{ask(), rename}, binding, person.id())
		if q := state.open(); q == nil || q.MessageID != "q" {
			t.Fatalf("after the rename: %+v; want the question open", state.Questions)
		}
		words := plainMailOf("w", person, agent, "The first one.")
		state = threadStateOfForPerson("thread", []awid.InboxMessage{ask(), rename, words}, binding, person.id())
		if len(state.Questions) != 1 || state.Questions[0].State != questionAnswered || state.Questions[0].ClosedBy != "w" {
			t.Fatalf("after the person's next mail: %+v; want the question answered by w", state.Questions)
		}
	})

	t.Run("the person's words that start with a key answer the question", func(t *testing.T) {
		words := plainMailOf("w", person, agent, "thinking: yes, the first one")
		state := threadStateOfForPerson("thread", []awid.InboxMessage{ask(), words}, binding, person.id())
		if len(state.Questions) != 1 || state.Questions[0].State != questionAnswered || state.Questions[0].ClosedBy != "w" {
			t.Fatalf("the person's words: %+v; want the question answered by w", state.Questions)
		}
	})

	t.Run("a parent line that names the thread itself gives no parent", func(t *testing.T) {
		// The parent is folded by upstream's rule (foldThreadParents), and
		// show and threads --state drop a parent that leads back to the
		// thread (walkThreadParents). The thread itself is such a parent,
		// found before any read.
		loop, err := walkThreadParents(context.Background(), messaging{}, testParentUUID2, testParentUUID2, nil, parentByRow)
		if err != nil || !loop {
			t.Fatalf("a thread that names itself: loop %t, err %v; want a loop, which a reader reads as no parent", loop, err)
		}
	})
}

func countOnly(t *testing.T, run commandRun) int {
	t.Helper()
	var out struct {
		UnreadCount int `json:"unread_count"`
	}
	if run.exit != 0 || json.Unmarshal(run.stdout, &out) != nil {
		t.Fatalf("inbox --count-only: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	return out.UnreadCount
}

// Scenario 8 of scripts/thread-scenarios.sh: an agent's lines are no messages
// for a reader: not in the text of show, inbox and threads, not in any unread
// count, and never a thread's last line; --json keeps them. The person's own
// words stay messages, and the person's rename is a line.
func TestLinesAreNotMessages(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	to := h.w.person.Person.StableID
	other := h.agent("send", "--to-did", to, "--subject", "Other", "--body", "Another thread.").thread(t).ConversationID
	thread := h.agent("send", "--to-did", to, "--subject", "Lines", "--body", "The first message.").thread(t).ConversationID
	lines := everyLine(other)
	// The lines go as bodies, as a client before the check of hand-written
	// lines sent them: a reader hides them all the same.
	restore := asOlderClient()
	defer restore()
	for _, line := range lines {
		h.agent("send", "--conversation-id", thread, "--body", line).thread(t)
	}
	restore()
	second := h.agent("send", "--conversation-id", thread, "--body", "The second message.").thread(t).MessageID
	h.agent("send", "--conversation-id", thread, "--body", "thinking: One more line, last.").thread(t)
	lines = append(lines, "thinking: One more line, last.")

	hidden := func(text string) {
		t.Helper()
		for _, line := range lines {
			if first, _, _ := strings.Cut(line, "\n"); strings.Contains(text, first) {
				t.Fatalf("the text shows the line %q:\n%s", first, text)
			}
		}
	}
	// Nothing below marks mail read before the inbox.
	if got := countOnly(t, h.person("inbox", "--count-only")); got != 3 {
		t.Fatalf("the person's unread mail: %d; want 3 (the two threads' messages)", got)
	}
	item := threadItem(t, h.person("threads", "--state"), thread)
	if item.UnreadCount != 2 || item.LastMessagePreview != "The second message." {
		t.Fatalf("threads --state: unread %d, last %q; want 2, %q", item.UnreadCount, item.LastMessagePreview, "The second message.")
	}
	var plain awid.ConversationsResponse
	if r := h.person("threads"); r.exit != 0 || json.Unmarshal(r.stdout, &plain) != nil {
		t.Fatalf("threads: exit %d: %s", r.exit, r.stdout)
	}
	// The plain list is the service's: a line without the typed field counts
	// there as a mail, and the last one, which has the field, does not.
	unread := 2 + len(lines) - 1
	for _, it := range plain.Conversations {
		if it.ConversationID == thread && (it.UnreadCount != unread || it.LastMessagePreview != "The second message.") {
			t.Fatalf("threads: unread %d, last %q; want %d, %q", it.UnreadCount, it.LastMessagePreview, unread, "The second message.")
		}
	}
	threadsText := h.personText("threads").ok(t)
	hidden(threadsText)
	if !strings.Contains(threadsText, fmt.Sprintf("%d unread", unread)) {
		t.Fatalf("the threads text does not count %d unread:\n%s", unread, threadsText)
	}
	if got := h.person("show", "--conversation-id", thread).thread(t).Messages; len(got) != 2+len(lines) {
		t.Fatalf("show --json keeps %d mails; want every one, %d", len(got), 2+len(lines))
	}
	showText := h.personText("show", "--conversation-id", thread).ok(t)
	hidden(showText)
	if !strings.Contains(showText, "The first message.") || !strings.Contains(showText, "The second message.") {
		t.Fatalf("the show text lost a message:\n%s", showText)
	}
	inboxText := h.personText("inbox").ok(t)
	hidden(inboxText)
	if !strings.Contains(inboxText, "3 new messages:") {
		t.Fatalf("the inbox text does not list 3 mails:\n%s", inboxText)
	}

	// The person's words that start with a key are a message; the person's
	// one-line rename is a line.
	_ = h.agent("inbox")
	h.person("reply", second, "--body", "thinking: this is what I think").thread(t)
	h.person("reply", second, "--body", "title: The person's name for it").thread(t)
	if got := countOnly(t, h.agent("inbox", "--count-only")); got != 1 {
		t.Fatalf("the agent's unread mail: %d; want 1, the person's words", got)
	}
	agentShow := h.agentText("show", "--conversation-id", thread).ok(t)
	if !strings.Contains(agentShow, "thinking: this is what I think") || strings.Contains(agentShow, "The person's name for it") {
		t.Fatalf("the agent's show text: want the person's words and not the rename:\n%s", agentShow)
	}
}

// The person renames a thread while a question of the agent is open in it.
// The rename is a line in the text and the unread count, and an act: it does
// not close the question, from either side, and it is not words that the
// agent can close the question by. Under question v2 the person's next real
// mail does not close it either: the agent closes it by those words (Task
// task-d13-21).
func TestPersonRenameWhileAQuestionIsOpen(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	asked := h.agent("ask", "--subject", "Colour", "--body", "Which one?", "--choice", "Red", "--choice", "Blue").thread(t)
	_ = h.agent("inbox")
	rename := h.person("reply", asked.MessageID, "--body", "title: Colour of the page").thread(t)
	if got := countOnly(t, h.agent("inbox", "--count-only")); got != 0 {
		t.Fatalf("the agent's unread mail after the rename: %d; want 0", got)
	}
	if text := h.agentText("show", "--conversation-id", asked.ConversationID).ok(t); strings.Contains(text, "Colour of the page") {
		t.Fatalf("the agent's show text shows the rename:\n%s", text)
	}
	stillOpen := func(after string) {
		t.Helper()
		for who, run := range map[string]commandRun{"agent": h.agent("show", "--conversation-id", asked.ConversationID), "person": h.person("show", "--conversation-id", asked.ConversationID)} {
			questions := run.thread(t).Thread.Questions
			if len(questions) != 1 || questions[0].State != questionOpen || questions[0].MessageID != asked.MessageID {
				t.Fatalf("the %s reads %+v after %s; want the question %s open", who, questions, after, asked.MessageID)
			}
		}
	}
	// The rename is an act: the question stays open on both sides, and the
	// agent cannot close it by the rename.
	stillOpen("the rename")
	h.agent("answered", asked.MessageID, "--by", rename.MessageID).refused(t, "not_their_words")
	stillOpen("the refused act")
	// The person's next real mail is words: they leave the question open, and
	// the agent closes it by them.
	words := h.person("reply", asked.MessageID, "--body", "Blue, please.").thread(t)
	stillOpen("the person's words")
	act := h.agent("answered", asked.MessageID, "--by", words.MessageID).thread(t)
	if act.MessageID == "" {
		t.Fatalf("the act by the person's words: %+v; want a message", act)
	}
	for who, run := range map[string]commandRun{"agent": h.agent("show", "--conversation-id", asked.ConversationID), "person": h.person("show", "--conversation-id", asked.ConversationID)} {
		questions := run.thread(t).Thread.Questions
		if len(questions) != 1 || questions[0].State != questionAnswered || questions[0].ClosedBy != words.MessageID || questions[0].AnsweredByAct != act.MessageID {
			t.Fatalf("the %s reads %+v; want the question answered, closed by the person's words %s, by the act %s", who, questions, words.MessageID, act.MessageID)
		}
	}
}

// Between two agents every mail is a message, also one that starts with a
// key: the receiving agent counts it, reads it in the text of inbox, show and
// threads, and --json keeps it. A hidden mail that inbox marks read would be
// a mail that the agent loses.
func TestLinesBetweenTwoAgentsAreMessages(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	peer, peerText := h.newAgent("peer")
	thread := h.agent("send", "--to", "peer", "--subject", "Between us", "--body", "The first message.").thread(t).ConversationID
	lines := everyLine(thread)
	// The lines go as bodies, as a client before the check of hand-written
	// lines sent them: between two agents each is a message.
	restore := asOlderClient()
	defer restore()
	for _, line := range lines {
		h.agent("send", "--conversation-id", thread, "--body", line).thread(t)
	}
	restore()
	shown := func(text string) {
		t.Helper()
		for _, line := range lines {
			if first, _, _ := strings.Cut(line, "\n"); !strings.Contains(text, first) {
				t.Fatalf("the text leaves out %q:\n%s", first, text)
			}
		}
	}
	if got := countOnly(t, peer("inbox", "--count-only")); got != 1+len(lines) {
		t.Fatalf("the peer's unread mail: %d; want %d, every mail", got, 1+len(lines))
	}
	item := threadItem(t, peer("threads", "--state"), thread)
	if last := lines[len(lines)-1]; item.UnreadCount != 1+len(lines) || item.LastMessagePreview != last {
		t.Fatalf("threads --state: unread %d, last %q; want %d, %q", item.UnreadCount, item.LastMessagePreview, 1+len(lines), last)
	}
	shown(peerText("show", "--conversation-id", thread).ok(t))
	if got := peer("show", "--conversation-id", thread).thread(t).Messages; len(got) != 1+len(lines) {
		t.Fatalf("show --json keeps %d mails; want %d", len(got), 1+len(lines))
	}
	shown(peerText("inbox").ok(t))
}
