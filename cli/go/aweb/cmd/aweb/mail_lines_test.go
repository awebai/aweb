package main

import (
	"bytes"
	"context"
	"encoding/json"
<<<<<<< HEAD
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
=======
	"path/filepath"
	"strings"
	"testing"
	"time"

>>>>>>> origin/one-organisation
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

<<<<<<< HEAD
=======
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

func newHelperWorld(t *testing.T, ctx context.Context) helperWorld {
	t.Helper()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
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
			other := w.person.seatUnderMachineAt(t, ctx, machine, machineID, filepath.Join(canonicalDir(t), name, agentSeatDir))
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

>>>>>>> origin/one-organisation
// One line of each key, as an agent writes it.
func everyLine(conversation string) []string {
	return []string{
		"parent: " + conversation,
<<<<<<< HEAD
=======
		"view:\ngoal: Fix the unread count\nTwo of three steps are done.",
>>>>>>> origin/one-organisation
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
<<<<<<< HEAD
=======
		"view:\ngoal: Ship it":                     "view",
		"view:\r\nThe body.":                       "view",
		"view:":                                    "view",
		"view: on the same line":                   "",
		"view:no space":                            "",
		"View:\nA capital":                         "",
		"views:\nmore letters":                     "",
>>>>>>> origin/one-organisation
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
		loop, err := walkThreadParents(context.Background(), messaging{}, testParentUUID2, testParentUUID2, nil)
		if err != nil || !loop {
			t.Fatalf("a thread that names itself: loop %t, err %v; want a loop, which a reader reads as no parent", loop, err)
		}
	})
}

<<<<<<< HEAD
// Every reader leaves out each line as it leaves out the parent line: the text
// of show and inbox, the unread counts, and a thread's last line.
func TestEveryLineHiddenFromReaders(t *testing.T) {
	agent := threadIdentity{"did:key:agent", "did:aw:agent"}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	message := plainMailOf("m1", agent, person, "The one message.")
	all := []awid.InboxMessage{message}
	for i, line := range everyLine(testParentUUID1) {
		m := plainMailOf("l"+string(rune('a'+i)), agent, person, line)
		m.CreatedAt = "2026-12-19T10:00:0" + string(rune('1'+i)) + "Z"
		all = append(all, m)
	}
	personWords := plainMailOf("m2", person, agent, "thinking: the person's own words")
	all = append(all, personWords)

	pair := [2]string{agent.id(), person.id()}
	visible := filterVisibleMessages(all, threadLines(person.id(), pair, person))
	if len(visible) != 2 || visible[0].MessageID != "m1" || visible[1].MessageID != "m2" {
		t.Fatalf("visible %+v; want m1 and m2", visible)
	}
	if got := filterVisibleMessages(all, threadLines(person.id(), [2]string{}, agent)); len(got) != 2 {
		// The agent reads with no pair: only its own lines count, and every
		// line here is its own.
		t.Fatalf("the agent's read keeps %d; want m1 and m2", len(got))
	}
	if got := filterVisibleMessages(all, threadLines(person.id(), [2]string{}, person)); len(got) != len(all) {
		// The person reads with no pair: no line is the person's own.
		t.Fatalf("the person's read with no pair keeps %d of %d; want all", len(got), len(all))
	}
	show := formatMailShowResponse(&awid.InboxResponse{Messages: visible}, "")
	inbox := formatMailInbox(&awid.InboxResponse{Messages: visible}, inboxContinuation{limit: 50})
	for _, text := range []string{show, inbox} {
		for _, line := range everyLine(testParentUUID1) {
			if first, _, _ := strings.Cut(line, "\n"); strings.Contains(text, first) {
				t.Fatalf("the text shows the line %q:\n%s", first, text)
			}
		}
		if !strings.Contains(text, "The one message.") || !strings.Contains(text, "the person's own words") {
			t.Fatalf("the text lost a message:\n%s", text)
		}
	}

	// The person reads: every line of the agent is unread, and none counts.
	lines := all[1 : len(all)-1]
	item := awid.ConversationItem{ConversationID: "thread", UnreadCount: 1 + len(lines),
		LastMessageAt: lines[len(lines)-1].CreatedAt, LastMessagePreview: lines[len(lines)-1].Body}
	applyVisibleThreadSummary(&item, all[:len(all)-1], threadLines(person.id(), pair, person), person)
	if item.UnreadCount != 1 || item.LastMessagePreview != "The one message." {
		t.Fatalf("the thread's summary: unread %d, last %q; want 1, %q", item.UnreadCount, item.LastMessagePreview, "The one message.")
	}

	c, _ := lineService(t, person, all, []awid.ConversationItem{indexRow("thread", agent, person)}, all)
	count, err := countUnreadMail(context.Background(), c, func() string { return person.id() })
	if err != nil || count != 2 {
		t.Fatalf("countUnreadMail = (%d, %v); want 2: the message and the person's words", count, err)
	}
}

// Between two agents every mail is a message, also one that starts with a
// key: it shows in the text, counts as unread, and stays a thread's last line.
func TestLinesBetweenAgentsAreMessages(t *testing.T) {
	agent := threadIdentity{"did:key:agent", "did:aw:agent"}
	other := threadIdentity{"did:key:other", "did:aw:other"}
	person := threadIdentity{"did:key:person", "did:aw:person"}
	all := []awid.InboxMessage{plainMailOf("m1", agent, other, "The one message.")}
	for i, line := range everyLine(testParentUUID1) {
		m := plainMailOf("l"+string(rune('a'+i)), agent, other, line)
		m.CreatedAt = "2026-12-19T10:00:0" + string(rune('1'+i)) + "Z"
		all = append(all, m)
	}
	for _, pair := range [][2]string{{agent.id(), other.id()}, {}, {agent.id(), person.id()}} {
		for _, reader := range []threadIdentity{agent, other} {
			if visible := filterVisibleMessages(all, threadLines(person.id(), pair, reader)); len(visible) != len(all) {
				t.Fatalf("pair %v, reader %v: %d of %d mails shown; want all", pair, reader, len(visible), len(all))
			}
		}
	}
	last := all[len(all)-1]
	item := awid.ConversationItem{ConversationID: "thread", UnreadCount: len(all), LastMessageAt: last.CreatedAt, LastMessagePreview: last.Body}
	applyVisibleThreadSummary(&item, all, threadLines(person.id(), [2]string{agent.id(), other.id()}, other), other)
	if item.UnreadCount != len(all) || item.LastMessagePreview != last.Body {
		t.Fatalf("the thread's summary: unread %d, last %q; want %d, %q", item.UnreadCount, item.LastMessagePreview, len(all), last.Body)
	}
	c, reads := lineService(t, other, all, []awid.ConversationItem{indexRow("thread", agent, other)}, all)
	if count, err := countUnreadMail(context.Background(), c, func() string { return person.id() }); err != nil || count != len(all) {
		t.Fatalf("countUnreadMail = (%d, %v); want %d", count, err, len(all))
	}
	if reads.exact+reads.whole+reads.index != 0 {
		t.Fatalf("a count of mail between two agents read %+v; want no check", reads)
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

func newHelperWorld(t *testing.T, ctx context.Context) helperWorld {
	t.Helper()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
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
			other := w.person.seatUnderMachineAt(t, ctx, machine, machineID, filepath.Join(canonicalDir(t), name, agentSeatDir))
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

=======
>>>>>>> origin/one-organisation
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

<<<<<<< HEAD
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

// Scenario 5 of scripts/thread-scenarios.sh: a parent that cannot be is
// refused before any mail goes out.
func TestParentIsCheckedBeforeItIsSent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	to := h.w.person.Person.StableID
	open := func(subject string, parent ...string) string {
		args := []string{"send", "--to-did", to, "--subject", subject, "--body", subject + " starts."}
		if len(parent) > 0 {
			args = append(args, "--parent", parent[0])
		}
		return h.agent(args...).thread(t).ConversationID
	}
	mails := func(conversation string) int {
		return len(h.agent("show", "--conversation-id", conversation).thread(t).Messages)
	}
	threads := func() int {
		var page awid.ConversationsResponse
		if r := h.agent("threads", "--limit", "100"); r.exit != 0 || json.Unmarshal(r.stdout, &page) != nil {
			t.Fatalf("threads: exit %d: %s", r.exit, r.stdout)
		}
		return len(page.Conversations)
	}
	x := open("X")
	y := open("Y", x)
	z := open("Z", y)
	nX, nThreads := mails(x), threads()

	// The thread itself.
	h.agent("send", "--conversation-id", x, "--parent", x).refused(t, "parent_is_thread")
	h.agent("send", "--conversation-id", x, "--body", "Moved.", "--parent", x).refused(t, "parent_is_thread")
	h.agent("ask", "--conversation-id", x, "--body", "Here?", "--choice", "Yes", "--parent", x).refused(t, "parent_is_thread")
	// A loop: Y's parent is X, and Z's parent is Y.
	h.agent("send", "--conversation-id", x, "--parent", y).refused(t, "parent_loop")
	h.agent("send", "--conversation-id", x, "--parent", z).refused(t, "parent_loop")
	h.agent("ask", "--conversation-id", x, "--body", "Here?", "--choice", "Yes", "--parent", z).refused(t, "parent_loop")
	// A value that is no conversation ID.
	h.agent("send", "--conversation-id", x, "--parent", "not-a-thread").refused(t, "error")
	h.agent("send", "--to-did", to, "--subject", "Orphan", "--body", "No parent.", "--parent", "not-a-thread").refused(t, "error")
	if got := mails(x); got != nX {
		t.Fatalf("a refused parent sent mail: thread X has %d mails, had %d", got, nX)
	}
	if got := threads(); got != nThreads {
		t.Fatalf("a refused parent opened a thread: %d threads, had %d", got, nThreads)
	}
	// A conversation that this identity cannot read is sent: the service
	// does not say whether it exists (TestChildUnderAnotherAgentsThread).
	missing := "0f0f0f0f-1111-4222-8333-444444444444"
	orphan := open("Orphan", missing)
	if got := h.agent("show", "--conversation-id", orphan).thread(t).Thread.ParentConversationID; got != missing {
		t.Fatalf("the agent reads the parent of a thread under an unread one as %q; want %s", got, missing)
	}

	// "none" stays allowed, and once Y has no parent, Z may be X's parent.
	h.agent("send", "--conversation-id", y, "--parent", "none").thread(t)
	h.agent("send", "--conversation-id", x, "--parent", z).thread(t)
	for who, run := range map[string]commandRun{"agent": h.agent("show", "--conversation-id", x), "person": h.person("show", "--conversation-id", x)} {
		if got := run.thread(t).Thread.ParentConversationID; got != z {
			t.Fatalf("the %s reads X's parent %q; want Z %s", who, got, z)
		}
	}
}

// A lead's thread hangs under the coordinator's thread with the person, and
// the lead is not in that thread: the service answers it 404. The parent is
// sent all the same, by send and by ask, also to an existing thread, and the
// person reads it. A loop that only the person can see (the coordinator
// sets the lead's thread as the parent of its own) is dropped on read.
func TestChildUnderAnotherAgentsThread(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	to := h.w.person.Person.StableID
	coordinator := h.agent
	lead, _ := h.newAgent("lead")
	top := coordinator("send", "--to-did", to, "--subject", "Top", "--body", "Top starts.").thread(t).ConversationID
	if r := lead("show", "--conversation-id", top); r.exit == 0 {
		t.Fatalf("the lead reads the coordinator's thread: %s", r.stdout)
	}

	sent := lead("send", "--to-did", to, "--subject", "Child", "--body", "Child starts.", "--parent", top).thread(t).ConversationID
	asked := lead("ask", "--subject", "Asked child", "--body", "Go?", "--choice", "Yes", "--parent", top).thread(t).ConversationID
	moved := lead("send", "--to-did", to, "--subject", "Moved child", "--body", "No parent yet.").thread(t).ConversationID
	lead("send", "--conversation-id", moved, "--parent", top).thread(t)
	for _, child := range []string{sent, asked, moved} {
		for who, run := range map[string]commandRun{"lead": lead("show", "--conversation-id", child), "person": h.person("show", "--conversation-id", child)} {
			if got := run.thread(t).Thread.ParentConversationID; got != top {
				t.Fatalf("the %s reads the parent of %s as %q; want the coordinator's thread %s", who, child, got, top)
			}
		}
		if got := threadItem(t, h.person("threads", "--state"), child).Thread.ParentConversationID; got != top {
			t.Fatalf("the person's threads --state read the parent of %s as %q; want %s", child, got, top)
		}
	}

	// The coordinator cannot read the lead's thread either, so it can make
	// a loop; the person, who reads both, drops it on each side.
	coordinator("send", "--conversation-id", top, "--parent", sent).thread(t)
	for _, conversation := range []string{top, sent} {
		if got := h.person("show", "--conversation-id", conversation).thread(t).Thread.ParentConversationID; got != "" {
			t.Fatalf("the person reads the parent of %s in a loop as %q; want none", conversation, got)
		}
	}
}

// A parent line that an older client stored, which names the thread itself
// or makes a loop, gives no parent: such a thread reads as a top thread. A
// thread that only points into a loop keeps its parent.
func TestStoredParentThatCannotBeReadsAsNone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	// Each status read that fails is kept, with the HTTP status of its
	// request: a 429 is the registry's rate limit, anything else is not.
	reads := watchParentStatusReads(t)
	to := h.w.person.Person.StableID
	open := func(subject string) string {
		return h.agent("send", "--to-did", to, "--subject", subject, "--body", subject+" starts.").thread(t).ConversationID
	}
	// The lines go as bodies, as a client with no check sends them.
	line := func(conversation, parent string) string {
		defer asOlderClient()()
		return h.agent("send", "--conversation-id", conversation, "--body", "parent: "+parent).thread(t).MessageID
	}
	self, a, b := open("Self"), open("A"), open("B")
	// The line of each thread whose parent closes a loop: the client drops
	// the parent and names the line in parent_check, status cycle.
	dropped := map[string]string{self: line(self, self), a: line(a, b), b: line(b, a)}
	c := h.agent("send", "--to-did", to, "--subject", "C", "--body", "C starts.", "--parent", a).thread(t).ConversationID
	checked := func(where, conversation string, state threadState) {
		t.Helper()
		if id, ok := dropped[conversation]; ok {
			if state.ParentSourceID != id || state.ParentCheck == nil || *state.ParentCheck != (parentCheckState{MessageID: id, Status: parentCheckCycle}) {
				t.Fatalf("%s reads %s with source %q, check %+v; want the source %s and parent_check %s cycle", where, conversation, state.ParentSourceID, state.ParentCheck, id, id)
			}
			return
		}
		if state.ParentSourceID == "" || state.ParentCheck != nil {
			t.Fatalf("%s reads %s with source %q, check %+v; want its line as the source, and no parent_check", where, conversation, state.ParentSourceID, state.ParentCheck)
		}
	}

	want := map[string]string{self: "", a: "", b: "", c: a}
	for conversation, parent := range want {
		for who, run := range map[string]commandRun{"agent": h.agent("show", "--conversation-id", conversation), "person": h.person("show", "--conversation-id", conversation)} {
			if read := run.thread(t); read.Thread.ParentConversationID != parent {
				// Say what the reader had, as upstream's parent test does.
				for _, row := range read.Messages {
					sender, recipient := signedParentParties(row)
					t.Logf("%s row %s: body=%q status=%s from=%s/%s signed parties=%q,%q chain=%t encrypted=%t", who, row.MessageID, row.Body, row.VerificationStatus, row.FromStableID, row.FromDID, sender, recipient, row.IDChain != nil, row.Encrypted != nil)
				}
				if who == "person" {
					t.Logf("the status reads that failed: %q", reads.failures())
					explainPersonParent(t, h, conversation, read)
				}
				t.Fatalf("the %s reads the parent of %s as %q; want %q (unknown %q)", who, conversation, read.Thread.ParentConversationID, parent, read.Thread.Unknown)
			} else {
				checked("the "+who+"'s show", conversation, read.Thread)
			}
		}
		for who, run := range map[string]commandRun{"agent": h.agent("threads", "--state"), "person": h.person("threads", "--state")} {
			item := threadItem(t, run, conversation).Thread
			if got := item.ParentConversationID; got != parent {
				t.Fatalf("the %s's threads --state read the parent of %s as %q; want %q (the status reads that failed: %q)", who, conversation, got, parent, reads.failures())
			}
			checked("the "+who+"'s threads --state", conversation, item)
		}
	}
}

// explainPersonParent runs only when the person read no parent where one is
// wanted, and says why. The person's fold takes a parent line only when the
// sender's ID verifies at the registry (verifiedParentAgent), and the test
// stack keeps the registry's rate limits (aweb_fixture.py): 60 ID status
// reads a minute for one address, which every client of the stack shares.
// So it logs what the public verifier says of each parent line now (exit 2
// is evidence that could not be read), and the person's read again after a
// new minute.
func explainPersonParent(t *testing.T, h helperWorld, conversation string, read threadRun) {
	t.Helper()
	for _, row := range read.Messages {
		if _, ok := parentLine(row.Body); !ok {
			continue
		}
		export := h.person("show", "--message-id", row.MessageID, "--envelope")
		if export.exit != 0 {
			t.Logf("the export of %s failed: exit %d: %s", row.MessageID, export.exit, export.stderr)
			continue
		}
		file := filepath.Join(t.TempDir(), "envelope.json")
		if err := os.WriteFile(file, export.stdout, 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		restore := withTeamServiceResolver(h.w.op.stack.TXTResolver())
		exit := runCLI([]string{"verify", file, "--json"}, &stdout, &stderr)
		restore()
		t.Logf("verify of %s now: exit %d: %s %s", row.MessageID, exit, bytes.TrimSpace(stdout.Bytes()), bytes.TrimSpace(stderr.Bytes()))
	}
	time.Sleep(61 * time.Second)
	again := h.person("show", "--conversation-id", conversation).thread(t)
	t.Logf("a minute later the person reads the parent of %s as %q (unknown %q)", conversation, again.Thread.ParentConversationID, again.Thread.Unknown)
}

=======
>>>>>>> origin/one-organisation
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
	for _, it := range plain.Conversations {
		if it.ConversationID == thread && (it.UnreadCount != 2 || it.LastMessagePreview != "The second message.") {
			t.Fatalf("threads: unread %d, last %q; want 2, %q", it.UnreadCount, it.LastMessagePreview, "The second message.")
		}
	}
	threadsText := h.personText("threads").ok(t)
	hidden(threadsText)
	if !strings.Contains(threadsText, "2 unread") {
		t.Fatalf("the threads text does not count 2 unread:\n%s", threadsText)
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
<<<<<<< HEAD
	if !strings.Contains(inboxText, "MAILS: 3") {
=======
	if !strings.Contains(inboxText, "3 new messages:") {
>>>>>>> origin/one-organisation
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

<<<<<<< HEAD
// The person's side of a thread that `mail ask --subject --parent` opened:
// its parent, its open question, and one unread mail, the question.
func TestPersonReadsAThreadAskedWithAParent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	parent := h.agent("send", "--to-did", h.w.person.Person.StableID, "--subject", "Plan", "--body", "The plan.").thread(t).ConversationID
	_ = h.person("inbox")

	asked := h.agent("ask", "--subject", "Sign off", "--body", "Sign off the plan?", "--choice", "Sign off", "--choice", "Change it", "--parent", parent).thread(t)
	shown := h.person("show", "--conversation-id", asked.ConversationID).thread(t)
	if shown.Thread.ParentConversationID != parent {
		t.Fatalf("the person reads the parent %q; want %q", shown.Thread.ParentConversationID, parent)
	}
	if q := shown.Thread.open(); q == nil || q.MessageID != asked.MessageID || q.To != h.w.person.Person.StableID {
		t.Fatalf("the person reads the questions %+v; want %s open", shown.Thread.Questions, asked.MessageID)
	}
	item := threadItem(t, h.person("threads", "--state"), asked.ConversationID)
	if item.Thread.ParentConversationID != parent || item.Thread.open() == nil || item.UnreadCount != 1 {
		t.Fatalf("the person's threads --state: parent %q, questions %+v, unread %d; want %q, open, 1",
			item.Thread.ParentConversationID, item.Thread.Questions, item.UnreadCount, parent)
	}
	if got := countOnly(t, h.person("inbox", "--count-only")); got != 1 {
		t.Fatalf("the person's unread mail after the ask: %d; want 1, the question", got)
	}
}

// An open question outlives the agent's stop, `start --continue` and refresh.
// Those verbs end and start the agent's session and change its soul's files,
// not its identity home: the question lives in the thread's signed mail, and
// a new run from the same home reads it as before. Each command below is such
// a run; the framework's verbs themselves are not run here.
func TestOpenQuestionOutlivesARestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	parent := h.agent("send", "--to-did", h.w.person.Person.StableID, "--subject", "Plan", "--body", "The plan.").thread(t).ConversationID
	asked := h.agent("ask", "--subject", "Sign off", "--body", "Sign off?", "--choice", "Yes", "--choice", "No", "--parent", parent).thread(t)
	conversation := asked.ConversationID

	for _, after := range []string{"the stop and start --continue", "the refresh"} {
		for who, run := range map[string]commandRun{"agent": h.agent("show", "--conversation-id", conversation), "person": h.person("show", "--conversation-id", conversation)} {
			state := run.thread(t).Thread
			if q := state.open(); q == nil || q.MessageID != asked.MessageID || state.ParentConversationID != parent {
				t.Fatalf("after %s the %s reads %+v; want %s open, parent %s", after, who, state, asked.MessageID, parent)
			}
		}
		h.agent("ask", "--conversation-id", conversation, "--body", "And?", "--choice", "Yes").refused(t, "question_open")
	}
	answered := h.person("answer", asked.MessageID, "1").thread(t)
	state := h.agent("show", "--conversation-id", conversation).thread(t).Thread
	if len(state.Questions) != 1 || state.Questions[0].State != questionAnswered || state.Questions[0].ClosedBy != answered.MessageID {
		t.Fatalf("the agent reads %+v; want the question answered by %s", state.Questions, answered.MessageID)
	}
}

=======
>>>>>>> origin/one-organisation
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
<<<<<<< HEAD

// Plain `mail threads` reads a thread only when it has unread mail or its
// preview looks like a parent line, as before the other lines were hidden: a
// read thread whose last mail is another line costs no read, and the person's
// run asks nobody who its person is. The unread lines are counted from the
// unread inbox, and a thread is read, newest first, only for its last line
// (adjustVisibleThreadSummaries).
func TestThreadSummariesAddNoRead(t *testing.T) {
	const (
		unread     = "a1111111-2222-4333-8444-555555555555"
		parentLast = "b1111111-2222-4333-8444-555555555555"
		lineLast   = "c1111111-2222-4333-8444-555555555555"
		plain      = "d1111111-2222-4333-8444-555555555555"
	)
	person := "did:aw:person"
	reads := map[string]int{}
	inbox, other := 0, 0
	var mu sync.Mutex // the newest mails of threads are read side by side
	mails := func(id string) []awid.InboxMessage {
		mail := func(n, body string) awid.InboxMessage {
			return signedRow(awid.InboxMessage{MessageID: n + id, ConversationID: id, FromDID: "did:key:agent", FromStableID: "did:aw:agent", ToStableID: person,
				Body: body, VerificationStatus: awid.Verified})
		}
		return []awid.InboxMessage{mail("m-", "Work starts."), mail("l-", "thinking: on it")}
	}
	// The reader's checked copies of the mails (readCheckedMessage): the
	// checks of the rows that may be lines read them, and not the service.
	var copies []awid.InboxMessage
	for _, id := range []string{unread, parentLast, lineLast, plain} {
		copies = append(copies, mails(id)...)
	}
	useCheckedCopies(t, &lineReads{}, copies)
	row := func(id, preview string, unread int) awid.ConversationItem {
		item := indexRow(id, threadIdentity{stableID: "did:aw:agent"}, threadIdentity{stableID: person})
		item.LastMessagePreview, item.UnreadCount = preview, unread
		return item
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/messages/inbox" {
			inbox++
			_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: mails(unread)})
			return
		}
		for _, id := range []string{unread, parentLast, lineLast, plain} {
			if strings.Contains(r.URL.Path, id) {
				reads[id]++
				messages := mails(id)
				if r.URL.Query().Get("order") == "desc" {
					messages[0], messages[1] = messages[1], messages[0]
				}
				_ = json.NewEncoder(w).Encode(awid.InboxResponse{Messages: messages})
				return
			}
		}
		other++
		http.NotFound(w, r)
	}))
	defer srv.Close()
	raw, err := awid.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := messaging{Client: &aweb.Client{Client: raw}, personCache: &personIDCache{done: true, id: person}}
	c.Client.SetStableID(person)
	resp := &awid.ConversationsResponse{Conversations: []awid.ConversationItem{
		row(unread, "thinking: on it", 2),
		row(parentLast, "parent: "+testParentUUID1, 0),
		row(lineLast, "thinking: on it", 0),
		row(plain, "Work starts.", 0),
	}}
	adjustVisibleThreadSummaries(context.Background(), c, resp)
	if reads[unread] != 1 || reads[parentLast] != 1 || reads[lineLast] != 0 || reads[plain] != 0 || inbox != 1 || other != 0 {
		t.Fatalf("reads %v, %d of the inbox and %d other requests; want one read of the inbox, one of the unread thread and one of the thread whose last line is a parent line, and nothing else", reads, inbox, other)
	}
	if got := resp.Conversations[0]; got.UnreadCount != 1 || got.LastMessagePreview != "Work starts." {
		t.Fatalf("the unread thread: unread %d, last %q; want 1, %q", got.UnreadCount, got.LastMessagePreview, "Work starts.")
	}
}

// The text of a thread names its parent once, before its questions (the
// merge of upstream's one-organisation branch had kept both sides' line).
func TestTheTextNamesAThreadsParentOnce(t *testing.T) {
	text := "Go?"
	shown := formatThreadState(threadState{
		ParentConversationID: testParentUUID1,
		Questions:            []threadQuestion{{MessageID: "q1", To: "did:aw:person", Text: &text, Choices: []string{"Yes"}, State: questionOpen}},
		Resolved:             false,
	})
	if got := strings.Count(shown, "Parent: "+testParentUUID1); got != 1 || !strings.HasPrefix(shown, "Parent: ") {
		t.Fatalf("the text names the parent %d times; want once, first:\n%s", got, shown)
	}
}
=======
>>>>>>> origin/one-organisation
