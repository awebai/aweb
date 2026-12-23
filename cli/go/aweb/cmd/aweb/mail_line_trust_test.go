package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// rewriteStoredBody changes the stored body of one mail in the stack's own
// disposable database, as a service that changes what it stores would: the
// signature no longer covers the body, so each reader's check of the mail
// fails. Never a shared server: the stack names its database
// aw_command_<hex>, and PGHOST must be loopback.
func rewriteStoredBody(t *testing.T, ctx context.Context, database, messageID, body string) {
	t.Helper()
	if host := os.Getenv("PGHOST"); !isLoopbackHost(host) || !strings.HasPrefix(database, "aw_command_") {
		t.Fatalf("a stored mail is changed only in the disposable loopback database, PGHOST=%q", host)
	}
	update := exec.CommandContext(ctx, "psql", "-X", "-qAt", "-d", database,
		"-v", "ON_ERROR_STOP=1", "-v", "id="+messageID, "-v", "body="+body)
	update.Stdin = strings.NewReader(`UPDATE aweb.messages SET body = :'body' WHERE message_id = :'id' RETURNING message_id;`)
	out, err := update.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != messageID {
		t.Fatalf("change the stored body of %s: %q %v", messageID, out, err)
	}
}

// A mail that starts with a key is hidden, and taken out of a count, only
// when it counts as a line: verified, and the thread's agent's mail to the
// person, or the person's rename (Task task-hermione-100). On the real
// service, from the person's side: the agent's verified line is hidden and
// not counted by inbox (text and --count-only), show, threads --state and
// plain threads; a mail whose stored body the service changed into a line is
// shown, counted, and marked read by the read that showed it. A third agent
// cannot write into the thread: the service refuses it, so a third sender's
// mail reaches a reader of the thread only as a stored row that is not its
// own, whose check fails as the changed mail's does. The unit tests cover a
// verified one (TestLineCounts, TestCountUnreadMailChecksEachLine,
// TestWalkChecksEachLine).
func TestOnlyALineThatCountsIsHidden(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	database := h.w.op.stack.Database
	thread := h.agent("send", "--to-did", h.w.person.Person.StableID, "--subject", "Lines", "--body", "The first message.").thread(t).ConversationID
	line := h.agent("send", "--conversation-id", thread, "--body", "thinking: Let me look.").thread(t).MessageID
	changed := h.agent("send", "--conversation-id", thread, "--body", "The words that the store changes.").thread(t).MessageID
	rewriteStoredBody(t, ctx, database, changed, "state: working")

	third, _ := h.newAgent("third")
	if r := third("send", "--conversation-id", thread, "--body", "thinking: I am not this thread's agent."); r.exit == 0 {
		t.Fatalf("a third agent wrote into the thread of the agent and the person: %s", r.stdout)
	}

	// Nothing below marks mail read before the inbox.
	if got := countOnly(t, h.person("inbox", "--count-only")); got != 2 {
		t.Fatalf("the person's unread mail: %d; want 2, the first message and the changed mail", got)
	}
	if item := threadItem(t, h.person("threads", "--state"), thread); item.UnreadCount != 2 {
		t.Fatalf("threads --state: unread %d; want 2", item.UnreadCount)
	}
	var plain awid.ConversationsResponse
	if r := h.person("threads"); r.exit != 0 || json.Unmarshal(r.stdout, &plain) != nil {
		t.Fatalf("threads: exit %d: %s %s", r.exit, r.stdout, r.stderr)
	}
	for _, it := range plain.Conversations {
		if it.ConversationID == thread && it.UnreadCount != 2 {
			t.Fatalf("threads: unread %d; want 2", it.UnreadCount)
		}
	}
	shown := h.person("show", "--conversation-id", thread).thread(t).Messages
	if len(shown) != 3 {
		t.Fatalf("show --json keeps %d mails; want all 3", len(shown))
	}
	for _, m := range shown {
		if m.MessageID == changed && (m.VerificationStatus == awid.Verified || m.VerificationStatus == awid.VerifiedCustodial || m.Body != "state: working") {
			t.Fatalf("the changed mail reads %q, %s; want its changed body, not verified", m.Body, m.VerificationStatus)
		}
		if m.MessageID == line && m.VerificationStatus != awid.Verified {
			t.Fatalf("the agent's line is %s; want verified", m.VerificationStatus)
		}
	}
	showText := h.personText("show", "--conversation-id", thread).ok(t)
	if strings.Contains(showText, "Let me look.") || !strings.Contains(showText, "state: working") || !strings.Contains(showText, "The first message.") {
		t.Fatalf("the show text: want the first message and the changed mail, and not the line:\n%s", showText)
	}

	// The inbox shows the changed mail and marks it read; it marks the line
	// read as a line. A page of one, the newest mail, marks only it.
	page := h.personText("inbox", "--limit", "1").ok(t)
<<<<<<< HEAD
	if !strings.Contains(page, "state: working") || !strings.Contains(page, "MAILS: 1") {
=======
	if !strings.Contains(page, "state: working") || !strings.Contains(page, "1 new message:") {
>>>>>>> origin/one-organisation
		t.Fatalf("the inbox page of one: want the changed mail:\n%s", page)
	}
	if got := countOnly(t, h.person("inbox", "--count-only")); got != 1 {
		t.Fatalf("the person's unread mail after the page of one: %d; want 1, the first message", got)
	}
	inboxText := h.personText("inbox").ok(t)
<<<<<<< HEAD
	if strings.Contains(inboxText, "Let me look.") || !strings.Contains(inboxText, "The first message.") || !strings.Contains(inboxText, "MAILS: 1") {
=======
	if strings.Contains(inboxText, "Let me look.") || !strings.Contains(inboxText, "The first message.") || !strings.Contains(inboxText, "1 new message:") {
>>>>>>> origin/one-organisation
		t.Fatalf("the inbox text: want the first message, and not the line:\n%s", inboxText)
	}
	if got := countOnly(t, h.person("inbox", "--count-only")); got != 0 {
		t.Fatalf("the person's unread mail after the inbox: %d; want 0", got)
	}

	// The question code: the asker closes a question by the person's words
	// only. The person's verified rename is a line, refused as one; a mail of
	// the person whose stored body the service changed into a rename is no
	// line: words whose signature failed, refused as such. Both leave the
	// question open, and the agent reads and counts the changed mail.
	asked := h.agent("ask", "--subject", "Colour", "--body", "Which one?", "--choice", "Red", "--choice", "Blue").thread(t)
	_ = h.agent("inbox")
	rename := h.person("reply", asked.MessageID, "--body", "title: Colour of the page").thread(t).MessageID
	byRename := h.agent("answered", asked.MessageID, "--by", rename)
	byRename.refused(t, "not_their_words")
	if !strings.Contains(string(byRename.stdout), "is a line") {
		t.Fatalf("answered by the rename: %s; want it refused as a line", byRename.stdout)
	}
	words := h.person("reply", asked.MessageID, "--body", "Blue, please.").thread(t).MessageID
	rewriteStoredBody(t, ctx, database, words, "title: A name that the store wrote")
	byChanged := h.agent("answered", asked.MessageID, "--by", words)
	byChanged.refused(t, "not_their_words")
	if strings.Contains(string(byChanged.stdout), "is a line") || !strings.Contains(string(byChanged.stdout), "signature") {
		t.Fatalf("answered by the changed mail: %s; want it refused for its signature, not as a line", byChanged.stdout)
	}
	for who, run := range map[string]commandRun{"agent": h.agent("show", "--conversation-id", asked.ConversationID), "person": h.person("show", "--conversation-id", asked.ConversationID)} {
		if questions := run.thread(t).Thread.Questions; len(questions) != 1 || questions[0].State != questionOpen {
			t.Fatalf("the %s reads %+v; want the question open", who, questions)
		}
	}
	if got := countOnly(t, h.agent("inbox", "--count-only")); got != 1 {
		t.Fatalf("the agent's unread mail: %d; want 1, the changed mail, and not the rename", got)
	}
	agentShow := h.agentText("show", "--conversation-id", asked.ConversationID).ok(t)
	if !strings.Contains(agentShow, "A name that the store wrote") || strings.Contains(agentShow, "Colour of the page") {
		t.Fatalf("the agent's show text: want the changed mail and not the rename:\n%s", agentShow)
	}
}
