package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A 501-message thread crosses the real service's 500-message page boundary.
// Either window reuses the reads that compute thread state, and who the thread
// is with is read by its ID, not looked for in the list of threads.
func TestMailShowNewestReadsTheWholeThreadOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")

	const total = 501
	ids := make([]string, 0, total)
	var conversation string
	for i := 1; i <= total; i++ {
		sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{
			ConversationID: conversation, ToAlias: "alice", Subject: "long thread", Body: fmt.Sprintf("note %d", i),
		})
		if err != nil {
			t.Fatalf("send mail %d: %v", i, err)
		}
		if i == 1 {
			conversation = sent.ConversationID
		}
		ids = append(ids, sent.MessageID)
	}

	// A second, short thread: a window it exactly fills leaves nothing out.
	var short string
	for i := 1; i <= 2; i++ {
		sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: short, ToAlias: "alice", Subject: "short thread", Body: fmt.Sprintf("short %d", i)})
		if err != nil {
			t.Fatalf("send short mail %d: %v", i, err)
		}
		short = sent.ConversationID
	}

	for _, tc := range []struct {
		name         string
		args         []string
		first, last  int
		more, cursor bool
		notice       string
		requests     int
	}{
		{"newest 3", []string{"--newest", "3"}, 498, 501, true, false, "NEWEST 3 messages", 2},
		{"newest 502", []string{"--newest", "502"}, 0, 501, false, false, "", 2},
		{"limit 500", []string{"--limit", "500"}, 0, 500, true, true, "OLDEST 500; newer messages exist", 2},
		{"limit 1", []string{"--limit", "1"}, 0, 1, true, true, "OLDEST 1; newer messages exist", 2},
		// Reading on: the three before the oldest one shown, and then the start.
		{"before", []string{"--newest", "3", "--before", ids[498]}, 495, 498, true, false, "older messages are not shown", 2},
		{"before to the start", []string{"--newest", "5", "--before", ids[2]}, 0, 2, false, false, "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", []string{"AW_TRACE=1"},
				append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "show",
					"--conversation-id", conversation, "--json"}, tc.args...)...)
			var res awid.InboxResponse
			if r.exit != 0 || json.Unmarshal(r.stdout, &res) != nil {
				t.Fatalf("mail show exited %d: %s", r.exit, r.stdout)
			}
			want := ids[tc.first:tc.last]
			if len(res.Messages) != len(want) || res.HasMore != tc.more || (res.NextCursor != "") != tc.cursor {
				t.Fatalf("got %d messages, has_more=%t, next cursor present=%t; want %d, %t, %t",
					len(res.Messages), res.HasMore, res.NextCursor != "", len(want), tc.more, tc.cursor)
			}
			for i, msg := range res.Messages {
				if msg.MessageID != want[i] {
					t.Fatalf("message %d is %s; want %s", i, msg.MessageID, want[i])
				}
			}
			path := "/v1/messages/conversations/" + conversation + "?"
			var reads, lists int
			var notice string
			for _, line := range strings.Split(string(r.stderr), "\n") {
				if strings.HasPrefix(line, "AW TRACE request: GET ") && strings.Contains(line, path) {
					reads++
				}
				if strings.HasPrefix(line, "AW TRACE request: GET ") && strings.Contains(line, "/v1/conversations?") {
					lists++
				}
				if strings.HasPrefix(line, "NOTE:") {
					notice = line
				}
			}
			if reads != tc.requests || lists != 0 {
				t.Fatalf("got %d conversation reads and %d reads of the list; want %d and none", reads, lists, tc.requests)
			}
			if (notice == "") != (tc.notice == "") || !strings.Contains(notice, tc.notice) {
				t.Fatalf("notice %q; want %q", notice, tc.notice)
			}
		})
	}

	// The text of the newest mails asks for those mails and the thread's row,
	// and not for the thread, however long it is.
	for _, tc := range []struct {
		args               []string
		first, last, pages int
	}{
		{[]string{"--newest", "3"}, 499, 501, 1},
		{[]string{"--newest", "3", "--before", ids[498]}, 496, 498, 1},
		{[]string{"--newest", "3", "--before", ids[400]}, 398, 400, 2},
	} {
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", []string{"AW_TRACE=1"},
			append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--conversation-id", conversation}, tc.args...)...)
		text := string(r.stdout)
		if r.exit != 0 || !strings.Contains(text, fmt.Sprintf("note %d\n", tc.first)) || !strings.Contains(text, fmt.Sprintf("note %d\n", tc.last)) ||
			strings.Contains(text, fmt.Sprintf("note %d\n", tc.first-1)) || strings.Contains(text, fmt.Sprintf("note %d\n", tc.last+1)) || !strings.Contains(text, "older") {
			t.Fatalf("the text of %v: exit %d: %s", tc.args, r.exit, text)
		}
		var pages, rows, others int
		for _, line := range strings.Split(string(r.stderr), "\n") {
			switch path, asked := strings.CutPrefix(line, "AW TRACE request: GET "); {
			case !asked:
			case strings.Contains(path, "/v1/messages/conversations/"+conversation+"?") && strings.Contains(path, "order=desc") && !strings.Contains(path, "limit=500"):
				pages++
				if rows != 0 {
					t.Errorf("the text of %v read the row before the mails: a mail between the two is shown beside a state without it", tc.args)
				}
			case strings.Contains(path, "/v1/conversations/"+conversation):
				rows++
			case strings.Contains(path, "/v1/messages/") || strings.Contains(path, "/v1/conversations"):
				others++
			}
		}
		if rows != 1 || others != 0 || pages != tc.pages {
			t.Fatalf("the text of %v read %d pages from the end, the row %d times and %d others; want %d, 1 and none", tc.args, pages, rows, others, tc.pages)
		}
	}

	show := func(args ...string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--json"}, args...)...)
	}
	// The service says nothing was left out, so no note claims that there may be more.
	full := show("--conversation-id", short, "--limit", "2")
	var res awid.InboxResponse
	if full.exit != 0 || json.Unmarshal(full.stdout, &res) != nil || len(res.Messages) != 2 || res.HasMore {
		t.Fatalf("a window the thread exactly fills: exit %d, %s", full.exit, full.stdout)
	}
	if strings.Contains(string(full.stderr), "NOTE:") {
		t.Fatalf("a whole thread was shown with a note: %s", full.stderr)
	}
	// A message of another thread, or of none, is no place to read on from.
	for _, id := range []string{ids[0], "00000000-0000-4000-8000-000000000000"} {
		if r := show("--conversation-id", short, "--newest", "1", "--before", id); r.exit == 0 || !strings.Contains(string(r.stderr), "is not a message of conversation") {
			t.Fatalf("--before %s of another thread: exit %d, %s", id, r.exit, r.stderr)
		}
	}
	if r := show("--conversation-id", short, "--before", ids[0]); r.exit == 0 || !strings.Contains(string(r.stderr), "--newest") {
		t.Fatalf("--before without --newest: exit %d, %s", r.exit, r.stderr)
	}
}

func TestMailShowNewestPreservesWholeThreadState(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	_, agent, person, _ := personAndHelper(t, ctx)
	ask := agent("ask", "--subject", "Shape", "--body", "Which shape?", "--choice", "Round").thread(t)
	answer := person("reply", ask.MessageID, "--body", "Neither.").thread(t)
	closed := agent("answered", ask.MessageID, "--by", answer.MessageID).thread(t)
	show := agent("show", "--conversation-id", ask.ConversationID, "--newest", "1").thread(t)
	if len(show.Messages) != 1 || show.Messages[0].MessageID != closed.MessageID {
		t.Fatalf("the newest window should show only %s, got %+v", closed.MessageID, show.Messages)
	}
	question := show.Thread.question(ask.MessageID)
	if question == nil || question.State != questionAnswered || question.ClosedBy != answer.MessageID || question.Choice != 0 || question.AnsweredByAct != closed.MessageID {
		t.Fatalf("the answer in words should close the question outside the window: %+v", show.Thread)
	}
}

// On the real service, for the person and the agent: the text of the newest
// mail says of the thread's state what a whole read says of it, though what it
// stands on is older than that mail. It reads neither the thread whole nor its
// parent, but where a row does not settle it: a parent whose line cannot be
// checked is read whole, and one that the reader may not see is a parent still.
func TestTheNewestTextSaysTheStateOfTheWholeThread(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	h := newHelperWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	to := h.w.person.Person.StableID
	open := func(args ...string) threadRun {
		t.Helper()
		return h.agent(append([]string{"send", "--subject", "Thread", "--body", "It starts."}, args...)...).thread(t)
	}
	more := func(conversation string) {
		t.Helper()
		for _, body := range []string{"Step one.", "Step two."} {
			h.agent("send", "--conversation-id", conversation, "--body", body).thread(t)
		}
	}
	top := open("--to-did", to).ConversationID
	asked := h.agent("ask", "--subject", "Asked", "--body", "Which one?", "--choice", "Red", "--choice", "Blue", "--parent", top).thread(t).ConversationID
	more(asked)
	waiting := open("--to-did", to, "--parent", top).ConversationID
	h.agent("state", "waiting", "for the review", "--on", "task:the-review", "--conversation-id", waiting).ok(t)
	more(waiting)
	resolved := open("--to-did", to).ConversationID
	h.person("resolve", resolved).ok(t)
	// A parent whose own parent line the store changed, and one between two
	// agents.
	altered := open("--to-did", to)
	line := h.agent("send", "--conversation-id", altered.ConversationID, "--parent", top).thread(t).MessageID
	rewriteStoredBody(t, ctx, h.w.op.stack.Database, line, "parent: "+resolved)
	underAltered := open("--to-did", to, "--parent", altered.ConversationID).ConversationID
	h.newSeat("peer")
	between := open("--to", "peer").ConversationID
	underBetween := open("--to-did", to, "--parent", between).ConversationID

	for name, c := range map[string]struct {
		thread, parent string
		whole          bool // The parent is read whole.
	}{
		"a question, with a parent":    {asked, top, false},
		"a wait, with a parent":        {waiting, top, false},
		"resolved":                     {resolved, "", false},
		"a parent that is not settled": {underAltered, altered.ConversationID, true},
		"a parent between two agents":  {underBetween, between, true},
	} {
		for who, side := range map[string]struct{ json, text func(...string) commandRun }{"agent": {h.agent, h.agentText}, "person": {h.person, h.personText}} {
			state := formatThreadState(side.json("show", "--conversation-id", c.thread).thread(t).Thread)
			before := len(readStandingReceipts(t, receipts))
			text := side.text("show", "--conversation-id", c.thread, "--newest", "1").ok(t)
			reads := listReadsOf(t, receipts, before)
			if !strings.HasSuffix(text, state) || c.parent != "" && !strings.Contains(state, "Parent: "+c.parent) {
				t.Errorf("%s, the %s: the text ends\n%s\nwant the state\n%s", name, who, text, state)
			}
			if wantWhole := c.whole && !(who == "agent" && c.parent == between); reads.threads[c.thread] != 1 || (reads.threads[c.parent] != 0) != wantWhole {
				t.Errorf("%s, the %s: %d reads of the thread and %d of its parent; want 1, and of the parent %v", name, who, reads.threads[c.thread], reads.threads[c.parent], wantWhole)
			}
		}
	}
}

// Two threads that name each other as parent, as two computers can set them at
// one moment, though each command refuses a loop: shown, each has no parent and
// says why. The rows find it, and neither thread is read for the other.
func TestALoopOfParentsIsFoundByTheRows(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	h := newHelperWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	seat, agent := h.newSeat("looper")
	open := func(args ...string) string {
		t.Helper()
		return agent(append([]string{"send", "--to-did", h.w.person.Person.StableID, "--subject", "Thread", "--body", "It starts."}, args...)...).thread(t).ConversationID
	}
	one := open()
	other := open("--parent", one)
	agent("send", "--conversation-id", one, "--parent", other).refused(t, "parent_loop")
	func() {
		defer withTeamServiceResolver(h.w.op.stack.TXTResolver())()
		client, _, err := newTeamClient(ctx, seat, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: one, Body: "parent: " + other}); err != nil {
			t.Fatal(err)
		}
	}()
	for thread, parent := range map[string]string{one: other, other: one} {
		before := len(readStandingReceipts(t, receipts))
		state := h.person("show", "--conversation-id", thread).thread(t).Thread
		reads := listReadsOf(t, receipts, before)
		if state.ParentConversationID != "" || state.ParentCheck == nil || state.ParentCheck.Status != parentCheckCycle {
			t.Errorf("a thread in a loop has parent %q, check %+v; want none, cycle", state.ParentConversationID, state.ParentCheck)
		}
		if reads.threads[thread] != 1 || reads.threads[parent] != 0 {
			t.Errorf("the thread was read %d times and its parent %d; want 1 and 0", reads.threads[thread], reads.threads[parent])
		}
	}
}
