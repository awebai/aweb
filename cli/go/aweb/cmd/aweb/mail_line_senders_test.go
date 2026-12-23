package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// The client signs its lines as the typed field (docs/mail-and-chat.md,
// "Thread lines"), the service keeps them quiet, and the reader reads them:
// on the real service, from the commands that send them. The bridge's read
// receipt names the message it answers, is quiet, and is never the thread's
// state.
func TestTheClientSignsItsLinesAndTheServiceKeepsThemQuiet(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	to := h.w.person.Person.StableID
	other := h.agent("send", "--to-did", to, "--subject", "Other", "--body", "Another thread.").thread(t).ConversationID
	thread := h.agent("send", "--to-did", to, "--subject", "Senders", "--body", "Hello.").thread(t).ConversationID
	question := h.person("send", "--conversation-id", thread, "--body", "Can you look at the login?").thread(t).MessageID

	// The commands that write lines, and a thinking line as the bridge
	// sends it, by reply.
	waiting := h.agent("state", "waiting", "for the review", "--on", "thread:"+other, "--conversation-id", thread).thread(t).MessageID
	thinking := h.agent("reply", question, "--body", "thinking: Reading the login code.").thread(t).MessageID
	t.Setenv(streamBridgeEnv, "1")
	receipt := h.agent("reply", question, "--body", "state: read").thread(t).MessageID
	t.Setenv(streamBridgeEnv, "")

	// Each went with its line signed beside its body.
	shown := h.person("show", "--conversation-id", thread).thread(t).Messages
	lines := map[string]*awid.SignedThreadLine{}
	for _, msg := range shown {
		lines[msg.MessageID] = msg.ThreadLine()
	}
	want := map[string]awid.ThreadLine{
		waiting:  {Key: awid.LineState, Value: awid.LineValue(awid.LineWaiting), Note: "for the review", On: "thread:" + other},
		thinking: {Key: awid.LineThinking, Value: awid.LineValue("Reading the login code.")},
		receipt:  {Key: awid.LineState, Value: awid.LineValue(awid.LineRead), Answers: question},
	}
	for id, line := range want {
		got := lines[id]
		if got == nil || got.ThreadLine.Key != line.Key || *got.Value != *line.Value || got.Note != line.Note || got.On != line.On || got.Answers != line.Answers {
			t.Errorf("mail %s carries %+v; want %+v", id, got, line)
		}
	}
	if lines[question] != nil {
		t.Errorf("the person's message carries a line: %+v", lines[question])
	}

	// The service kept them quiet: its own rows count only the agent's
	// first message for the person, and the person's question for the agent.
	rows := func(run commandRun) awid.ConversationItem {
		t.Helper()
		var page mailThreadRows
		if run.exit != 0 || json.Unmarshal(run.stdout, &page) != nil || !page.QuietLinesExcluded {
			t.Fatalf("threads --rows-only: exit %d: %s %s", run.exit, run.stdout, run.stderr)
		}
		for _, item := range page.Conversations {
			if item.ConversationID == thread {
				return item
			}
		}
		t.Fatalf("thread %s is not listed: %s", thread, run.stdout)
		return awid.ConversationItem{}
	}
	if got := rows(h.person("threads", "--rows-only")); got.UnreadCount != 1 || got.LastMessagePreview != "Can you look at the login?" {
		t.Fatalf("the person's row: unread %d, last %q; want 1, the question", got.UnreadCount, got.LastMessagePreview)
	}
	// The reader does not take them out again.
	if got := threadItem(t, h.person("threads", "--state"), thread); got.UnreadCount != 1 {
		t.Fatalf("the person's threads --state: unread %d; want 1", got.UnreadCount)
	}

	// The reader reads the waiting line as the thread's state; the receipt
	// after it is none.
	state := threadItem(t, h.person("threads", "--state"), thread).Thread.State
	if state == nil || state.Word != awid.LineWaiting || state.MessageID != waiting || state.On == nil || state.On.String() != "thread:"+other {
		t.Fatalf("the thread's state: %+v; want the waiting line %s", state, waiting)
	}
}
