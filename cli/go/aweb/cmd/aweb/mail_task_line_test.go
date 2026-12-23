package main

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// The three tests below each run in a world of their own: the test stack's
// registry answers at most 60 status reads a minute from one address, and an
// agent's own check, a parent check and a refusal's check of the person each
// read it.

// taskWorld is a helper world whose commands find the test stack's registry
// (mail ask finds the person there, and a person's read of a parent line
// checks the agent there).
type taskWorld struct {
	helperWorld
	to string
}

func newTaskWorld(t *testing.T, ctx context.Context) taskWorld {
	t.Helper()
	h := newHelperWorld(t, ctx)
	t.Cleanup(withTeamServiceResolver(h.w.op.stack.TXTResolver()))
	return taskWorld{helperWorld: h, to: h.w.person.Person.StableID}
}

// bodies are the bodies of the thread's mails, oldest first.
func (w taskWorld) bodies(t *testing.T, conversation string) []string {
	t.Helper()
	var out []string
	for _, m := range w.agent("show", "--conversation-id", conversation).thread(t).Messages {
		out = append(out, m.Body)
	}
	return out
}

// linesSent checks the send's lines_sent, absent when want is empty, and
// gives the send's conversation.
func linesSent(t *testing.T, run commandRun, want ...string) string {
	t.Helper()
	var answer struct {
		ConversationID string   `json:"conversation_id"`
		LinesSent      []string `json:"lines_sent"`
	}
	if run.exit != 0 || json.Unmarshal(run.stdout, &answer) != nil {
		t.Fatalf("exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	if !reflect.DeepEqual(answer.LinesSent, want) || (want == nil && strings.Contains(string(run.stdout), "lines_sent")) {
		t.Fatalf("lines_sent %q; want %q: %s", answer.LinesSent, want, run.stdout)
	}
	return answer.ConversationID
}

// On the real service: --task sends the thread's task line beside the mail,
// in its order (mail_task_line.go), and says which lines went.
func TestTaskLineOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newTaskWorld(t, ctx)
	agent := w.agent
	parent := agent("send", "--to-did", w.to, "--subject", "Parent", "--body", "Top.").thread(t).ConversationID

	// A new thread with a parent and a Task: the parent line opens it, then
	// the task line, then the mail; the person reads its parent.
	child := linesSent(t, agent("send", "--to-did", w.to, "--subject", "Fix the count", "--body", "Work starts.", "--parent", parent, "--task", "task-d13-28"), "parent", "task")
	if got := w.bodies(t, child); !reflect.DeepEqual(got, []string{"parent: " + parent, "task: task-d13-28", "Work starts."}) {
		t.Fatalf("the new thread holds %q", got)
	}
	if got := w.person("show", "--conversation-id", child).thread(t).Thread.ParentConversationID; got != parent {
		t.Fatalf("the person reads parent %q; want %q", got, parent)
	}

	// Without a parent the mail opens it, and the task line follows. In a
	// thread that exists: the task line alone; the parent line and the task
	// line; both before a body; and, without --task, the mail and then its
	// parent line, as before. A plain send says no lines.
	solo := linesSent(t, agent("send", "--to-did", w.to, "--subject", "Solo", "--body", "Hello.", "--task", "none"), "task")
	linesSent(t, agent("send", "--conversation-id", solo, "--task", "task-d13-29"), "task")
	linesSent(t, agent("send", "--conversation-id", solo, "--parent", parent, "--task", "task-d13-30"), "parent", "task")
	linesSent(t, agent("send", "--conversation-id", solo, "--parent", parent, "--task", "task-d13-31", "--body", "On it."), "parent", "task")
	linesSent(t, agent("send", "--conversation-id", solo, "--parent", "none", "--body", "Moved."), "parent")
	linesSent(t, agent("send", "--conversation-id", solo, "--body", "Plain."))
	want := []string{
		"Hello.", "task: none",
		"task: task-d13-29",
		"parent: " + parent, "task: task-d13-30",
		"parent: " + parent, "task: task-d13-31", "On it.",
		"Moved.", "parent: none",
		"Plain.",
	}
	if got := w.bodies(t, solo); !reflect.DeepEqual(got, want) {
		t.Fatalf("the thread holds %q; want %q", got, want)
	}
}

// On the real service: under a chosen ID each line has the ID derived from
// the mail's, and the same command again sends nothing again and opens no
// second thread; mail ask --task sends the line in its order.
func TestTaskLineUnderAMessageIDAndOfAQuestion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newTaskWorld(t, ctx)
	agent := w.agent
	parent := agent("send", "--to-did", w.to, "--subject", "Parent", "--body", "Top.").thread(t).ConversationID

	apart := &secondApart{}
	m := newMessageID(t)
	again := []string{"send", "--to-did", w.to, "--subject", "Again", "--body", "Once.", "--parent", parent, "--task", "task-d13-28", "--message-id", m}
	first := linesSent(t, apart.runs(agent)(again...), "parent", "task")
	if second := result(t, apart.runs(agent)(again...), resultSentBefore, m); second["conversation_id"] != first {
		t.Fatalf("again: %v; the first was in %s", second, first)
	}
	shown := agent("show", "--conversation-id", first).thread(t).Messages
	if len(shown) != 3 || shown[0].MessageID != parentLineMessageID(m) || shown[1].MessageID != taskLineMessageID(m) || shown[2].MessageID != m {
		t.Fatalf("the thread under a chosen ID: %+v", shown)
	}

	// The question opens a new thread and the task line follows; a parent
	// opens it first; in a thread that exists the task line comes before the
	// question.
	asked := linesSent(t, agent("ask", "--subject", "Sign off", "--body", "Sign off?", "--choice", "Yes", "--choice", "No", "--task", "task-d13-28"), "task")
	if got := w.bodies(t, asked); len(got) != 2 || !strings.HasPrefix(got[0], "Sign off?") || got[1] != "task: task-d13-28" {
		t.Fatalf("the asked thread holds %q", got)
	}
	askedChild := linesSent(t, agent("ask", "--subject", "Merge the fix", "--body", "Merge?", "--choice", "Yes", "--choice", "No", "--parent", parent, "--task", "task-d13-29"), "parent", "task")
	if got := w.bodies(t, askedChild); len(got) != 3 || got[0] != "parent: "+parent || got[1] != "task: task-d13-29" || !strings.HasPrefix(got[2], "Merge?") {
		t.Fatalf("the asked child holds %q", got)
	}
	linesSent(t, agent("ask", "--conversation-id", parent, "--body", "Ship it?", "--choice", "Yes", "--choice", "No", "--task", "task-d13-30"), "task")
	if got := w.bodies(t, parent); len(got) != 3 || got[1] != "task: task-d13-30" || !strings.HasPrefix(got[2], "Ship it?") {
		t.Fatalf("the parent holds %q", got)
	}
}

<<<<<<< HEAD
// On the real service: a wrong slug, and an agent's mail whose first line is
// a line that a command writes, are refused in send, reply and ask, with
// nothing sent and no thread opened; only the first line counts; the person's
// words are never refused; the stream bridge's own working and read lines go.
func TestHandLinesOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newTaskWorld(t, ctx)
	agent, person := w.agent, w.person
	thread := agent("send", "--to-did", w.to, "--subject", "Lines", "--body", "Hello.").thread(t).ConversationID
	words := person("send", "--conversation-id", thread, "--body", "Where is it?").thread(t).MessageID
=======
// On the real service: a value of --task that is no slug and not none is
// refused before anything is read or sent, in send and in ask, and no thread
// opens. (The fork checks this in TestHandLinesOnTheService, which comes
// with the hand-written lines.)
func TestTaskFlagOfAnotherFormIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newTaskWorld(t, ctx)
	agent := w.agent
	thread := agent("send", "--to-did", w.to, "--subject", "Lines", "--body", "Hello.").thread(t).ConversationID
>>>>>>> origin/one-organisation
	threads := func() int {
		t.Helper()
		var page awid.ConversationsResponse
		if r := agent("threads", "--limit", "100"); r.exit != 0 || json.Unmarshal(r.stdout, &page) != nil {
			t.Fatalf("threads: exit %d: %s", r.exit, r.stdout)
		}
		return len(page.Conversations)
	}
	nThreads, before := threads(), len(w.bodies(t, thread))
<<<<<<< HEAD

	// A wrong slug reads nothing: it is refused first.
	agent("send", "--conversation-id", thread, "--task", "Task 1").refused(t, codeTaskInvalid)
	agent("send", "--to-did", w.to, "--subject", "Bad", "--body", "x", "--task", "-x").refused(t, codeTaskInvalid)
	agent("ask", "--conversation-id", thread, "--body", "x", "--choice", "A", "--task", "x_y").refused(t, codeTaskInvalid)
	for _, tc := range []struct{ body, code string }{
		{"task: task-d13-28", codeTaskLineByHand},
		{"  task: none\nmore", codeTaskLineByHand},
		{"parent: " + thread, codeParentLineByHand},
		{"state: working", codeWorkingLineByHand},
		{"state: working on the fix", codeWorkingLineByHand},
		{"state: read", codeReadLineByHand},
	} {
		agent("send", "--conversation-id", thread, "--body", tc.body).refused(t, tc.code)
		agent("reply", words, "--body", tc.body).refused(t, tc.code)
	}
	agent("ask", "--conversation-id", thread, "--body", "parent: none", "--choice", "A").refused(t, codeParentLineByHand)
	agent("ask", "--subject", "Lines", "--body", "task: task-d13-28", "--choice", "A").refused(t, codeTaskLineByHand)
	agent("send", "--to-did", w.to, "--subject", "Lines", "--body", "state: read").refused(t, codeReadLineByHand)
	if after := len(w.bodies(t, thread)); after != before {
		t.Fatalf("a refused line sent mail: %d mails, had %d", after, before)
	}
	if after := threads(); after != nThreads {
		t.Fatalf("a refused line opened a thread: %d threads, had %d", after, nThreads)
	}

	// An agent line goes only from spawn, also with its task line
	// (TestAgentAndStartingLinesOnTheService). Only the first line counts,
	// and the other lines are not this check's.
	agent("send", "--conversation-id", thread, "--body", "agent: weasley-fix | The fix of the count\ntask: task-d13-28").refused(t, codeAgentLineByHand)
	agent("reply", words, "--body", "The fix is in.\ntask: task-d13-28").thread(t)
	// The person's words are a message: never refused.
	person("send", "--conversation-id", thread, "--body", "task: anything").thread(t)
	person("send", "--conversation-id", thread, "--body", "state: working").thread(t)

	// The stream bridge's own working and read lines go; its mark lets no
	// task or parent line through.
	t.Setenv(streamBridgeEnv, "1")
	agent("send", "--conversation-id", thread, "--body", "state: working").thread(t)
	agent("reply", words, "--body", "state: read").thread(t)
	if got := w.bodies(t, thread); !reflect.DeepEqual(got[len(got)-2:], []string{"state: working", "state: read"}) {
		t.Fatalf("the thread ends %q", got)
	}
	agent("send", "--conversation-id", thread, "--body", "task: task-d13-28").refused(t, codeTaskLineByHand)
	agent("reply", words, "--body", "parent: none").refused(t, codeParentLineByHand)
=======
	agent("send", "--conversation-id", thread, "--task", "Task 1").refused(t, codeTaskInvalid)
	agent("send", "--to-did", w.to, "--subject", "Bad", "--body", "x", "--task", "-x").refused(t, codeTaskInvalid)
	agent("ask", "--conversation-id", thread, "--body", "x", "--choice", "A", "--task", "x_y").refused(t, codeTaskInvalid)
	if after := len(w.bodies(t, thread)); after != before {
		t.Fatalf("a refused --task sent mail: %d mails, had %d", after, before)
	}
	if after := threads(); after != nThreads {
		t.Fatalf("a refused --task opened a thread: %d threads, had %d", after, nThreads)
	}
>>>>>>> origin/one-organisation
}
