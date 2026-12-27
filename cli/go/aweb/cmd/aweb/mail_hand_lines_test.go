package main

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// An agent's mail whose first line is a line that a command writes is
// refused with the command to use; only the first line counts, the other
// lines are not this check's, and the bridge's own state lines go (its mark
// lets no task, parent, agent or starting line through).
func TestHandLineRefusal(t *testing.T) {
	const thread = "1a1a1a1a-2222-4333-8444-555555555555"
	refused := []struct{ body, code, way string }{
		{"task: task-d13-28", codeTaskLineByHand, "--conversation-id " + thread + " --task <slug|none>"},
		{"task: none", codeTaskLineByHand, "--task"},
		{"task: Not A Slug", codeTaskLineByHand, "--task"},
		{"  \n\ttask: task-d13-28\nmore", codeTaskLineByHand, "--task"},
		{"task: x\r\n", codeTaskLineByHand, "--task"},
		{"parent: " + thread, codeParentLineByHand, "--parent"},
		{"parent: none", codeParentLineByHand, "--conversation-id " + thread + " --parent <conversation_id|none>"},
		{"\nparent: junk", codeParentLineByHand, "--parent"},
		{"state: working", codeWorkingLineByHand, "aweb mail state working --conversation-id " + thread},
		{"state: working on the fix", codeWorkingLineByHand, "aweb mail state working"},
		{"  state: working\r\n", codeWorkingLineByHand, "aweb mail state working"},
		{"state: read", codeReadLineByHand, "the stream bridge sends"},
		{"state: read\nmore", codeReadLineByHand, "the stream bridge sends"},
		{"agent: weasley-fix | The fix of the count", codeAgentLineByHand, `aweb spawn --for-thread <conversation_id> --doing "<what it does>"`},
		{"agent: weasley-fix | The fix of the count\ntask: task-d13-28", codeAgentLineByHand, "a thread's own agent is never an agent line of it"},
		{"  \n\tagent: weasley-fix | The fix", codeAgentLineByHand, "--doing"},
		{"\r\nagent: weasley-fix | The fix\r\n", codeAgentLineByHand, "--doing"},
		{"starting: luna-threads | Threads in aweb", codeStartingLineByHand, `aweb spawn --for-thread <conversation_id> --thread-title "<title>"`},
		{"starting: luna-threads | Threads in aweb\ntask: task-d13-28", codeStartingLineByHand, "--thread-title"},
		{" \t\nstarting: luna-threads | Threads", codeStartingLineByHand, "--thread-title"},
		{"\r\n starting: luna-threads | Threads\r\n", codeStartingLineByHand, "--thread-title"},
	}
	for _, tc := range refused {
		err := handLineRefusal(tc.body, thread, false)
		if err == nil || err.code != tc.code || err.exit != 2 {
			t.Errorf("%q: %v; want %s, exit 2", tc.body, err, tc.code)
			continue
		}
		if !strings.Contains(err.message, tc.way) || !strings.HasSuffix(err.message, "nothing was sent") {
			t.Errorf("%q: the refusal names no way: %s", tc.body, err.message)
		}
		if strings.Contains(err.message, streamBridgeEnv) {
			t.Errorf("%q: the refusal names the bridge's mark: %s", tc.body, err.message)
		}
	}
	// The words of the two refusals, whole.
	if err := handLineRefusal("agent: a | b", thread, false); err == nil || err.message != `this mail is an agent line (agent: ), which only aweb spawn --for-thread <conversation_id> --doing "<what it does>" sends, when it starts the agent; a thread's own agent is never an agent line of it; nothing was sent` {
		t.Errorf("the agent line's refusal: %v", err)
	}
	if err := handLineRefusal("starting: a | b", thread, false); err == nil || err.message != `this mail is a starting line (starting: ), which only aweb spawn --for-thread <conversation_id> --thread-title "<title>" sends, when it starts the agent; nothing was sent` {
		t.Errorf("the starting line's refusal: %v", err)
	}
	// A new thread has no ID yet: the way says where it goes.
	if err := handLineRefusal("task: x", unknownConversation, false); err == nil || !strings.Contains(err.message, "--conversation-id <conversation_id> --task") {
		t.Errorf("a new thread's task line: %v", err)
	}
	passes := []string{
		"thinking: I look at the branch", "points: Two to go\n<items boxes><item>One</item></items>",
		"title: Threads in aweb", "moved: " + thread, "dropped: " + thread,
		"state: waiting for the review\non: task:fix-the-count", "state: idle", "state: workingly", "state:working",
		"Task: the fix", "The task: the fix", "tasks: two", "Parent: the thread", "State: working", "State: read",
		"My answer.\ntask: x", "My answer.\nstate: working", "",
		"My answer.\nagent: weasley-fix | The fix", "The fix is in.\nstarting: luna-threads | Threads",
		"Agent: weasley-fix | The fix", "agents: two", "agent:weasley-fix", "The agent: weasley-fix",
		"Starting: luna-threads | Threads", "starting:luna-threads", "Starting tomorrow: the fix",
	}
	for _, body := range passes {
		if err := handLineRefusal(body, thread, false); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
	// The bridge sends its own working and read lines; it writes no task or
	// parent line.
	for _, body := range []string{"state: working", "state: read"} {
		if err := handLineRefusal(body, thread, true); err != nil {
			t.Errorf("the bridge's %q: %v", body, err)
		}
	}
	for _, body := range []string{"task: x", "parent: none", "agent: weasley-fix | The fix", "starting: luna-threads | Threads"} {
		if err := handLineRefusal(body, thread, true); err == nil {
			t.Errorf("the bridge's mark let %q through", body)
		}
	}
}

// The decision reads who only for a body that it would refuse: a mail of the
// agent's own person is a message, and a read that fails refuses.
func TestHandLineCheck(t *testing.T) {
	const thread = "1a1a1a1a-2222-4333-8444-555555555555"
	person := "did:aw:person"
	calls := 0
	who := func(err error) func() (whoAnswer, error) {
		return func() (whoAnswer, error) {
			calls++
			return whoAnswer{IDChainResult: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeNearestHuman), HumanID: &person}}, err
		}
	}
	if err := handLineCheck("The fix is in review.", thread, "did:aw:agent", false, who(nil)); err != nil || calls != 0 {
		t.Fatalf("a message: %v, who read %d times", err, calls)
	}
	var r *refusal
	if err := handLineCheck("task: x", thread, "did:aw:agent", false, who(nil)); !errors.As(err, &r) || r.code != codeTaskLineByHand || calls != 1 {
		t.Fatalf("an agent's task line: %v, who read %d times", err, calls)
	}
	if err := handLineCheck("task: x", thread, person, false, who(nil)); err != nil {
		t.Fatalf("the person's own mail: %v", err)
	}
	// A read of who that fails, and an answer that cannot tell now, refuse with
	// the line's own code, exit and message, and say first why the check of the
	// person could not be made.
	unavailable := func() (whoAnswer, error) {
		return whoAnswer{IDChainResult: awid.IDChainResult{Outcome: string(awid.IDChainOutcomeUnavailable), Reason: "evidence_unavailable"}}, nil
	}
	plain := handLineRefusal("state: read", thread, false)
	for why, who := range map[string]func() (whoAnswer, error){
		"the registry did not answer":      who(errors.New("the registry did not answer")),
		"unavailable evidence_unavailable": unavailable,
	} {
		want := "could not establish whether you are your own person: " + why + "; " + plain.message
		if err := handLineCheck("state: read", thread, person, false, who); !errors.As(err, &r) || r.code != codeReadLineByHand || r.exit != plain.exit || r.message != want {
			t.Fatalf("a check that could not be made: %+v; want %q", err, want)
		}
	}
	// A definite answer adds nothing.
	if err := handLineCheck("state: read", thread, "did:aw:agent", false, who(nil)); !errors.As(err, &r) || r.message != plain.message {
		t.Fatalf("an agent's read line: %v; want %q", err, plain.message)
	}
	if err := handLineCheck("state: read", thread, "did:aw:agent", true, who(nil)); err != nil {
		t.Fatalf("the bridge's read line: %v", err)
	}
	// An agent's agent or starting line is refused, also with the bridge's
	// mark; the person's own is a message.
	for _, body := range []string{"agent: weasley-fix | The fix", "starting: luna-threads | Threads"} {
		if err := handLineCheck(body, thread, "did:aw:agent", true, who(nil)); !errors.As(err, &r) || (r.code != codeAgentLineByHand && r.code != codeStartingLineByHand) {
			t.Fatalf("an agent's %q: %v", body, err)
		}
		if err := handLineCheck(body, thread, person, false, who(nil)); err != nil {
			t.Fatalf("the person's own %q: %v", body, err)
		}
	}
}

// Spawn's own send carries its line in its context: the hand check lets that
// one line through, word for word, and only an agent or a starting line. No
// other body, and no context without it, gets through.
func TestSpawnThreadLine(t *testing.T) {
	agentLine := formatAgentLine("weasley-fix", "The fix of the count", "task-d13-28")
	startingLine := formatStartingLine("luna-threads", "Threads in aweb")
	for _, line := range []string{agentLine, startingLine} {
		ctx := withSpawnThreadLine(context.Background(), line)
		if !spawnThreadLine(ctx, line) {
			t.Errorf("spawn's own %q is refused", line)
		}
		// A permit is checked before the messaging client is read.
		if err := checkHandLine(ctx, messaging{}, line, unknownConversation); err != nil {
			t.Errorf("spawn's own %q: %v", line, err)
		}
		for _, other := range []string{line + " again", " " + line, "agent: someone-else | The fix", "starting: someone-else | Threads", "task: task-d13-28", "state: read"} {
			if spawnThreadLine(ctx, other) {
				t.Errorf("the permit of %q lets %q through", line, other)
			}
		}
		if spawnThreadLine(context.Background(), line) {
			t.Errorf("%q goes with no permit", line)
		}
	}
	// A permit for a line that is not spawn's lets nothing through.
	for _, line := range []string{"task: task-d13-28", "parent: none", "state: working", "state: read", "Hello."} {
		if spawnThreadLine(withSpawnThreadLine(context.Background(), line), line) {
			t.Errorf("a permit lets %q through", line)
		}
	}
	if spawnThreadLine(withSpawnThreadLine(context.Background(), ""), "") {
		t.Error("an empty permit lets an empty body through")
	}
}

func TestTaskFlag(t *testing.T) {
	for raw, want := range map[string]string{"task-d13-28": "task-d13-28", " none ": "none", "a": "a", strings.Repeat("a", 64): strings.Repeat("a", 64)} {
		if got, err := taskFlag(raw); err != nil || got != want {
			t.Errorf("%q: %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", " ", "-task", "Task", "task_1", "task d13", strings.Repeat("a", 65), "None", "task\nx"} {
		var r *refusal
		if _, err := taskFlag(raw); !errors.As(err, &r) || r.code != codeTaskInvalid || r.exit != 2 || !strings.Contains(r.message, "nothing was sent") {
			t.Errorf("%q: %v; want %s, exit 2", raw, err, codeTaskInvalid)
		}
	}
}

// The task line's ID is the parent line's rule with the name "task":
// Python's str(uuid.uuid5(uuid.UUID(message_id), "task")).
func TestTaskLineMessageID(t *testing.T) {
	if got := taskLineMessageID("6f1c2a52-3b5e-4c1d-9a7e-0d2f4b8c1e93"); got != "769b40c7-c110-5915-9921-c38157fd21c3" {
		t.Fatalf("taskLineMessageID = %s", got)
	}
	if taskLineMessageID("not-a-uuid") != "" {
		t.Fatal("an ID that is no UUID derives one")
	}
}

// asOlderClient makes the commands that run until the function that it gives
// back is called send a line by hand, as a client before the check did.
func asOlderClient() func() {
	refuseHandLines = false
	return func() { refuseHandLines = true }
}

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
	threads := func() int {
		t.Helper()
		var page awid.ConversationsResponse
		if r := agent("threads", "--limit", "100"); r.exit != 0 || json.Unmarshal(r.stdout, &page) != nil {
			t.Fatalf("threads: exit %d: %s", r.exit, r.stdout)
		}
		return len(page.Conversations)
	}
	nThreads, before := threads(), len(w.bodies(t, thread))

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
	// and the other lines are not this check's: the same text after any
	// other first line is a message.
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
}

// The help of each command that refuses an agent's line names each line that
// the check refuses, and what sends it.
func TestHelpNamesTheRefusedLines(t *testing.T) {
	for name, long := range map[string]string{"send": newMailSendCmd().Long, "reply": newMailReplyCmd().Long, "ask": newMailAskCmd().Long} {
		if !strings.Contains(long, handLinesHelp) {
			t.Errorf("the help of mail %s does not name the lines that it refuses", name)
		}
		if waits := strings.Contains(long, waitingLineHelp); waits != (name != "ask") {
			t.Errorf("the help of mail %s names a waiting line: %v", name, waits)
		}
	}
	for body, key := range map[string]string{
		"task: fix": "task:", "parent: none": "parent:", "state: working": "state: working", "state: read": "state: read",
		"agent: weasley-fix | The fix": "agent:", "starting: luna-threads | Threads": "starting:",
	} {
		if handLineRefusal(body, unknownConversation, false) == nil || !strings.Contains(handLinesHelp, key) {
			t.Errorf("%q: the check and the help do not agree that it is refused", body)
		}
	}
}
