//go:build unix

package main

import (
<<<<<<< HEAD
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
=======
	"context"
	"encoding/json"
	"reflect"
>>>>>>> origin/one-organisation
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
<<<<<<< HEAD
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
=======
>>>>>>> origin/one-organisation
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// On the real service: an agent's agent line and starting line are refused
// in send, reply and ask, also with the stream bridge's mark, with nothing
// sent and no thread opened; such a line later in a body goes; the person's
// own goes. Spawn's own send of each line still goes (defaultSendStartingLine),
// with no flag and no environment of its own, and the same line by hand from
<<<<<<< HEAD
// the same agent is refused after it. A spawn by an agent that is not in the
// thread succeeds, and says that the service refused its line.
=======
// the same agent is refused after it.
>>>>>>> origin/one-organisation
func TestAgentAndStartingLinesOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newTaskWorld(t, ctx)
	seat, agent := w.newSeat("spawner")
	thread := agent("send", "--to-did", w.to, "--subject", "Lines", "--body", "Hello.").thread(t).ConversationID
	words := w.person("send", "--conversation-id", thread, "--body", "Where is it?").thread(t).MessageID
	// The thread's bodies, oldest first, as this agent reads them (w.bodies
	// reads as the world's own agent, which is not in this thread).
	bodies := func() []string {
		t.Helper()
		var out []string
		for _, m := range agent("show", "--conversation-id", thread).thread(t).Messages {
			out = append(out, m.Body)
		}
		return out
	}
	threads := func() int {
		t.Helper()
		var page awid.ConversationsResponse
		if r := agent("threads", "--limit", "100"); r.exit != 0 || json.Unmarshal(r.stdout, &page) != nil {
			t.Fatalf("threads: exit %d: %s", r.exit, r.stdout)
		}
		return len(page.Conversations)
	}
	nThreads, before := threads(), len(bodies())

	for _, tc := range []struct{ body, code string }{
		{"agent: weasley-fix | The fix of the count\ntask: task-d13-28", codeAgentLineByHand},
		{"  \r\nagent: spawner | The fix", codeAgentLineByHand},
		{"starting: luna-threads | Threads in aweb", codeStartingLineByHand},
		{"\r\n\tstarting: luna-threads | Threads in aweb\r\n", codeStartingLineByHand},
	} {
		agent("send", "--conversation-id", thread, "--body", tc.body).refused(t, tc.code)
		agent("reply", words, "--body", tc.body).refused(t, tc.code)
	}
	agent("ask", "--conversation-id", thread, "--body", "agent: spawner | The fix", "--choice", "A").refused(t, codeAgentLineByHand)
	agent("ask", "--subject", "Lines", "--body", "starting: luna-threads | Threads", "--choice", "A").refused(t, codeStartingLineByHand)
	agent("send", "--to-did", w.to, "--subject", "Lines", "--body", "agent: spawner | The fix").refused(t, codeAgentLineByHand)
	func() {
		t.Setenv(streamBridgeEnv, "1")
		defer t.Setenv(streamBridgeEnv, "")
		agent("send", "--conversation-id", thread, "--body", "agent: spawner | The fix").refused(t, codeAgentLineByHand)
		agent("reply", words, "--body", "starting: luna-threads | Threads").refused(t, codeStartingLineByHand)
	}()
	if after := len(bodies()); after != before {
		t.Fatalf("a refused line sent mail: %d mails, had %d", after, before)
	}
	if after := threads(); after != nThreads {
		t.Fatalf("a refused line opened a thread: %d threads, had %d", after, nThreads)
	}

	// Only the first line counts; the person's words are a message.
	agent("reply", words, "--body", "The fix is in.\nagent: spawner | The fix").thread(t)
	w.person("send", "--conversation-id", thread, "--body", "agent: anything | x").thread(t)
	w.person("send", "--conversation-id", thread, "--body", "starting: anything | x").thread(t)

<<<<<<< HEAD
	// Spawn's own send, as the seat's agent runs it: the identity from the
	// environment, the framework a stub, the line sent by the default sender
	// (the test stack's DNS is the commands' until the test ends).
	if sendStartingLine != nil {
		t.Fatal("a test left its own line sender")
	}
	t.Setenv(standinghome.EnvVar, seat.Root)
	spawns := func(name string, forThread ...string) (answer map[string]any, warning string) {
		t.Helper()
		oats, _ := fakeSpawnOats(t, `echo '{"ok":true,"result":{"instance":"`+name+`","agent":"weasley"}}'`)
		useFramework(t, frameworktest.Write(t, oats))
		// No --identity-home: spawn --for-thread refuses it before spawn.
		var stdout, stderr bytes.Buffer
		exit := runCLI(append([]string{"--json", "spawn", "weasley", "--team", "main", "--name", name, "--task", "The fix."}, forThread...), &stdout, &stderr)
		if exit != 0 || json.Unmarshal(stdout.Bytes(), &answer) != nil {
			t.Fatalf("spawn %s: exit %d: %s %s", name, exit, stdout.String(), stderr.String())
		}
		return answer, stderr.String()
	}
	spawned := func(name string, forThread ...string) map[string]any {
		t.Helper()
		answer, warning := spawns(name, forThread...)
		if answer["warning"] != nil || strings.Contains(warning, codeThreadLineNotSent) {
			t.Fatalf("spawn %s: %v %s", name, answer, warning)
		}
		return answer
	}
	doing := spawned("weasley-fix", "--for-thread", thread, "--doing", "The fix of the count", "--for-task", "task-d13-28")
	agentLine := "agent: weasley-fix | The fix of the count\ntask: task-d13-28"
	if doing["agent_sent"] != true || doing["agent_line"] != agentLine {
		t.Fatalf("spawn --doing: %v", doing)
	}
	titled := spawned("luna-threads", "--for-thread", thread, "--thread-title", "Threads in aweb")
	startingLine := "starting: luna-threads | Threads in aweb"
	if titled["starting_sent"] != true || titled["starting_line"] != startingLine {
		t.Fatalf("spawn --thread-title: %v", titled)
=======
	// Spawn's own send of each line (defaultSendStartingLine), as the seat's
	// agent runs it: the identity from the environment, the line sent by
	// `mail send` in this process with the line in its context. The spawn
	// around it, which needs the framework, is not run here.
	t.Setenv(standinghome.EnvVar, seat.Root)
	agentLine := formatAgentLine("weasley-fix", "The fix of the count", "task-d13-28")
	startingLine := formatStartingLine("luna-threads", "Threads in aweb")
	if agentLine != "agent: weasley-fix | The fix of the count\ntask: task-d13-28" || startingLine != "starting: luna-threads | Threads in aweb" {
		t.Fatalf("the lines: %q, %q", agentLine, startingLine)
	}
	for _, line := range []string{agentLine, startingLine} {
		if err := defaultSendStartingLine(ctx, thread, line); err != nil {
			t.Fatalf("spawn's own send of %q: %v", line, err)
		}
>>>>>>> origin/one-organisation
	}
	got := bodies()
	if !reflect.DeepEqual(got[len(got)-2:], []string{agentLine, startingLine}) {
		t.Fatalf("the thread ends %q", got)
	}
	// The same lines by hand from the same agent, after spawn sent them.
	agent("send", "--conversation-id", thread, "--body", agentLine).refused(t, codeAgentLineByHand)
	agent("send", "--conversation-id", thread, "--body", startingLine).refused(t, codeStartingLineByHand)
<<<<<<< HEAD

	// The starter is not in the thread: the service refuses its line, with
	// either option, and the spawn succeeds and says so.
	outsider, _ := w.newSeat("outsider")
	t.Setenv(standinghome.EnvVar, outsider.Root)
	before = len(bodies())
	for _, tc := range []struct{ sentKey, kind, option, value string }{
		{"agent_sent", "agent line", "--doing", "The fix of the count"},
		{"starting_sent", "starting line", "--thread-title", "Threads in aweb"},
	} {
		answer, stderr := spawns("from-outside", "--for-thread", thread, tc.option, tc.value)
		t.Logf("%s from outside the thread: %s", tc.option, stderr)
		warning, _ := answer["warning"].(map[string]any)
		message, _ := warning["message"].(string)
		says := "from-outside is spawned, and its tie to thread " + thread + " holds, but its " + tc.kind + " was not sent there: "
		if answer[tc.sentKey] != false || warning["code"] != codeThreadLineNotSent || !strings.HasPrefix(message, says) || !strings.Contains(message, "404") ||
			stderr != "warning: "+codeThreadLineNotSent+": "+message+"\n" {
			t.Fatalf("spawn %s from outside the thread: %v %q", tc.option, answer, stderr)
		}
	}
	if after := len(bodies()); after != before {
		t.Fatalf("a line from outside the thread was sent: %d mails, had %d", after, before)
	}
=======
>>>>>>> origin/one-organisation
}
