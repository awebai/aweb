package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// On the real service: a lead whose soul says topLevel false cannot open a
// thread with the person without a parent, in a mail or a question; it can
// write to another agent, into a thread that exists, in a reply, and with a
// parent. A resolve waits for the agents that are tied to the thread.
func TestThreadTieOnTheService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	person := h.w.person.Person.StableID
	seat, lead := h.newSeat("lead")

	// With no record, nothing is refused.
	before := lead("send", "--to-did", person, "--subject", "Before the record", "--body", "Hello.").thread(t).ConversationID
	resolved := lead("send", "--to-did", person, "--subject", "The fix of the count", "--body", "It is in work.").thread(t).ConversationID

	record := leadRecord()
	record["instance"] = "lead"
	writeAgentRecord(t, seat.Root, record)
	if filepath.Base(seat.Root) != standinghome.SeatDirName {
		t.Fatalf("the seat %s is no agent's seat", seat.Root)
	}

	sent := func(conversation string) int {
		t.Helper()
		return len(lead("show", "--conversation-id", conversation).thread(t).Messages)
	}
	count := sent(before)
	lead("send", "--to-did", person, "--subject", "No parent", "--body", "Hello.").refused(t, codeThreadNeedsParent)
	lead("send", "--to-did", person, "--subject", "No parent", "--parent", "none", "--body", "Hello.").refused(t, codeThreadNeedsParent)
	lead("ask", "--subject", "No parent", "--choice", "Yes", "--choice", "No", "--body", "Go?").refused(t, codeThreadNeedsParent)
	if run := lead("send", "--to-did", person, "--subject", "No parent", "--body", "Hello."); run.exit != 2 ||
		!strings.Contains(string(run.stdout), "Ask your coordinator (kingsley) for it") {
		t.Fatalf("the refusal: exit %d, %s", run.exit, run.stdout)
	}

	lead("send", "--to", "helper", "--subject", "To an agent", "--body", "Hello.").thread(t)
	lead("send", "--conversation-id", before, "--body", "More.").thread(t)
	said := h.person("send", "--conversation-id", before, "--body", "Thanks.").thread(t).MessageID
	lead("reply", said, "--body", "You are welcome.").thread(t)
	if got := sent(before); got != count+3 {
		t.Fatalf("the thread that exists has %d mails; want %d", got, count+3)
	}
	lead("send", "--to-did", person, "--subject", "With a parent", "--parent", before, "--body", "Hello.").thread(t)

	// A soul that says true opens top-level threads.
	record["topLevelThreads"] = true
	writeAgentRecord(t, seat.Root, record)
	lead("send", "--to-did", person, "--subject", "A top thread", "--body", "Hello.").thread(t)

	// The resolve waits for an agent that works for the thread; a stopped one
	// does not hold it.
	previous := readStatusRows
	t.Cleanup(func() { readStatusRows = previous })
	state := "working"
	readStatusRows = func(_ context.Context, deployment string) ([]statusRow, error) {
		if deployment != "/org" {
			t.Errorf("read the agents of %q; want /org", deployment)
		}
		return []statusRow{{Instance: "weasley-fix", LiveState: state, ForThread: &struct {
			ConversationID string `json:"conversationId"`
		}{resolved}}}, nil
	}
	refused := lead("resolve", resolved)
	refused.refused(t, codeOpenAgents)
	if !strings.Contains(string(refused.stdout), `"agents":[{"name":"weasley-fix","liveState":"working"}]`) {
		t.Fatalf("--json lists no agents: %s", refused.stdout)
	}
	state = "stopped"
	lead("resolve", resolved).ok(t)
}
