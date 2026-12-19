package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

func TestMailParentIsFirstAndOnlyVerifiedAgentLinesProject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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

	parent := agent("ask", "--subject", "Parent", "--body", "Plan?", "--choice", "Continue").thread(t)
	child := agent("ask", "--subject", "Child", "--body", "Child question?", "--choice", "Yes", "--parent", parent.ConversationID).thread(t)
	show := func(actor func(...string) commandRun, id, wantParent string) threadRun {
		t.Helper()
		run := actor("show", "--conversation-id", id)
		reply := run.thread(t)
		var projection struct {
			Thread struct {
				Parent string `json:"parent_conversation_id"`
			} `json:"thread"`
		}
		if err := json.Unmarshal(run.stdout, &projection); err != nil || projection.Thread.Parent != wantParent {
			t.Fatalf("parent projection %s: got %q, want %q, err %v", id, projection.Thread.Parent, wantParent, err)
		}
		return reply
	}
	for _, actor := range []func(...string) commandRun{agent, person} {
		rows := show(actor, child.ConversationID, parent.ConversationID).Messages
		if len(rows) != 2 || rows[0].Body != "parent: "+parent.ConversationID || rows[0].VerificationStatus != awid.Verified ||
			rows[1].MessageID != child.MessageID || rows[1].ThreadAct() == nil {
			t.Fatalf("child was not opened by its verified parent line: %+v", rows)
		}
	}
	humanText := person("send", "--conversation-id", child.ConversationID, "--body", "parent: none").thread(t)
	rows := show(agent, child.ConversationID, parent.ConversationID).Messages
	if last := rows[len(rows)-1]; last.MessageID != humanText.MessageID || strings.TrimSpace(last.Body) != "parent: none" {
		t.Fatalf("human parent text did not remain ordinary mail: %+v", last)
	}
	agent("send", "--conversation-id", child.ConversationID, "--parent", child.ConversationID).refused(t, "parent_is_thread")
	agent("send", "--conversation-id", parent.ConversationID, "--parent", child.ConversationID).refused(t, "parent_loop")
	agent("send", "--conversation-id", child.ConversationID, "--parent", "none").thread(t)
	show(person, child.ConversationID, "")
}
