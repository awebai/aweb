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
	previousResolver := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previousResolver })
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
	show := func(actor func(...string) commandRun, id, wantParent string, window ...string) threadRun {
		t.Helper()
		run := actor(append([]string{"show", "--conversation-id", id}, window...)...)
		reply := run.thread(t)
		var projection struct {
			Thread struct {
				Parent string `json:"parent_conversation_id"`
			} `json:"thread"`
		}
		if err := json.Unmarshal(run.stdout, &projection); err != nil || projection.Thread.Parent != wantParent {
			for _, row := range reply.Messages {
				sender, recipient := signedParentParties(row)
				t.Logf("row %s: body=%q status=%s from=%s/%s signed parties=%q,%q chain=%t", row.MessageID, row.Body, row.VerificationStatus, row.FromStableID, row.FromDID, sender, recipient, row.IDChain != nil)
			}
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
		newest := show(actor, child.ConversationID, parent.ConversationID, "--newest", "1").Messages
		if len(newest) != 1 || newest[0].MessageID != child.MessageID {
			t.Fatalf("newest window should contain only the question: %+v", newest)
		}
	}
	var count struct {
		UnreadCount int `json:"unread_count"`
	}
	unread := person("inbox", "--count-only")
	if unread.exit != 0 || json.Unmarshal(unread.stdout, &count) != nil || count.UnreadCount != 2 {
		t.Fatalf("the two questions, without the parent line, should count as unread: %s %s", unread.stdout, unread.stderr)
	}
	humanText := person("send", "--conversation-id", child.ConversationID, "--body", "parent: none").thread(t)
	rows := show(agent, child.ConversationID, parent.ConversationID).Messages
	if last := rows[len(rows)-1]; last.MessageID != humanText.MessageID || strings.TrimSpace(last.Body) != "parent: none" {
		t.Fatalf("human parent text did not remain ordinary mail: %+v", last)
	}
	agent("send", "--conversation-id", child.ConversationID, "--parent", child.ConversationID).refused(t, "parent_is_thread")
	agent("send", "--conversation-id", parent.ConversationID, "--parent", child.ConversationID).refused(t, "parent_loop")
	if got := show(agent, child.ConversationID, parent.ConversationID); len(got.Messages) != 3 {
		t.Fatalf("a refused parent operation added a row: %+v", got.Messages)
	}
	agent("send", "--conversation-id", child.ConversationID, "--parent", "none").thread(t)
	show(person, child.ConversationID, "")

	// Another agent's thread with the person really exists, but the
	// first agent cannot read it before or after linking to its ID.
	secondSeat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, secondSeat, "second-helper")
	other := func(args ...string) commandRun {
		return runCommandLine(t, w.op.stack.TXTResolver(), secondSeat.Root, append([]string{"mail"}, args...)...)
	}
	privateParent := other("ask", "--subject", "Private parent", "--body", "Private?", "--choice", "Yes").thread(t)
	show(person, privateParent.ConversationID, "")
	private := agent("ask", "--subject", "Another parent", "--body", "Continue?", "--choice", "Yes", "--parent", privateParent.ConversationID).thread(t)
	show(agent, private.ConversationID, privateParent.ConversationID)
	if run := agent("show", "--conversation-id", privateParent.ConversationID); run.exit == 0 {
		t.Fatal("the parent ID supplied access to another agent's thread")
	}

	// Historic control lines can contain loops. They affect only the read
	// projection, so the original row is still available in JSON.
	historic := agent("send", "--conversation-id", child.ConversationID, "--body", "parent: "+child.ConversationID).thread(t)
	history := show(person, child.ConversationID, "")
	last := history.Messages[len(history.Messages)-1]
	if last.MessageID != historic.MessageID {
		t.Fatal("the projected loop changed the signed history")
	}
	newest := show(person, child.ConversationID, "", "--newest", "1").Messages
	if len(newest) != 1 || newest[0].MessageID != historic.MessageID {
		t.Fatal("the projected loop changed the newest signed message")
	}
	sender, _ := signedParentParties(last)
	proof := map[string]verifiedParentLine{last.MessageID: {sender: sender, body: last.Body}}
	if len(visibleParentMail([]awid.InboxMessage{last}, proof)) != 0 {
		t.Fatal("the verified agent's parent line remained in the text view")
	}
	last.VerificationStatus = awid.VerificationStale
	if len(visibleParentMail([]awid.InboxMessage{last}, proof)) != 1 {
		t.Fatal("unverified parent-looking text disappeared even with a previous proof")
	}
}
