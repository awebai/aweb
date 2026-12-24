package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// namedSeat is seat admitted to op's team under name, with its certificate
// installed and not yet connected.
func namedSeat(t *testing.T, ctx context.Context, op serviceOperator, seat standinghome.Home, name string) (standinghome.Home, teamAddMemberOutput) {
	t.Helper()
	resolver := op.stack.TXTResolver()
	added, err := executeTeamAddMember(ctx, resolvedHome(t, op.home), teamAddMemberRequest{
		Team: "crew", Namespace: op.domain, DID: didKeyOfHome(t, seat), Name: name, Local: true, Registry: op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatalf("add %s to the team: %v", name, err)
	}
	if _, err := executeTeamFetchCert(ctx, seat, op.domain, "crew", added.CertificateID, false, resolver); err != nil {
		t.Fatalf("install %s's certificate: %v", name, err)
	}
	return seat, added
}

// A removed agent's name can be used again (aweb-aein.38). The team removes
// an agent; a new agent admitted under the same name connects, as a new
// member that reads nothing of the old one's mail.
func TestARemovedAgentsNameIsUsedAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	first, added := namedSeat(t, ctx, w.op, w.person.seatUnderMachine(t, ctx, machine, machineID), "worker")
	connected, err := executeWorkspaceConnect(ctx, first, w.op.base, w.op.teamID, resolver)
	if err != nil {
		t.Fatalf("connect the first worker: %v", err)
	}
	const body = "Only the first worker reads this."
	sent := runCommandLine(t, resolver, w.agent, "mail", "send", "--to", "worker", "--subject", "Before the removal", "--body", body).thread(t)
	show := func(home string) commandRun {
		return runCommandLine(t, resolver, home, "mail", "show", "--conversation-id", sent.ConversationID)
	}
	if run := show(first.Root); run.exit != 0 || !strings.Contains(string(run.stdout), body) {
		t.Fatalf("the first worker could not read its mail: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}

	if _, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.op.home), teamRemoveMemberRequest{
		Team: "crew", Namespace: w.op.domain, CertificateID: added.CertificateID, Registry: w.op.pin(t),
	}, resolver); err != nil {
		t.Fatalf("remove the first worker: %v", err)
	}

	// No wait: the connect reads the holder's standing live.
	second, _ := namedSeat(t, ctx, w.op, w.person.seatUnderMachine(t, ctx, machine, machineID), "worker")
	again, err := executeWorkspaceConnect(ctx, second, w.op.base, w.op.teamID, resolver)
	if err != nil {
		t.Fatalf("a new agent could not take the removed agent's name: %v", err)
	}
	if again.Alias != "worker" || again.WorkspaceID == "" || again.WorkspaceID == connected.WorkspaceID {
		t.Fatalf("the new worker connected as %+v; the first was %+v", again, connected)
	}
	if run := show(second.Root); run.exit == 0 || strings.Contains(string(run.stdout)+string(run.stderr), body) {
		t.Fatalf("the new worker read the removed worker's conversation: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	inbox := runCommandLine(t, resolver, second.Root, "mail", "inbox", "--show-all")
	if inbox.exit != 0 || strings.Contains(string(inbox.stdout), body) || strings.Contains(string(inbox.stdout), sent.ConversationID) {
		t.Fatalf("the new worker's inbox: exit %d %s %s", inbox.exit, inbox.stdout, inbox.stderr)
	}
	const fresh = "For the new worker."
	if run := runCommandLine(t, resolver, w.agent, "mail", "send", "--to", "worker", "--subject", "After", "--body", fresh); run.exit != 0 {
		t.Fatalf("mail to the name after the new worker connected: %s %s", run.stdout, run.stderr)
	}
	inbox = runCommandLine(t, resolver, second.Root, "mail", "inbox", "--show-all")
	if inbox.exit != 0 || !strings.Contains(string(inbox.stdout), fresh) || strings.Contains(string(inbox.stdout), body) {
		t.Fatalf("the new worker's inbox after new mail: exit %d %s %s", inbox.exit, inbox.stdout, inbox.stderr)
	}
}
