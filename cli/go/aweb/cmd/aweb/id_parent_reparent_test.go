package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A hosted agent moves to another person (aweb-aegm.25.2, part 2): the new
// person invites the agent's own registered ID, the agent's home (the
// service, which holds its key) writes `aweb id parent request --re-parent`,
// which records the head it replaces, the person receives and approves it,
// and the agent's import registers at that head. The agent keeps its ID and
// key, now answers to the new person, and its ordinary request, reading its
// ID statement signed with its own key, is accepted. A second move asked at
// the same head loses to the first: head_conflict, and the agent keeps its
// chain.
func TestAHostedAgentMovesToAnotherPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, cross := newSplitSeatWorld(t, ctx)
	resolver := cross.stack.TXTResolver()
	agent, agentID := w.machine, w.binding.Issuer.ID
	personStack := cross.stack
	personStack.RegistryURL = cross.idRegistry
	newPerson := registeredPerson(t, ctx, personStack, cross.idRegistry, cross.idDomain, cross.idNamespaceKey)
	other := registeredPerson(t, ctx, personStack, cross.idRegistry, cross.idDomain, cross.idNamespaceKey)
	key, err := os.ReadFile(filepath.Join(agent.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}

	// Each person asks for the move at the head the agent has now.
	request := func(p personWorld) (issuerSelection, string) {
		t.Helper()
		person := p.personAtTerminal(true, nil)
		invitation, err := executeIDChildInvite(ctx, person, idChildInviteRequest{Kind: "agent", Recipient: "my agent", SubjectID: agentID, Expires: time.Hour, Resolver: resolver})
		if err != nil {
			t.Fatalf("the person invites the agent: %v", err)
		}
		file := filepath.Join(t.TempDir(), "request.json")
		run := runCommandLine(t, resolver, agent.Root, "id", "parent", "request", "--re-parent",
			"--invitation-id", invitation.InvitationID, "--parent", p.Person.StableID, "--domain", p.Domain, "--out", file)
		if run.exit != 0 {
			t.Fatalf("id parent request --re-parent: exit %d\n%s%s", run.exit, run.stdout, run.stderr)
		}
		var requested idParentRequestOutput
		if err := json.Unmarshal(run.stdout, &requested); err != nil || requested.ID != agentID {
			t.Fatalf("the request's summary %s: %v", run.stdout, err)
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := executeIDChildReceive(ctx, person, raw, resolver); err != nil {
			t.Fatalf("the person receives: %v", err)
		}
		return person, requested.RequestID
	}
	first, firstRequest := request(newPerson)
	second, secondRequest := request(other)

	response, err := executeIDChildApprove(ctx, first, firstRequest, resolver)
	if err != nil {
		t.Fatalf("the new person approves: %v", err)
	}
	imported, err := executeIDParentImport(ctx, agent, response, idParentImportInput{Domain: newPerson.Domain, Resolver: resolver})
	if err != nil || imported.Registration != "registered" || imported.ID != agentID {
		t.Fatalf("the agent imports the move: %+v, %v", imported, err)
	}
	who, err := executeWho(ctx, agent, "", resolver)
	if err != nil || who.ID != agentID || who.HumanID == nil || *who.HumanID != newPerson.Person.StableID {
		t.Fatalf("the moved agent is %+v (%v), want %s under %s", who, err, agentID, newPerson.Person.StableID)
	}
	if now, err := os.ReadFile(filepath.Join(agent.Root, "signing.key")); err != nil || !bytes.Equal(now, key) {
		t.Fatalf("the agent's key changed: %v", err)
	}
	if expiry, err := keepMachineStatement(ctx, agent.Root, resolver); err != nil || !expiry.After(time.Now()) {
		t.Fatalf("the moved agent's statement: %v, %v", expiry, err)
	}

	// The other move was asked at the head the first one replaced.
	chain, err := os.ReadFile(filepath.Join(agent.Root, "id-chain.json"))
	if err != nil {
		t.Fatal(err)
	}
	late, err := executeIDChildApprove(ctx, second, secondRequest, resolver)
	if err != nil {
		t.Fatalf("the other person approves: %v", err)
	}
	var stale *awid.RegistryError
	if out, err := executeIDParentImport(ctx, agent, late, idParentImportInput{Domain: other.Domain, Resolver: resolver}); !errors.As(err, &stale) || stale.Code != "head_conflict" {
		t.Fatalf("a move at a replaced head: %+v, %v", out, err)
	}
	if now, err := os.ReadFile(filepath.Join(agent.Root, "id-chain.json")); err != nil || !bytes.Equal(now, chain) {
		t.Fatalf("a refused move changed the agent's chain: %v", err)
	}
	if who, err := executeWho(ctx, agent, "", resolver); err != nil || who.HumanID == nil || *who.HumanID != newPerson.Person.StableID {
		t.Fatalf("after the refused move the agent answers to %+v (%v)", who.HumanID, err)
	}
}
