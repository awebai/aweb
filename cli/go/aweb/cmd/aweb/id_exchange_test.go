package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A registered machine signs a local seat through aw's exchange, in B7's
// order: the seat creates its key, the machine fixes an invitation, the seat
// requests, the machine receives and approves, and the seat imports with the
// registry it is pinned to. The seat then carries root -> machine -> seat and
// verifies on the real registry.
func TestMachineSignsASeatThroughTheExchange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	machine := newRegisteredMachine(t, ctx)
	resolver := machine.Stack.TXTResolver()
	machineHome := resolvedHome(t, machine.Home)

	seatHome := freshHome(t)
	created, err := executeUnaddressedCreate(ctx, seatHome, unaddressedCreate{})
	if err != nil {
		t.Fatalf("seat create --local: %v", err)
	}
	seat := created["did_key"].(string)
	seatHome = resolvedHome(t, seatHome.Root)

	invitation, err := executeIDChildInvite(ctx, machineHome, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: resolver})
	if err != nil {
		t.Fatalf("machine id child invite: %v", err)
	}
	if invitation.Kind != "agent" || invitation.Domain != machine.Domain || invitation.Parent["id"] != machine.DIDAW {
		t.Fatalf("invitation %+v", invitation)
	}

	requested, request, err := executeIDParentRequest(seatHome, idParentRequestInput{
		InvitationID: invitation.InvitationID, Parent: machine.DIDAW, Domain: machine.Domain,
	})
	if err != nil {
		t.Fatalf("seat id parent request: %v", err)
	}
	if requested.ID != seat || requested.Kind != "agent" || requested.Fingerprint == "" {
		t.Fatalf("request %+v", requested)
	}

	received, err := executeIDChildReceive(ctx, machineHome, request, resolver)
	if err != nil {
		t.Fatalf("machine id child receive: %v", err)
	}
	if received.RequestID != requested.RequestID || received.ID != seat || received.Fingerprint != requested.Fingerprint {
		t.Fatalf("received %+v for request %+v", received, requested)
	}
	response, err := executeIDChildApprove(ctx, machineHome, received.RequestID, resolver)
	if err != nil {
		t.Fatalf("machine id child approve: %v", err)
	}

	imported, err := executeIDParentImport(ctx, seatHome, response, idParentImportInput{
		Domain: machine.Domain, Registry: machine.Stack.RegistryURL, Resolver: resolver,
	})
	if err != nil {
		t.Fatalf("seat id parent import: %v", err)
	}
	if imported.ID != seat || imported.RequestID != requested.RequestID || imported.Registration != "" {
		t.Fatalf("import %+v", imported)
	}

	// Import sets the fresh home's pin (aweb-cli.md:608, :622).
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(seatHome.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if identity.RegistryURL != machine.Stack.RegistryURL {
		t.Fatalf("the seat is pinned to %q, want %q", identity.RegistryURL, machine.Stack.RegistryURL)
	}
	if chain, err := standinghome.LoadInstalledChain(seatHome.Root); err != nil || chain == nil {
		t.Fatalf("the seat has no installed chain: %v", err)
	}

	answer, err := executeWho(ctx, resolvedHome(t, seatHome.Root), "", resolver)
	if err != nil {
		t.Fatalf("who: %v", err)
	}
	if answer.ID != seat || answer.Outcome != "no_human" || answer.IdentityValid == nil || !*answer.IdentityValid {
		t.Fatalf("who %+v, want the seat valid with no_human", answer)
	}
	if len(answer.Chain) != 2 || answer.Chain[0].ID != machine.DIDAW || answer.Chain[1].ID != seat {
		t.Fatalf("who chain %+v, want the machine then the seat", answer.Chain)
	}
}
