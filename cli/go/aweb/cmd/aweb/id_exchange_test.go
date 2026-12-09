package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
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

	invitation, err := executeIDChildInvite(ctx, issuerSelection{Home: machineHome}, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: resolver})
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

	received, err := executeIDChildReceive(ctx, issuerSelection{Home: machineHome}, request, resolver)
	if err != nil {
		t.Fatalf("machine id child receive: %v", err)
	}
	if received.RequestID != requested.RequestID || received.ID != seat || received.Fingerprint != requested.Fingerprint {
		t.Fatalf("received %+v for request %+v", received, requested)
	}
	response, err := executeIDChildApprove(ctx, issuerSelection{Home: machineHome}, received.RequestID, resolver)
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

// localSeat is a fresh standing home holding a local did:key seat.
func localSeat(t *testing.T, ctx context.Context) (standinghome.Home, string) {
	t.Helper()
	home := freshHome(t)
	created, err := executeUnaddressedCreate(ctx, home, unaddressedCreate{})
	if err != nil {
		t.Fatalf("seat create --local: %v", err)
	}
	return resolvedHome(t, home.Root), created["did_key"].(string)
}

// requestedSeat runs invite, request and receive for a fresh local seat
// under machine, and returns the seat with its received request.
func requestedSeat(t *testing.T, ctx context.Context, machine registeredMachine) (standinghome.Home, string, idParentRequestOutput) {
	t.Helper()
	machineHome := resolvedHome(t, machine.Home)
	resolver := machine.Stack.TXTResolver()
	seatHome, seat := localSeat(t, ctx)
	invitation, err := executeIDChildInvite(ctx, issuerSelection{Home: machineHome}, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: resolver})
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	requested, request, err := executeIDParentRequest(seatHome, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: machine.DIDAW, Domain: machine.Domain})
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if _, err := executeIDChildReceive(ctx, issuerSelection{Home: machineHome}, request, resolver); err != nil {
		t.Fatalf("receive: %v", err)
	}
	return seatHome, seat, requested
}

// seatUntouched asserts the seat installed no chain, recorded no pin and
// still holds its request outstanding.
func seatUntouched(t *testing.T, seatHome standinghome.Home, requestID string) {
	t.Helper()
	if chain, err := standinghome.LoadInstalledChain(seatHome.Root); err != nil || chain != nil {
		t.Fatalf("the seat installed a chain (%v)", err)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(seatHome.Root, "identity.yaml"))
	if err != nil || identity.RegistryURL != "" {
		t.Fatalf("the seat recorded a pin %q (%v)", identity.RegistryURL, err)
	}
	outgoing, err := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(seatHome.Root)}.Request(requestID)
	if err != nil || outgoing == nil || outgoing.State != awconfig.IDRequestOutstanding {
		t.Fatalf("the seat's request is %+v (%v), want outstanding", outgoing, err)
	}
}

// Each refusal sits beside the valid neighbouring case that still succeeds.
func TestExchangeRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	machine := newRegisteredMachine(t, ctx)
	resolver := machine.Stack.TXTResolver()
	machineHome := resolvedHome(t, machine.Home)

	t.Run("an identity without a chain issues nothing", func(t *testing.T) {
		seatHome, _ := localSeat(t, ctx)
		_, err := executeIDChildInvite(ctx, issuerSelection{Home: seatHome}, idChildInviteRequest{Kind: "agent", Recipient: "x", Expires: time.Hour, Resolver: resolver})
		if err == nil || !strings.Contains(err.Error(), "has no installed chain") {
			t.Fatalf("invite from a chainless seat: %v", err)
		}
		if _, err := os.Stat(filepath.Join(seatHome.Root, "invitations")); !os.IsNotExist(err) {
			t.Fatalf("a refused invite wrote invitations (%v)", err)
		}
	})

	t.Run("an invitation needs aw's private recipient note", func(t *testing.T) {
		_, err := executeIDChildInvite(ctx, issuerSelection{Home: machineHome}, idChildInviteRequest{Kind: "agent", Expires: time.Hour, Resolver: resolver})
		if err == nil || !strings.Contains(err.Error(), "--recipient is required") {
			t.Fatalf("invite without --recipient: %v", err)
		}
	})

	t.Run("a machine that holds its chain does not request another", func(t *testing.T) {
		_, _, err := executeIDParentRequest(machineHome, idParentRequestInput{InvitationID: "00000000-0000-4000-8000-000000000000", Parent: machine.DIDAW, Domain: machine.Domain})
		if err == nil || !strings.Contains(err.Error(), "already has an installed ID chain") {
			t.Fatalf("request from a machine that holds its chain: %v", err)
		}
	})

	t.Run("import names a registry on an unpinned home, and never the frozen one", func(t *testing.T) {
		seatHome, _, requested := requestedSeat(t, ctx, machine)
		response, err := executeIDChildApprove(ctx, issuerSelection{Home: machineHome}, requested.RequestID, resolver)
		if err != nil {
			t.Fatalf("approve: %v", err)
		}
		_, err = executeIDParentImport(ctx, seatHome, response, idParentImportInput{Domain: machine.Domain, Resolver: resolver})
		if err == nil || !strings.Contains(err.Error(), "--registry is required") {
			t.Fatalf("import without --registry: %v", err)
		}
		seatUntouched(t, seatHome, requested.RequestID)
		_, err = executeIDParentImport(ctx, seatHome, response, idParentImportInput{Domain: machine.Domain, Registry: "https://api.awid.ai", Resolver: resolver})
		if err == nil {
			t.Fatal("import pinned the frozen registry")
		}
		seatUntouched(t, seatHome, requested.RequestID)
		if _, err := executeIDParentImport(ctx, seatHome, response, idParentImportInput{Domain: machine.Domain, Registry: machine.Stack.RegistryURL, Resolver: resolver}); err != nil {
			t.Fatalf("import at the machine's registry: %v", err)
		}
	})

	t.Run("a response imports only into the seat that requested it", func(t *testing.T) {
		_, _, requested := requestedSeat(t, ctx, machine)
		response, err := executeIDChildApprove(ctx, issuerSelection{Home: machineHome}, requested.RequestID, resolver)
		if err != nil {
			t.Fatalf("approve: %v", err)
		}
		otherHome, _ := localSeat(t, ctx)
		_, err = executeIDParentImport(ctx, otherHome, response, idParentImportInput{Domain: machine.Domain, Registry: machine.Stack.RegistryURL, Resolver: resolver})
		var certErr *awid.IDCertificateError
		if !errors.As(err, &certErr) || certErr.Code != "request_binding_mismatch" {
			t.Fatalf("another seat imported the response: %v", err)
		}
		if chain, err := standinghome.LoadInstalledChain(otherHome.Root); err != nil || chain != nil {
			t.Fatalf("the other seat installed a chain (%v)", err)
		}
	})

	t.Run("a refused request is never signed; pending and show report it", func(t *testing.T) {
		_, seat, requested := requestedSeat(t, ctx, machine)
		shown, err := showIDChildRequest(ctx, issuerSelection{Home: machineHome}, requested.RequestID)
		if err != nil || shown.ID != seat || shown.Fingerprint != requested.Fingerprint || shown.State != awid.IDRequestPending {
			t.Fatalf("show %+v (%v)", shown, err)
		}
		if err := executeIDChildRefuse(ctx, issuerSelection{Home: machineHome}, requested.RequestID); err != nil {
			t.Fatalf("refuse: %v", err)
		}
		if _, err := executeIDChildApprove(ctx, issuerSelection{Home: machineHome}, requested.RequestID, resolver); err == nil {
			t.Fatal("approve signed a refused request")
		}
		listed, err := listIDChildRequests(ctx, issuerSelection{Home: machineHome})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, r := range listed {
			if r.RequestID == requested.RequestID {
				found = true
				if r.State == awid.IDRequestPending || r.CertificateID != "" {
					t.Fatalf("pending lists the refused request as %+v", r)
				}
			}
		}
		if !found {
			t.Fatalf("pending does not list %s", requested.RequestID)
		}
	})
}
