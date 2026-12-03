package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The namespace root signs a local did:key seat through aw's exchange, as
// aw's current agent asks its root (cmd/aw/id_parent.go:241-256) for a
// root -> local agent chain (docs/id-certificates.md:691): the seat creates
// its key, the root fixes an agent invitation from the home holding the
// namespace's controller, the seat requests with --root-parent, the root
// receives and approves, and the seat imports with the registry it pins.
// Team admission is then a separate act of the team key's owner, and the
// seat takes its certificate and connects through its own pin.
func TestTheNamespaceRootSignsALocalSeatThroughTheExchange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newCreateWorld(t, ctx, "AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api")
	resolver := w.stack.TXTResolver()
	if _, err := w.registry(t).RegisterNamespaceAt(ctx, w.pin(t), w.domain, didOf(w.controller), w.controller); err != nil {
		t.Fatalf("register the namespace: %v", err)
	}
	root := issuerSelection{Home: resolvedHome(t, w.home), Root: &rootSelection{
		Domain:   w.domain,
		Terminal: func() error { return nil },
		Confirm:  func(string) (bool, error) { t.Fatal("an agent's approval asked the root"); return false, nil },
	}}

	seatHome, seat := localSeat(t, ctx)
	invitation, err := executeIDChildInvite(ctx, root, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: resolver})
	if err != nil {
		t.Fatalf("root id child invite: %v", err)
	}
	if invitation.Kind != "agent" || invitation.Parent["kind"] != "namespace" || invitation.Parent["id"] != w.domain {
		t.Fatalf("invitation %+v", invitation)
	}

	requested, request, err := executeIDParentRequest(seatHome, idParentRequestInput{
		InvitationID: invitation.InvitationID, Domain: w.domain, RootParent: true,
	})
	if err != nil {
		t.Fatalf("seat id parent request --root-parent: %v", err)
	}
	if requested.ID != seat || requested.Kind != "agent" || requested.Fingerprint == "" {
		t.Fatalf("request %+v", requested)
	}

	received, err := executeIDChildReceive(ctx, root, request, resolver)
	if err != nil {
		t.Fatalf("root id child receive: %v", err)
	}
	if received.RequestID != requested.RequestID || received.ID != seat || received.Fingerprint != requested.Fingerprint ||
		received.Parent["kind"] != "namespace" || received.Parent["id"] != w.domain {
		t.Fatalf("received %+v for request %+v", received, requested)
	}
	response, err := executeIDChildApprove(ctx, root, received.RequestID, resolver)
	if err != nil {
		t.Fatalf("root id child approve: %v", err)
	}

	imported, err := executeIDParentImport(ctx, seatHome, response, idParentImportInput{
		Domain: w.domain, Registry: w.stack.RegistryURL, Resolver: resolver,
	})
	if err != nil {
		t.Fatalf("seat id parent import: %v", err)
	}
	if imported.ID != seat || imported.RequestID != requested.RequestID || imported.Registration != "" {
		t.Fatalf("import %+v", imported)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(seatHome.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != seat || identity.StableID != "" || identity.IdentityScope != awid.IdentityModeLocal || identity.RegistryURL != w.pin(t) {
		t.Fatalf("the seat's identity is %+v, want the same local did:key pinned to %s", identity, w.pin(t))
	}
	if chain, err := standinghome.LoadInstalledChain(seatHome.Root); err != nil || chain == nil {
		t.Fatalf("the seat has no installed chain: %v", err)
	}

	// Admission is the team key owner's own act: the controller's home
	// creates the team, binds it to the service, and adds the seat.
	if _, err := w.teamCreate(t, ctx, "crew", resolver); err != nil {
		t.Fatalf("team create: %v", err)
	}
	teamID := awid.BuildTeamID(w.domain, "crew")
	origin := strings.TrimSuffix(w.stack.ServerURL, "/api")
	if run := runCommandLine(t, resolver, w.home, "id", "team", "register", "--service", origin, "--team", teamID); run.exit != 0 {
		t.Fatalf("team register: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	if run := runCommandLine(t, resolver, w.home, "id", "team", "set-server", "--team", "crew", "--namespace", w.domain, "--url", w.stack.ServerURL); run.exit != 0 {
		t.Fatalf("team set-server: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	added, err := executeTeamAddMember(ctx, resolvedHome(t, w.home), teamAddMemberRequest{
		Team: "crew", Namespace: w.domain, DID: seat, Name: "seat", Local: true, Registry: w.stack.RegistryURL,
	}, resolver)
	if err != nil {
		t.Fatalf("add-member: %v", err)
	}
	fetched, err := executeTeamFetchCert(ctx, resolvedHome(t, seatHome.Root), w.domain, "crew", added.CertificateID, false, resolver)
	if err != nil {
		t.Fatalf("seat fetch-cert: %v", err)
	}
	if fetched.Status != "installed" || fetched.TeamID != teamID || fetched.Alias != "seat" {
		t.Fatalf("fetch-cert %+v", fetched)
	}
	connected, err := executeWorkspaceConnect(ctx, resolvedHome(t, seatHome.Root), w.stack.ServerURL, teamID, resolver)
	if err != nil {
		t.Fatalf("seat connect: %v", err)
	}
	if connected.TeamID != teamID || connected.Alias != "seat" {
		t.Fatalf("connect %+v", connected)
	}
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(seatHome.Root, teamID)
	if err != nil || cert.MemberDIDKey != seat || cert.IdentityScope != awid.IdentityModeLocal {
		t.Fatalf("the seat's team certificate is %+v (%v), want its own local did:key", cert, err)
	}
}

// --root-parent from a standing home is the local did:key seat's route only.
// A registered identity asking for it, a request naming two parents, and a
// seat answering an invitation the root did not fix are each refused, beside
// the local seat's own request that succeeds.
func TestRootParentRequestRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	machine := newRegisteredMachine(t, ctx)
	invitationID := "8d6f3e0a-2f4c-4b1e-9a7d-5c3b2a1f0e9d"

	t.Run("a registered identity writes nothing", func(t *testing.T) {
		home := resolvedHome(t, machine.Home)
		before := homeFiles(t, machine.Home)
		_, _, err := executeIDParentRequest(home, idParentRequestInput{InvitationID: invitationID, Domain: machine.Domain, RootParent: true})
		if err == nil || !strings.Contains(err.Error(), "--root-parent") || !strings.Contains(err.Error(), machine.DIDAW) {
			t.Fatalf("a registered identity's --root-parent: %v, want it refused", err)
		}
		wantUnchanged(t, machine.Home, before)
	})

	t.Run("two parents", func(t *testing.T) {
		seatHome, _ := localSeat(t, ctx)
		before := homeFiles(t, seatHome.Root)
		_, _, err := executeIDParentRequest(seatHome, idParentRequestInput{InvitationID: invitationID, Domain: machine.Domain, RootParent: true, Parent: machine.DIDAW})
		if err == nil || !strings.Contains(err.Error(), "--parent and --root-parent name different parents") {
			t.Fatalf("two parents: %v", err)
		}
		wantUnchanged(t, seatHome.Root, before)
	})

	t.Run("an invitation the root did not fix", func(t *testing.T) {
		// The machine fixes an identity-parented invitation; a seat that
		// answers it as the root's is refused at receive and nothing is
		// signed, while the same seat's request naming the machine binds.
		machineHome := resolvedHome(t, machine.Home)
		resolver := machine.Stack.TXTResolver()
		invitation, err := executeIDChildInvite(ctx, issuerSelection{Home: machineHome}, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: resolver})
		if err != nil {
			t.Fatal(err)
		}
		seatHome, _ := localSeat(t, ctx)
		_, request, err := executeIDParentRequest(seatHome, idParentRequestInput{InvitationID: invitation.InvitationID, Domain: machine.Domain, RootParent: true})
		if err != nil {
			t.Fatalf("the seat's --root-parent request: %v", err)
		}
		if _, err := executeIDChildReceive(ctx, issuerSelection{Home: machineHome}, request, resolver); err == nil || !strings.Contains(err.Error(), "request_binding_mismatch") {
			t.Fatalf("receive of a root-parented request for the machine's invitation: %v, want request_binding_mismatch", err)
		}
		_, request, err = executeIDParentRequest(seatHome, idParentRequestInput{InvitationID: invitation.InvitationID, Domain: machine.Domain, Parent: machine.DIDAW})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := executeIDChildReceive(ctx, issuerSelection{Home: machineHome}, request, resolver); err != nil {
			t.Fatalf("the neighbouring request naming the machine: %v", err)
		}
	})
}

// The root's approval of a local seat signs only against current namespace
// evidence, from the root that fixed the invitation. With no registry
// answering at the pin, a root whose record no longer names its controller,
// or a root that never fixed the invitation, nothing is signed and the
// request stays where it was.
func TestTheRootSignsALocalSeatOnlyUnderItsCurrentNamespace(t *testing.T) {
	ctx := context.Background()
	localRequest := func(t *testing.T, h *rootHarness) []byte {
		t.Helper()
		seatHome, _ := localSeat(t, ctx)
		_, raw, err := executeIDParentRequest(seatHome, idParentRequestInput{InvitationID: h.invite("agent").InvitationID, Domain: "example.com", RootParent: true})
		if err != nil {
			t.Fatalf("the seat's --root-parent request: %v", err)
		}
		return raw
	}

	t.Run("no namespace evidence", func(t *testing.T) {
		h := newRootHarness(t, "https://registry.invalid")
		received, err := executeIDChildReceive(ctx, h.asRoot(), localRequest(t, h), h.resolver)
		if err != nil {
			t.Fatal(err)
		}
		response, err := h.approve(received.RequestID)
		if code := awid.IDCertificateErrorCode(err); code != "evidence_unavailable" || response != nil {
			t.Fatalf("code=%q err=%v", code, err)
		}
		if h.issued() != 0 || h.state(received.RequestID).Request.State != awid.IDRequestPending {
			t.Fatalf("issued=%d", h.issued())
		}
	})

	t.Run("a record naming another controller", func(t *testing.T) {
		h := newRootHarness(t, "https://registry.invalid")
		received, err := executeIDChildReceive(ctx, h.asRoot(), localRequest(t, h), h.resolver)
		if err != nil {
			t.Fatal(err)
		}
		h.resolver = staticTXTResolver{"_awid.example.com": {awidRecord(newKey(t), "https://registry.invalid")}}
		response, err := h.approve(received.RequestID)
		if err == nil || response != nil || !strings.Contains(err.Error(), "does not name this home's controller") {
			t.Fatalf("approve under another controller: %v", err)
		}
		if h.issued() != 0 || h.state(received.RequestID).Request.State != awid.IDRequestPending {
			t.Fatalf("issued=%d", h.issued())
		}
	})

	t.Run("a root that did not fix the invitation", func(t *testing.T) {
		h := newRootHarness(t, "https://registry.invalid")
		other := newRootHarness(t, "https://registry.invalid")
		if _, err := executeIDChildReceive(ctx, other.asRoot(), localRequest(t, h), other.resolver); err == nil {
			t.Fatal("a root received a request for an invitation it never fixed")
		}
		if other.issued() != 0 {
			t.Fatal("the other root signed")
		}
	})
}
