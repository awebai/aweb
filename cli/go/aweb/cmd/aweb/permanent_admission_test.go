package main

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestOwnDomainPermanentAgentAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	pin, service, resolver := world.stack.RegistryURL, world.stack.ServerURL, world.stack.TXTResolver()
	controller := controllerFixtureHome(t, world.domain, pin, world.namespaceKey)
	teamHome := resolvedHome(t, world.controllerHome(t))
	owner := registeredPerson(t, ctx, world.stack, pin, world.domain, world.namespaceKey)
	person := owner.personAtTerminal(true, nil)
	ownerMember, err := executeTeamAddMember(ctx, teamHome, teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, Registry: pin, Global: true,
		DID: owner.Person.DIDKey, DIDAW: owner.Person.StableID, Name: "owner",
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	ownerExport, err := executeTeamExportCert(ctx, person.Person, world.domain, world.team, ownerMember.CertificateID,
		pin, filepath.Join(canonicalDir(t), "owner-membership.json"), resolver,
		func(path string, bytes []byte) error { return atomicfile.WriteExclusive(path, bytes, 0o600) })
	if err != nil || ownerExport.TeamID != world.teamID || ownerExport.CertificateID != ownerMember.CertificateID {
		t.Fatalf("owner membership %+v (%v)", ownerExport, err)
	}

	deliveryOrigin := strings.TrimSuffix(service, "/api")
	if _, err := executeIDNamespaceSetDeliveryOrigin(ctx, controller, idNamespaceSetDeliveryOriginRequest{
		Domain: world.domain, Origin: deliveryOrigin, Resolver: resolver,
	}); err != nil {
		t.Fatal(err)
	}
	destination := freshHome(t)
	created, err := executeIDCreate(ctx, destination, idCreateRequest{
		Domain: world.domain, Name: "keeper", ControllerHome: controller.Root, Resolver: resolver,
	})
	if err != nil {
		t.Fatal(err)
	}
	address, _, err := world.registry.GetNamespaceAddressAt(ctx, pin, world.domain, "keeper")
	if err != nil || address.DIDAW != created.DIDAW || address.CurrentDIDKey != created.DIDKey ||
		address.Delivery == nil || address.Delivery.Origin != deliveryOrigin || address.Delivery.Source != "namespace" {
		t.Fatalf("address readback %+v (%v)", address, err)
	}

	agent := resolvedHome(t, destination.Root)
	invite, err := executeIDChildInvite(ctx, person, idChildInviteRequest{
		Kind: "agent", Recipient: "permanent keeper", SubjectID: created.DIDAW, Expires: time.Hour, Resolver: resolver,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, payload, err := executeIDParentRequest(agent, idParentRequestInput{
		InvitationID: invite.InvitationID, Parent: owner.Person.StableID, Domain: world.domain,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeIDChildReceive(ctx, person, payload, resolver); err != nil {
		t.Fatal(err)
	}
	response, err := executeIDChildApprove(ctx, person, request.RequestID, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if imported, err := executeIDParentImport(ctx, agent, response, idParentImportInput{Domain: world.domain, Resolver: resolver}); err != nil ||
		imported.ID != created.DIDAW || imported.Registration != "registered" {
		t.Fatalf("registered owner chain %+v (%v)", imported, err)
	}
	who, err := executeWho(ctx, agent, "", resolver)
	if err != nil || who.IdentityValid == nil || !*who.IdentityValid || who.HumanID == nil ||
		*who.HumanID != owner.Person.StableID || len(who.Chain) != 2 ||
		who.Chain[0].ID != owner.Person.StableID || who.Chain[1].ID != created.DIDAW {
		t.Fatalf("agent ownership %+v (%v)", who, err)
	}

	member, err := executeTeamAddMember(ctx, teamHome, teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, Registry: pin, Member: created.Address,
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamFetchCert(ctx, agent, world.domain, world.team, member.CertificateID, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(ctx, agent, service, world.teamID, resolver); err != nil {
		t.Fatal(err)
	}
	binding, err := standinghome.LoadSignedService(agent, world.teamID)
	if err != nil {
		t.Fatal(err)
	}
	cert := binding.Certificate
	if binding.Base != service || binding.Registry != pin || cert.CertificateID != member.CertificateID ||
		cert.Team != world.teamID || cert.MemberDIDAW != created.DIDAW || cert.MemberDIDKey != created.DIDKey ||
		cert.MemberAddress != created.Address || cert.IdentityScope != awid.IdentityModeGlobal {
		t.Fatalf("wrong permanent agent standing: service=%s registry=%s cert=%+v", binding.Base, binding.Registry, cert)
	}
	t.Logf("organization=%s team=%s service=%s delivery=%s agent=%s key=%s address=%s owner=%s issuer=%s owner_certificate=%s owner_certificate_sha256=%s agent_certificate=%s",
		world.domain, world.teamID, service, deliveryOrigin, created.DIDAW, created.DIDKey, created.Address,
		owner.Person.StableID, invite.Domain, ownerExport.CertificateID, ownerExport.CertificateSHA256, cert.CertificateID)

	worker := seatPath(t)
	if _, err := executeGrantMint(ctx, agent, world.teamID, grantMintRequest{
		Scopes: []string{"coord.read"}, TTL: 5 * time.Minute, Label: "permanent-worker", Out: worker, CustodySocket: socketPath(t),
	}, resolver); err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, worker)
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []struct{ destination, controller, diagnostic string }{
		{worker, controller.Root, "no standing identity"},
		{freshHome(t).Root, worker, "--controller-home must be a separate standing home"},
	} {
		run := runAweb(t, ctx, client, canonicalDir(t), service, []string{clientZoneEnv + "=" + world.stack.zoneAddress()},
			"--identity-home", attempt.destination, "id", "create", "--domain", world.domain, "--name", "refused",
			"--controller-home", attempt.controller, "--json")
		if run.exit == 0 || !strings.Contains(string(run.stdout)+string(run.stderr), attempt.diagnostic) {
			t.Fatalf("worker create exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
		}
	}
	wantUnchanged(t, worker, before)
	_, _, err = world.registry.GetNamespaceAddressAt(ctx, pin, world.domain, "refused")
	if status, ok := awid.HTTPStatusCode(err); !ok || status != http.StatusNotFound {
		t.Fatalf("worker refusal readback should be an exact 404: %v", err)
	}
}
