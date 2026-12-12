package main

import (
	"context"
	"encoding/json"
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
	t.Run("hosted consumer checks the admitted artifact at the real registry", func(t *testing.T) {
		checkGlobalHostedAcceptanceReadback(t, ctx, world, agent, created.DIDAW, member.CertificateID)
	})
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
	locatorKey := permanentResidentKey{identity: created.DIDAW, team: world.teamID}
	locators := map[permanentResidentKey]permanentResidentLocator{
		locatorKey: {home: agent, owner: owner.Person.StableID},
	}
	lookup := func(key permanentResidentKey) (permanentResidentLocator, bool) {
		locator, ok := locators[key]
		return locator, ok
	}
	located, err := resolvePermanentResident(ctx, lookup, locatorKey, owner.Person.StableID, resolver)
	if err != nil || located.Certificate.CertificateID != cert.CertificateID || located.Base != service {
		t.Fatalf("protected selection did not read back the exact standing: %v", err)
	}
	if _, err := resolvePermanentResident(ctx, lookup, locatorKey, created.DIDAW, resolver); err == nil {
		t.Fatal("protected selection accepted another owner")
	}
	locators[locatorKey] = permanentResidentLocator{home: teamHome, owner: owner.Person.StableID}
	if _, err := resolvePermanentResident(ctx, lookup, locatorKey, owner.Person.StableID, resolver); err == nil {
		t.Fatal("protected selection accepted an unrelated standing home")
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

	exportDir := filepath.Join(canonicalDir(t), "protected-output")
	if err := os.Mkdir(exportDir, 0o700); err != nil {
		t.Fatal(err)
	}
	export := func(subject, certID, path string, extra ...string) awebRun {
		t.Helper()
		args := []string{"id", "team", "fetch-cert", "--namespace", world.domain, "--team", world.team,
			"--cert-id", certID, "--subject-id", subject, "--export", path, "--json"}
		return runAweb(t, ctx, client, canonicalDir(t), service,
			[]string{clientZoneEnv + "=" + world.stack.zoneAddress(), standinghome.EnvVar + "=" + agent.Root}, append(args, extra...)...)
	}
	agentExport := filepath.Join(exportDir, "agent.json")
	for _, attempt := range []struct {
		subject, certificate, diagnostic string
		flags                            []string
	}{
		{created.DIDAW, cert.CertificateID, "explicit --identity-home", nil},
		{owner.Person.StableID, cert.CertificateID, "does not hold the exact agent", []string{"--identity-home", agent.Root}},
		{created.DIDAW, ownerMember.CertificateID, "does not hold the exact agent", []string{"--identity-home", agent.Root}},
	} {
		run := export(attempt.subject, attempt.certificate, agentExport, attempt.flags...)
		if run.exit == 0 || !strings.Contains(string(run.stdout)+string(run.stderr), attempt.diagnostic) {
			t.Fatalf("agent export refusal exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
		}
		requireNoFile(t, agentExport)
	}
	run := export(created.DIDAW, cert.CertificateID, agentExport, "--identity-home", agent.Root)
	if run.exit != 0 {
		t.Fatalf("agent export exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
	info, err := os.Stat(agentExport)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("agent export is not private: %v (%v)", info, err)
	}
	handback, err := parseMembershipHandback(mustRead(t, agentExport))
	if err != nil {
		t.Fatal(err)
	}
	expected := awid.ExpectedAgentMembership{RegistryURL: pin, TeamID: world.teamID, CertificateID: cert.CertificateID,
		AgentDIDAW: created.DIDAW, AgentDIDKey: created.DIDKey}
	if _, err := world.registry.CheckAgentMembershipHandback(ctx, handback, expected); err != nil {
		t.Fatal(err)
	}
	locatorPath := filepath.Join(exportDir, "owner-locator.json")
	start := disposableResidentStartup{
		File: locatorPath, Zone: world.stack.zoneAddress(), Subject: created.DIDAW,
		Team: world.teamID, Owner: owner.Person.StableID, AdoptHome: agent.Root,
	}
	wantSelection := "owner selected " + created.DIDAW + " " + world.teamID + " " + cert.CertificateID
	if output, err := runDisposableOwner(t, ctx, start); err != nil || !strings.Contains(output, wantSelection) {
		t.Fatalf("initialize owner process: %v\n%s", err, output)
	}
	originalLocator := mustRead(t, locatorPath)
	locatorInfo, err := os.Stat(locatorPath)
	if err != nil || locatorInfo.Mode().Perm() != 0o600 {
		t.Fatalf("owner locator is not private: %v (%v)", locatorInfo, err)
	}
	if output, err := runDisposableOwner(t, ctx, start); err != nil || !strings.Contains(output, wantSelection) {
		t.Fatalf("identical adoption in a new process: %v\n%s", err, output)
	}
	conflict := start
	conflict.AdoptHome = teamHome.Root
	if output, err := runDisposableOwner(t, ctx, conflict); err == nil || !strings.Contains(output, "different resident selection is already retained") {
		t.Fatalf("controller home conflicts with the original locator: %v\n%s", err, output)
	}
	start.AdoptHome = ""
	if output, err := runDisposableOwner(t, ctx, start); err != nil || !strings.Contains(output, wantSelection) {
		t.Fatalf("restart selects original resident: %v\n%s", err, output)
	}
	for _, cross := range []disposableResidentStartup{
		{File: start.File, Zone: start.Zone, Subject: start.Subject, Team: "other:" + world.domain, Owner: start.Owner},
		{File: start.File, Zone: start.Zone, Subject: start.Subject, Team: start.Team, Owner: created.DIDAW},
	} {
		if output, err := runDisposableOwner(t, ctx, cross); err == nil || !strings.Contains(output, "different resident, team or owner") {
			t.Fatalf("restart with crossed selection: %v\n%s", err, output)
		}
	}
	crossedHome := start
	crossedHome.File = filepath.Join(exportDir, "crossed-owner-locator.json")
	crossedRecord, err := json.Marshal(disposableResidentLocator{
		Version: 1, Subject: start.Subject, Team: start.Team, Owner: start.Owner, Home: teamHome.Root,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicfile.WriteExclusive(crossedHome.File, crossedRecord, 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := runDisposableOwner(t, ctx, crossedHome); err == nil || strings.Contains(output, "owner selected") {
		t.Fatalf("restart trusted a crossed home: %v\n%s", err, output)
	}
	if string(mustRead(t, locatorPath)) != string(originalLocator) {
		t.Fatal("repeat adoption or a conflict changed the protected owner locator")
	}
	if err := world.registry.RevokeCertificate(ctx, pin, world.domain, world.team, cert.CertificateID, world.teamKey); err != nil {
		t.Fatal(err)
	}
	if _, err := world.registry.CheckAgentMembershipHandback(ctx, handback, expected); err == nil {
		t.Fatal("a revoked artifact was accepted")
	}
	revokedExport := filepath.Join(exportDir, "revoked.json")
	if run := export(created.DIDAW, cert.CertificateID, revokedExport, "--identity-home", agent.Root); run.exit == 0 {
		t.Fatalf("export succeeded after membership revocation: %s", run.stdout)
	}
	requireNoFile(t, revokedExport)
	if output, err := runDisposableOwner(t, ctx, start); err == nil || !strings.Contains(output, "revoked") {
		t.Fatalf("restart with revoked membership: %v\n%s", err, output)
	}
}
