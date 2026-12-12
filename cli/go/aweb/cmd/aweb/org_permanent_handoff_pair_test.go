//go:build unix

package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func prepareOwnDomainPermanentTeamService(t *testing.T) (foundedOrg, string) {
	t.Helper()
	org := foundOrg(t)
	ctx, registry := t.Context(), org.client(t)
	service := org.stack.ServerURL
	org.createTeam(t, "crew")
	teamID := awid.BuildTeamID(org.domain, "crew")
	authority, err := orgcreate.OpenFounderTeamAuthority(org.home, teamID)
	if err != nil {
		t.Fatal(err)
	}
	registerTeamService(t, service, teamID, authority.Key)
	record := awid.NewTeamServerRecord(teamID, didOf(authority.Key), service, time.Now().UTC())
	signature, err := awid.SignTeamServerRecord(authority.Key, record)
	if err != nil {
		authority.Close()
		t.Fatal(err)
	}
	_, err = registry.PublishTeamServerRecord(ctx, org.pin, org.domain, "crew", record, signature)
	authority.Close()
	if err != nil {
		t.Fatal(err)
	}

	return org, teamID
}

func prepareOwnDomainPermanentTeam(t *testing.T) (foundedOrg, standinghome.Home, string) {
	t.Helper()
	org, teamID := prepareOwnDomainPermanentTeamService(t)
	ctx, resolver, service := t.Context(), org.stack.TXTResolver(), org.stack.ServerURL

	controller, err := orgcreate.OpenFounderController(org.home, org.domain)
	if err != nil {
		t.Fatal(err)
	}
	controllerHome := controllerFixtureHome(t, org.domain, org.pin, controller.Key)
	controller.Close()
	if _, err := executeIDNamespaceSetDeliveryOrigin(ctx, controllerHome, idNamespaceSetDeliveryOriginRequest{
		Domain: org.domain, Origin: strings.TrimSuffix(service, "/api"), Resolver: resolver,
	}); err != nil {
		t.Fatal(err)
	}
	return org, controllerHome, teamID
}

func admitOwnDomainPermanentResident(t *testing.T, org foundedOrg, controllerHome standinghome.Home, teamID string, person issuerSelection) (standinghome.Home, idCreateOutput, teamAddMemberOutput) {
	t.Helper()
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	return admitOwnDomainPermanentResidentWithCreate(t, org, teamID, person, func(destination standinghome.Home) (idCreateOutput, error) {
		return executeIDCreate(t.Context(), destination, idCreateRequest{
			Domain: org.domain, Name: "keeper", ControllerHome: controllerHome.Root, Resolver: resolver,
		})
	}, func(address string) (teamAddMemberOutput, error) {
		return addTeamMember(ctx, teamAddMemberRequest{
			Team: "crew", Namespace: org.domain, Member: address,
		}, resolver, founderTeamController(org.home, resolver))
	})
}

func admitOwnDomainPermanentResidentWithCreate(t *testing.T, org foundedOrg, teamID string, person issuerSelection, create func(standinghome.Home) (idCreateOutput, error), admit func(string) (teamAddMemberOutput, error)) (standinghome.Home, idCreateOutput, teamAddMemberOutput) {
	t.Helper()
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	service := org.stack.ServerURL
	destination := freshHome(t)
	created, err := create(destination)
	if err != nil {
		t.Fatal(err)
	}

	agent := resolvedHome(t, destination.Root)
	invite, err := executeIDChildInvite(ctx, person, idChildInviteRequest{
		Kind: "agent", Recipient: "permanent keeper", SubjectID: created.DIDAW, Expires: time.Hour, Resolver: resolver,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, payload, err := executeIDParentRequest(agent, idParentRequestInput{
		InvitationID: invite.InvitationID, Parent: person.Person.ID, Domain: person.Person.Domain,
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
	if _, err := executeIDParentImport(ctx, agent, response, idParentImportInput{Domain: person.Person.Domain, Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	member, err := admit(created.Address)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamFetchCert(ctx, agent, org.domain, "crew", member.CertificateID, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(ctx, agent, service, teamID, resolver); err != nil {
		t.Fatal(err)
	}

	return agent, created, member
}

func TestOwnDomainPermanentAgentAdmissionAndApplyThroughAuthorizedHandoffs(t *testing.T) {
	org, controllerHome, teamID := prepareOwnDomainPermanentTeam(t)
	ctx, resolver, registry := t.Context(), org.stack.TXTResolver(), org.client(t)
	owner := org.person
	if owner.Domain == org.domain {
		t.Fatal("the fixture must use an owner from a distinct verified issuer")
	}
	person := owner.personAtTerminal(true, nil)
	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: owner.Person.StableID, HumanDomain: owner.Domain, Team: teamID, Name: "team-label",
	}, resolver, founderTeamController(org.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	joined, err := executeTeamJoin(ctx, person.Person, invited.Invitation, resolver)
	if err != nil || joined.Membership != "active" {
		t.Fatalf("admit the independently issued owner: %+v %v", joined, err)
	}
	protection := filepath.Join(canonicalDir(t), "protected-output")
	if err := os.Mkdir(protection, 0700); err != nil {
		t.Fatal(err)
	}
	ownerFile := filepath.Join(protection, "owner.json")
	if _, err := executeTeamExportCert(ctx, person.Person, org.domain, "crew", invited.CertificateID, org.pin, ownerFile, resolver,
		func(path string, raw []byte) error { return atomicfile.WriteExclusive(path, raw, 0600) }); err != nil {
		t.Fatal(err)
	}

	agent, created, member := admitOwnDomainPermanentResident(t, org, controllerHome, teamID, person)

	oldResolver := net.DefaultResolver
	net.DefaultResolver = zoneResolver(org.stack.zoneAddress())
	t.Cleanup(func() { net.DefaultResolver = oldResolver })
	command := func(input io.Reader, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		root := newRootCommand(&out, io.Discard)
		root.SetIn(input)
		root.SetArgs(args)
		err := root.ExecuteContext(ctx)
		return out.String(), err
	}
	agentFile := filepath.Join(protection, "agent.json")
	if _, err := command(nil, "--identity-home", agent.Root, "id", "team", "fetch-cert", "--namespace", org.domain, "--team", "crew",
		"--cert-id", member.CertificateID, "--subject-id", created.DIDAW, "--export", agentFile, "--json"); err != nil {
		t.Fatal(err)
	}
	agentEvidence, ownerEvidence := mustRead(t, agentFile), mustRead(t, ownerFile)
	t.Setenv("HOME", canonicalDir(t))
	t.Setenv("AWEB_IDENTITY_HOME", "")
	apply := func(handbacks ...[]byte) (string, error) {
		t.Helper()
		args := []string{"org", "apply", "--home", org.home, "--json"}
		if len(handbacks) == 0 {
			return command(nil, args...)
		}
		// The protected fixture launcher streams the subject-authorized exports
		// without passing to the controller any of their custody paths.
		read, write := io.Pipe()
		defer read.Close()
		go func() {
			for _, handback := range handbacks {
				if _, err := write.Write(handback); err != nil {
					_ = write.CloseWithError(err)
					return
				}
			}
			_ = write.Close()
		}()
		return command(read, append(args, "--membership-evidence", "-")...)
	}
	org.define(t, "  admin: {}\n  main: {}\n  crew: {souls: [s], permanent-agents: {keeper: {soul: s, owner: "+owner.Person.StableID+"}}}\n")
	if out, err := command(nil, "org", "plan", "--json"); err != nil || !strings.Contains(out, owner.Person.StableID) ||
		!strings.Contains(out, `"name":null`) || !strings.Contains(out, "membership (unverified)") {
		t.Fatalf("private plan and explicit unavailable name: %q %v", out, err)
	}
	before := org.published(t)
	if _, err := apply(agentEvidence); confirmationClass(err) != "membership_unverified" {
		t.Fatalf("missing owner consent: %v", err)
	}
	crossed := bytes.Replace(agentEvidence, []byte(org.pin), []byte("https://other.example"), 1)
	if _, err := apply(crossed, ownerEvidence); confirmationClass(err) != "membership_conflict" {
		t.Fatalf("crossed registry handback: %v", err)
	}
	if !reflect.DeepEqual(before, org.published(t)) {
		t.Fatal("a refused apply changed the signed record")
	}
	if out, err := apply(agentEvidence, ownerEvidence); err != nil || !strings.Contains(out, `"status":"applied"`) || !strings.Contains(out, `"name":null`) {
		t.Fatalf("apply with the two authorized handbacks: %q %v", out, err)
	}
	applied, err := readOrgRecord(ctx, resolver, org.domain)
	if err != nil {
		t.Fatal(err)
	}
	row := recordTeams(applied.current)[teamID]["permanent_agents"]
	if !reflect.DeepEqual(row, []any{map[string]any{"did_aw": created.DIDAW, "owner_did_aw": owner.Person.StableID}}) {
		t.Fatal("the verified signed record does not hold the exact new resident and owner")
	}
	if out, err := apply(); err != nil || !strings.Contains(out, `"status":"unchanged"`) {
		t.Fatalf("repeat apply: %q %v", out, err)
	}
	authority, err := orgcreate.OpenFounderTeamAuthority(org.home, teamID)
	if err != nil {
		t.Fatal(err)
	}
	err = registry.RevokeCertificate(ctx, org.pin, org.domain, "crew", member.CertificateID, authority.Key)
	authority.Close()
	if err != nil {
		t.Fatal(err)
	}
	org.define(t, "  admin: {}\n  main: {}\n  crew: {souls: [s], machines: {second: {}}, permanent-agents: {keeper: {soul: s, owner: "+owner.Person.StableID+"}}}\n")
	_, err = apply(agentEvidence, ownerEvidence)
	var standing *awid.CurrentTeamCertificateError
	if !errors.As(err, &standing) || standing.Code != awid.CurrentCertificateRevoked || !reflect.DeepEqual(applied.current, org.published(t)) {
		t.Fatalf("revoked resident handback did not refuse publication: %v", err)
	}
}
