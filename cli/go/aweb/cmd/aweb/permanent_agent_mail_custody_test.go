//go:build permanent_mail_custody

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// This fixture composes the native admission candidate and the grant worker
// candidate's disposable resident custody daemon.
func TestFreshPermanentAgentMailAcrossRuns(t *testing.T) {
	t.Run("same-service", func(t *testing.T) {
		checkFreshPermanentAgentMail(t, false)
	})
	t.Run("separate-services", func(t *testing.T) {
		checkFreshPermanentAgentMail(t, true)
	})
}

func checkFreshPermanentAgentMail(t *testing.T, separate bool) {
	t.Helper()
	p := newPermanentMailWorld(t, separate, createMailResident)
	home := grantCustodyFixtureHome(t, p.resident)
	startGrantCustodyFixture(t, p.ctx, buildGrantCustodyFixture(t, p.ctx), home, p.w.stack.ServerURL)
	p.custodySocket = awconfig.CustodySocketPath(home)
	checkPermanentConversation(t, p, true)
}

// createMailResident follows TestOwnDomainPermanentAgentAdmission through its
// standing readback. The create command selects its controller separately,
// the person issues the parent chain, and the team admits its fixed subject.
func createMailResident(t *testing.T, p permanentMailWorld) (standinghome.Home, string) {
	return createMailResidentWithOwner(t, p, nil)
}

func createMailResidentWithOwner(t *testing.T, p permanentMailWorld, ownerCert **awid.TeamCertificate) (standinghome.Home, string) {
	t.Helper()
	w := p.w
	pin, service, resolver := w.stack.RegistryURL, w.stack.ServerURL, w.stack.TXTResolver()
	controller := controllerFixtureHome(t, w.domain, pin, w.namespaceKey)
	team := resolvedHome(t, w.controllerHome(t))
	owner := registeredPerson(t, p.ctx, w.stack, pin, w.domain, w.namespaceKey)
	person := owner.personAtTerminal(true, nil)
	ownerMembership, err := executeTeamAddMember(p.ctx, team, teamAddMemberRequest{
		Team: w.team, Namespace: w.domain, Registry: pin, Global: true,
		DID: owner.Person.DIDKey, DIDAW: owner.Person.StableID, Name: "owner",
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if ownerCert != nil {
		request, err := checkMembershipRequest(w.domain, w.team, ownerMembership.CertificateID, pin)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := fetchPersonCertificate(p.ctx, person.Person, request, "verify the permanent run's exact owner membership", resolver)
		if err != nil {
			t.Fatal(err)
		}
		*ownerCert = proof.cert
	}
	delivery := strings.TrimSuffix(service, "/api")
	if _, err := executeIDNamespaceSetDeliveryOrigin(p.ctx, controller, idNamespaceSetDeliveryOriginRequest{
		Domain: w.domain, Origin: delivery, Resolver: resolver,
	}); err != nil {
		t.Fatal(err)
	}
	destination := freshHome(t)
	var created struct {
		DIDAW   string `json:"did_aw"`
		DIDKey  string `json:"did_key"`
		Address string `json:"address"`
	}
	requireMailCLIAnswer(t, "fresh addressed agent creation", p.runMailCLI(t, destination.Root, "",
		"id", "create", "--domain", w.domain, "--name", "resident", "--controller-home", controller.Root), &created)
	address, _, err := w.registry.GetNamespaceAddressAt(p.ctx, pin, w.domain, "resident")
	if err != nil || address.DIDAW != created.DIDAW || address.CurrentDIDKey != created.DIDKey ||
		address.Delivery == nil || address.Delivery.Origin != delivery {
		t.Fatalf("fresh addressed agent binding did not verify: %+v (%v)", address, err)
	}
	agent := resolvedHome(t, destination.Root)
	invite, err := executeIDChildInvite(p.ctx, person, idChildInviteRequest{
		Kind: "agent", Recipient: "permanent resident", SubjectID: created.DIDAW, Expires: time.Hour, Resolver: resolver,
	})
	if err != nil {
		t.Fatal(err)
	}
	request, payload, err := executeIDParentRequest(agent, idParentRequestInput{
		InvitationID: invite.InvitationID, Parent: owner.Person.StableID, Domain: w.domain,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeIDChildReceive(p.ctx, person, payload, resolver); err != nil {
		t.Fatal(err)
	}
	response, err := executeIDChildApprove(p.ctx, person, request.RequestID, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if imported, err := executeIDParentImport(p.ctx, agent, response, idParentImportInput{Domain: w.domain, Resolver: resolver}); err != nil ||
		imported.ID != created.DIDAW || imported.Registration != "registered" {
		t.Fatalf("register the permanent agent's human parent: %+v (%v)", imported, err)
	}
	certificate, err := executeTeamAddMember(p.ctx, team, teamAddMemberRequest{
		Team: w.team, Namespace: w.domain, Registry: pin, Member: created.Address,
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamFetchCert(p.ctx, agent, w.domain, w.team, certificate.CertificateID, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(p.ctx, agent, service, w.teamID, resolver); err != nil {
		t.Fatal(err)
	}
	binding, err := standinghome.LoadSignedService(agent, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	cert := binding.Certificate
	if binding.Base != service || binding.Registry != pin || cert.CertificateID != certificate.CertificateID ||
		cert.Team != w.teamID || cert.MemberDIDAW != created.DIDAW || cert.MemberDIDKey != created.DIDKey ||
		cert.MemberAddress != created.Address || cert.IdentityScope != awid.IdentityModeGlobal {
		t.Fatal("fresh agent's signed service or current membership differs from admission")
	}
	return agent, owner.Person.StableID
}
