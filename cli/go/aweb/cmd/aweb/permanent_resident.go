package main

import (
	"context"
	"fmt"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The owner context supplies this locator. Its fields are private to that
// context, and the locator grants no authority to the caller.
type permanentResidentKey struct {
	identity, team string
}

type permanentResidentLocator struct {
	home  standinghome.Home
	owner string
}

type permanentResidentLookup func(permanentResidentKey) (permanentResidentLocator, bool)

// resolvePermanentResident rechecks the owner's selection before it can mint
// against the selected standing identity. It never falls back to an alias, an
// ambient home or a controller's credential.
func resolvePermanentResident(ctx context.Context, lookup permanentResidentLookup, key permanentResidentKey, owner string, resolver awid.TXTResolver) (standinghome.SignedService, error) {
	if lookup == nil {
		return standinghome.SignedService{}, refuse("permanent_resident_unavailable", "no protected owner selection was supplied")
	}
	locator, ok := lookup(key)
	if !ok || locator.owner != owner || owner == "" || locator.home.State != standinghome.StateStanding {
		return standinghome.SignedService{}, refuse("permanent_resident_unavailable", "the protected owner selection has no exact resident and team binding")
	}
	signed, err := standinghome.LoadSignedService(locator.home, key.team)
	if err != nil {
		return standinghome.SignedService{}, err
	}
	agent, err := verifyPermanentAgent(ctx, locator.home, key.identity, signed.Base, resolver)
	if err != nil {
		return standinghome.SignedService{}, err
	}
	cert := signed.Certificate
	if agent.owner != owner || cert.Team != key.team || cert.MemberDIDAW != key.identity ||
		cert.MemberDIDKey != agent.self.record.DID || cert.IdentityScope != awid.IdentityModeGlobal ||
		(cert.MemberAddress != "" && cert.MemberAddress != agent.self.record.Address) {
		return standinghome.SignedService{}, refuse("permanent_resident_mismatch", "the located resident does not hold the exact owner and global team binding")
	}
	domain, name, err := awid.ParseTeamID(key.team)
	if err != nil {
		return standinghome.SignedService{}, err
	}
	team, err := checkSeatBindingTeam(ctx, seatBindingTeam{
		ID: key.team, Name: name, Namespace: domain, RegistryURL: signed.Registry, APIBase: signed.Base,
		Admission: "hosted", ReaderHome: locator.home.Root,
	}, resolver)
	if err != nil {
		return standinghome.SignedService{}, err
	}
	if team.TeamDIDKey != cert.TeamDIDKey {
		return standinghome.SignedService{}, refuse("permanent_resident_mismatch", "the resident's certificate and service record have different team keys")
	}
	registry, err := currentCertificateRegistry(ctx, resolver, domain, signed.Registry)
	if err != nil {
		return standinghome.SignedService{}, err
	}
	if err := registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: signed.Registry, Certificate: cert}); err != nil {
		return standinghome.SignedService{}, err
	}
	if err := withHomeLock(locator.home, func() error {
		if err := agent.self.unchanged(); err != nil {
			return err
		}
		return signed.RecheckCredentials(locator.home)
	}); err != nil {
		return standinghome.SignedService{}, err
	}
	return signed, nil
}

type verifiedPermanentAgent struct {
	self     *standingIdentity
	owner    string
	leaf     awid.IDCertificateView
	evidence *awid.IDChainEvidence
}

func verifyPermanentAgent(ctx context.Context, home standinghome.Home, subjectID, service string, resolver awid.TXTResolver) (verifiedPermanentAgent, error) {
	self, err := selectStandingIdentity(home, resolver)
	if err != nil {
		return verifiedPermanentAgent{}, err
	}
	if self.record.Address == "" {
		return verifiedPermanentAgent{}, refuse("permanent_resident_mismatch", "select the registered addressed agent's own standing identity")
	}
	agent, err := verifyPermanentAgentChain(ctx, self, subjectID)
	if err != nil {
		return verifiedPermanentAgent{}, err
	}
	if _, _, err := readPermanentAgentAddress(ctx, self, self.record.Address, service); err != nil {
		return verifiedPermanentAgent{}, err
	}
	return agent, nil
}

func verifyPermanentAgentChain(ctx context.Context, self *standingIdentity, subjectID string) (verifiedPermanentAgent, error) {
	if subjectID == "" || self.record.StableID != subjectID || self.record.IdentityScope != awid.IdentityModeGlobal ||
		self.record.RegistryStatus != "registered" {
		return verifiedPermanentAgent{}, refuse("permanent_resident_mismatch", "select the registered addressed agent's own standing identity")
	}
	leaf, registered, err := standinghome.RegisteredCertificate(self.record, self.chain)
	if err != nil || !registered || leaf.Kind() != awid.IDCertificateKindAgent || leaf.Parent().Kind() != awid.IDParentKindIdentity {
		return verifiedPermanentAgent{}, refuse("permanent_resident_mismatch", "the agent has no registered certificate under its responsible person")
	}
	pin := self.record.RegistryURL
	status, err := pinnedStatus(ctx, self.resolver, leaf.Domain(), pin)
	if err != nil {
		return verifiedPermanentAgent{}, fmt.Errorf("verify the agent's issuing registry: %w", err)
	}
	subject := awid.IDChainSubject{ID: subjectID, DIDKey: self.record.DID}
	evidence := status.IDChainEvidence(ctx, self.chain, subject, leaf.Domain())
	verdict := awid.VerifyIDChain(self.chain, subject, evidence, leaf.Domain())
	if verdict.IdentityValid == nil || !*verdict.IdentityValid || verdict.HumanID == nil || *verdict.HumanID != leaf.Parent().ID() {
		return verifiedPermanentAgent{}, refuse("permanent_resident_mismatch", "the agent's current registered chain does not verify its named immediate human owner")
	}
	return verifiedPermanentAgent{self: self, owner: *verdict.HumanID, leaf: leaf, evidence: evidence}, nil
}

func readPermanentAgentAddress(ctx context.Context, self *standingIdentity, expectedAddress, service string) (*awid.RegistryAddress, string, error) {
	domain, name, err := parseAddress(expectedAddress)
	if err != nil {
		return nil, "", err
	}
	pin := self.record.RegistryURL
	registry, err := registrysel.Client(self.resolver, pin)
	if err != nil {
		return nil, "", err
	}
	addressPin, err := addressRegistry(ctx, registry, self.resolver, domain, pin)
	if err != nil {
		return nil, "", err
	}
	address, err := namespaceAddress(ctx, registry, addressPin, domain, name, self.key)
	if err != nil {
		return nil, "", fmt.Errorf("read back the agent's address: %w", err)
	}
	_, origin, err := awid.CanonicalTeamServerURL(service)
	if err != nil || address.DIDAW != self.record.StableID || address.CurrentDIDKey != self.record.DID ||
		address.Domain+"/"+address.Name != expectedAddress || address.Delivery == nil || address.Delivery.Origin != origin {
		return nil, "", refuse("permanent_resident_mismatch", "the current address, subject key and delivery do not match the selected agent and service")
	}
	return address, addressPin, nil
}
