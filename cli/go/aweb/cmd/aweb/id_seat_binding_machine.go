package main

import (
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// seatBindingMachineFacts is r4's MachineFacts: the bound machine identity as
// this read verified it.
type seatBindingMachineFacts struct {
	ID              string `json:"id"`
	DIDKey          string `json:"did_key"`
	Kind            string `json:"kind"`
	Domain          string `json:"domain"`
	RegistryURL     string `json:"registry_url"`
	CertificateID   string `json:"certificate_id"`
	ImmediateParent string `json:"immediate_parent"`
	NearestHuman    string `json:"nearest_human"`
	Registered      bool   `json:"registered"`
	Valid           bool   `json:"valid"`
}

// boundMachine is a binding's machine as its own home holds it, read with
// no network: its record, key and installed chain, and the chain's leaf.
type boundMachine struct {
	self   *standingIdentity
	leafID string
}

// readBoundMachine reads the bound issuer, read-only, from its home's record
// and actual key as loadStandingIdentity reads them (never under its lock),
// pinned at the bound registry, its installed chain's leaf the bound machine
// directly under person. An empty issuer.DIDKey takes the machine's actual
// key.
func readBoundMachine(issuer seatBindingIssuer, person string) (boundMachine, error) {
	home, err := standinghome.Resolve("", &issuer.IdentityHome)
	if err != nil || home.State != standinghome.StateStanding {
		return boundMachine{}, seatBindingMismatch("issuer home %s is not a standing identity home", issuer.IdentityHome)
	}
	self, err := loadStandingIdentity(home, nil)
	if err != nil {
		return boundMachine{}, seatBindingMismatch("issuer home %s: %v", issuer.IdentityHome, err)
	}
	if self.id != issuer.ID {
		return boundMachine{}, seatBindingMismatch("issuer home %s holds %s, not the bound machine %s", issuer.IdentityHome, self.id, issuer.ID)
	}
	if issuer.DIDKey != "" && self.record.DID != issuer.DIDKey {
		return boundMachine{}, seatBindingMismatch("machine %s's key is %s, not the bound %s", issuer.ID, self.record.DID, issuer.DIDKey)
	}
	if self.record.RegistryURL != issuer.RegistryURL {
		return boundMachine{}, seatBindingMismatch("machine %s is recorded at registry %s, not the bound %s", issuer.ID, self.record.RegistryURL, issuer.RegistryURL)
	}
	chain, err := awid.IDChainFromBundle(self.chain)
	if err != nil {
		return boundMachine{}, seatBindingMismatch("machine %s's installed chain: %v", issuer.ID, err)
	}
	leaf := chain.Leaf()
	if leaf.ID() != issuer.ID || leaf.Domain() != issuer.Domain {
		return boundMachine{}, seatBindingMismatch("machine %s's installed leaf is %s in %s, not the bound machine in %s", issuer.ID, leaf.ID(), leaf.Domain(), issuer.Domain)
	}
	if leaf.Parent().ID() != person {
		return boundMachine{}, seatBindingMismatch("machine %s's immediate parent is %s, not the bound person %s", issuer.ID, leaf.Parent().ID(), person)
	}
	leafID, err := leaf.CertificateID()
	if err != nil {
		return boundMachine{}, seatBindingMismatch("machine %s's installed leaf: %v", issuer.ID, err)
	}
	return boundMachine{self: self, leafID: leafID}, nil
}

// subject is whose status m's chain is verified by.
func (m boundMachine) subject() awid.IDChainSubject {
	return awid.IDChainSubject{ID: m.self.id, DIDKey: m.self.record.DID}
}

// check holds m to the registry's status: a valid registered agent whose
// nearest human is person, its leaf the registry's current certificate
// (readBackRegisteredLeaf's checks).
func (m boundMachine) check(issuer seatBindingIssuer, person string, status *awid.IDChainEvidence) (seatBindingMachineFacts, error) {
	subject := m.subject()
	verdict := awid.VerifyIDChain(m.self.chain, subject, status, issuer.Domain)
	if verdict.IdentityValid == nil {
		return seatBindingMachineFacts{}, seatBindingUnavailable("machine %s's chain could not be verified: %s", issuer.ID, verdict.Reason)
	}
	if !*verdict.IdentityValid {
		return seatBindingMachineFacts{}, seatBindingMismatch("machine %s's chain does not verify: %s", issuer.ID, verdict.Reason)
	}
	if verdict.Kind == nil || *verdict.Kind != "agent" {
		return seatBindingMachineFacts{}, seatBindingMismatch("machine %s is not an agent", issuer.ID)
	}
	if verdict.HumanID == nil || *verdict.HumanID != person {
		return seatBindingMachineFacts{}, seatBindingMismatch("machine %s's nearest human is not the bound person %s", issuer.ID, person)
	}
	head, err := awid.RegisteredIDHead(status, issuer.Domain, issuer.ID)
	if err != nil {
		return seatBindingMachineFacts{}, seatBindingUnavailable("machine %s's registered head could not be read: %v", issuer.ID, err)
	}
	if head != m.leafID {
		return seatBindingMachineFacts{}, seatBindingMismatch("the registry's current certificate for machine %s is %s, not its installed %s", issuer.ID, head, m.leafID)
	}
	return seatBindingMachineFacts{
		ID: issuer.ID, DIDKey: m.self.record.DID, Kind: "agent", Domain: issuer.Domain, RegistryURL: issuer.RegistryURL,
		CertificateID: m.leafID, ImmediateParent: person, NearestHuman: person, Registered: true, Valid: true,
	}, nil
}
