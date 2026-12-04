package main

import (
	"context"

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

// checkSeatBindingMachine verifies the bound issuer as a registered agent
// directly under person, read-only: the home's record and actual key as
// loadStandingIdentity reads them (never under its lock), then, at the
// record's own pin checked against the domain's _awid record, its installed
// chain verified as a valid agent whose nearest human is person, and its
// leaf the registry's current certificate (readBackRegisteredLeaf's checks).
// An empty issuer.DIDKey takes the machine's actual key.
func checkSeatBindingMachine(ctx context.Context, issuer seatBindingIssuer, person string, resolver awid.TXTResolver) (seatBindingMachineFacts, error) {
	home, err := standinghome.Resolve("", &issuer.IdentityHome)
	if err != nil || home.State != standinghome.StateStanding {
		return seatBindingMachineFacts{}, seatBindingMismatch("issuer home %s is not a standing identity home", issuer.IdentityHome)
	}
	self, err := loadStandingIdentity(home, resolver)
	if err != nil {
		return seatBindingMachineFacts{}, seatBindingMismatch("issuer home %s: %v", issuer.IdentityHome, err)
	}
	if self.id != issuer.ID {
		return seatBindingMachineFacts{}, seatBindingMismatch("issuer home %s holds %s, not the bound machine %s", issuer.IdentityHome, self.id, issuer.ID)
	}
	if issuer.DIDKey != "" && self.record.DID != issuer.DIDKey {
		return seatBindingMachineFacts{}, seatBindingMismatch("machine %s's key is %s, not the bound %s", issuer.ID, self.record.DID, issuer.DIDKey)
	}
	if self.record.RegistryURL != issuer.RegistryURL {
		return seatBindingMachineFacts{}, seatBindingMismatch("machine %s is recorded at registry %s, not the bound %s", issuer.ID, self.record.RegistryURL, issuer.RegistryURL)
	}
	chain, err := awid.IDChainFromBundle(self.chain)
	if err != nil {
		return seatBindingMachineFacts{}, seatBindingMismatch("machine %s's installed chain: %v", issuer.ID, err)
	}
	leaf := chain.Leaf()
	if leaf.ID() != issuer.ID || leaf.Domain() != issuer.Domain {
		return seatBindingMachineFacts{}, seatBindingMismatch("machine %s's installed leaf is %s in %s, not the bound machine in %s", issuer.ID, leaf.ID(), leaf.Domain(), issuer.Domain)
	}
	if leaf.Parent().ID() != person {
		return seatBindingMachineFacts{}, seatBindingMismatch("machine %s's immediate parent is %s, not the bound person %s", issuer.ID, leaf.Parent().ID(), person)
	}
	leafID, err := leaf.CertificateID()
	if err != nil {
		return seatBindingMachineFacts{}, seatBindingMismatch("machine %s's installed leaf: %v", issuer.ID, err)
	}

	status, err := pinnedStatus(ctx, resolver, issuer.Domain, issuer.RegistryURL)
	if err != nil {
		return seatBindingMachineFacts{}, seatBindingUnavailable("read machine %s's status at %s: %v", issuer.ID, issuer.RegistryURL, err)
	}
	subject := awid.IDChainSubject{ID: self.id, DIDKey: self.record.DID}
	evidence := status.IDChainEvidence(ctx, self.chain, subject, issuer.Domain)
	verdict := awid.VerifyIDChain(self.chain, subject, evidence, issuer.Domain)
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
	head, err := awid.RegisteredIDHead(evidence, issuer.Domain, issuer.ID)
	if err != nil {
		return seatBindingMachineFacts{}, seatBindingUnavailable("machine %s's registered head could not be read: %v", issuer.ID, err)
	}
	if head != leafID {
		return seatBindingMachineFacts{}, seatBindingMismatch("the registry's current certificate for machine %s is %s, not its installed %s", issuer.ID, head, leafID)
	}
	return seatBindingMachineFacts{
		ID: issuer.ID, DIDKey: self.record.DID, Kind: "agent", Domain: issuer.Domain, RegistryURL: issuer.RegistryURL,
		CertificateID: leafID, ImmediateParent: person, NearestHuman: person, Registered: true, Valid: true,
	}, nil
}
