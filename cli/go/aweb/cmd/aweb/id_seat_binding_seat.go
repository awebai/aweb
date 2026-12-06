package main

import (
	"context"

	"github.com/awebai/aw/aweb/awid"
)

// seatBindingSeatFacts is r4's SeatFacts: the bound seat's issued local leaf
// as this read verified it.
type seatBindingSeatFacts struct {
	DIDKey          string `json:"did_key"`
	IdentityScope   string `json:"identity_scope"`
	CertificateID   string `json:"certificate_id"`
	ImmediateParent string `json:"immediate_parent"`
	NearestHuman    string `json:"nearest_human"`
	Valid           bool   `json:"valid"`
}

// issuedSeat is a seat's local reading before its leaf is verified: this
// binding's seat, its installed chain, and the chain's leaf certificate.
type issuedSeat struct {
	self   *standingIdentity
	leafID string
}

// readIssuedSeat is before_admission's local precondition, read before any
// network read: this binding's seat, pinned at the issuer's registry, with an
// installed chain whose leaf is the seat's local key in the issuer's domain,
// directly under the bound machine.
func readIssuedSeat(b seatBinding, seat seatBindingSeat) (issuedSeat, error) {
	self, err := bindingSeat(b, seat)
	if err != nil {
		return issuedSeat{}, err
	}
	if self.chain == nil {
		return issuedSeat{}, seatBindingMismatch("seat %s has not been issued: seat home %s holds no chain", seat.DIDKey, self.home.Root)
	}
	if self.record.RegistryURL != b.Issuer.RegistryURL {
		return issuedSeat{}, seatBindingMismatch("seat %s is pinned to %q, not its issuer's registry %s", seat.DIDKey, self.record.RegistryURL, b.Issuer.RegistryURL)
	}
	chain, err := awid.IDChainFromBundle(self.chain)
	if err != nil {
		return issuedSeat{}, seatBindingMismatch("seat %s's installed chain: %v", seat.DIDKey, err)
	}
	leaf := chain.Leaf()
	if leaf.ID() != seat.DIDKey || leaf.Domain() != b.Issuer.Domain {
		return issuedSeat{}, seatBindingMismatch("seat home %s's installed leaf is %s in %s, not the seat %s in %s", self.home.Root, leaf.ID(), leaf.Domain(), seat.DIDKey, b.Issuer.Domain)
	}
	if leaf.Parent().ID() != b.Issuer.ID {
		return issuedSeat{}, seatBindingMismatch("seat %s's immediate parent is %s, not the bound machine %s", seat.DIDKey, leaf.Parent().ID(), b.Issuer.ID)
	}
	leafID, err := leaf.CertificateID()
	if err != nil {
		return issuedSeat{}, seatBindingMismatch("seat %s's installed leaf: %v", seat.DIDKey, err)
	}
	return issuedSeat{self: self, leafID: leafID}, nil
}

// checkIssuedSeat verifies the seat's installed chain at its pin, checked
// against the issuer domain's _awid record, as a valid agent whose nearest
// human is the bound person.
func checkIssuedSeat(ctx context.Context, b seatBinding, seat issuedSeat, resolver awid.TXTResolver) (seatBindingSeatFacts, error) {
	self := seat.self
	status, err := pinnedStatus(ctx, resolver, b.Issuer.Domain, self.record.RegistryURL)
	if err != nil {
		return seatBindingSeatFacts{}, seatBindingUnavailable("read seat %s's status at %s: %v", self.record.DID, self.record.RegistryURL, err)
	}
	subject := awid.IDChainSubject{ID: self.id, DIDKey: self.record.DID}
	evidence := status.IDChainEvidence(ctx, self.chain, subject, b.Issuer.Domain)
	verdict := awid.VerifyIDChain(self.chain, subject, evidence, b.Issuer.Domain)
	if verdict.IdentityValid == nil {
		return seatBindingSeatFacts{}, seatBindingUnavailable("seat %s's chain could not be verified: %s", self.record.DID, verdict.Reason)
	}
	if !*verdict.IdentityValid {
		return seatBindingSeatFacts{}, seatBindingMismatch("seat %s's chain does not verify: %s", self.record.DID, verdict.Reason)
	}
	if verdict.Kind == nil || *verdict.Kind != "agent" {
		return seatBindingSeatFacts{}, seatBindingMismatch("seat %s is not an agent", self.record.DID)
	}
	if verdict.HumanID == nil || *verdict.HumanID != b.Person {
		return seatBindingSeatFacts{}, seatBindingMismatch("seat %s's nearest human is not the bound person %s", self.record.DID, b.Person)
	}
	return seatBindingSeatFacts{
		DIDKey: self.record.DID, IdentityScope: awid.IdentityModeLocal, CertificateID: seat.leafID,
		ImmediateParent: b.Issuer.ID, NearestHuman: b.Person, Valid: true,
	}, nil
}
