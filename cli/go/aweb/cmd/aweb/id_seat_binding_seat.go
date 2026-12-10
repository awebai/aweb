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
// binding's seat and its installed chain, read as the seat's chain.
type issuedSeat struct {
	self *standingIdentity
	seatChain
}

// seatChain is a seat's ID chain, read against its binding before any
// network read: its leaf is the seat's local key in the issuer's domain,
// directly under the bound machine, issued by the bound machine key when the
// binding names one. Its bundle is public: the seat's home holds it, and a
// seat hands it off with an admission it does not make itself.
type seatChain struct {
	bundle map[string]any
	leafID string
	// issuer is the certificate above the leaf, when the chain holds one.
	issuer awid.IDCertificateView
}

// readSeatChain reads bundle as seat's chain under b.
func readSeatChain(b seatBinding, seat seatBindingSeat, bundle map[string]any) (seatChain, error) {
	chain, err := awid.IDChainFromBundle(bundle)
	if err != nil {
		return seatChain{}, seatBindingMismatch("seat %s's chain: %v", seat.DIDKey, err)
	}
	leaf := chain.Leaf()
	if leaf.ID() != seat.DIDKey || leaf.Domain() != b.Issuer.Domain {
		return seatChain{}, seatBindingMismatch("seat %s's chain has the leaf %s in %s, not the seat in %s", seat.DIDKey, leaf.ID(), leaf.Domain(), b.Issuer.Domain)
	}
	if leaf.Parent().ID() != b.Issuer.ID {
		return seatChain{}, seatBindingMismatch("seat %s's immediate parent is %s, not the bound machine %s", seat.DIDKey, leaf.Parent().ID(), b.Issuer.ID)
	}
	if b.Issuer.DIDKey != "" && leaf.IssuerKey() != b.Issuer.DIDKey {
		return seatChain{}, seatBindingMismatch("seat %s was issued by the key %s, not the bound machine key %s", seat.DIDKey, leaf.IssuerKey(), b.Issuer.DIDKey)
	}
	leafID, err := leaf.CertificateID()
	if err != nil {
		return seatChain{}, seatBindingMismatch("seat %s's leaf: %v", seat.DIDKey, err)
	}
	read := seatChain{bundle: bundle, leafID: leafID}
	if certificates := chain.Certificates(); len(certificates) > 1 {
		read.issuer = certificates[len(certificates)-2]
	}
	return read, nil
}

// checkMachine is checkSeatBindingMachine's rule read from the chain alone,
// for an admitter that cannot read the machine's home: the seat's issuer is
// the bound machine, an agent directly under the bound person.
func (c seatChain) checkMachine(b seatBinding, seat seatBindingSeat) error {
	if c.issuer.ID() != b.Issuer.ID || c.issuer.Kind() != awid.IDCertificateKindAgent || c.issuer.Parent().ID() != b.Person {
		return seatBindingMismatch("seat %s's issuer %s is not an agent directly under the bound person %s", seat.DIDKey, b.Issuer.ID, b.Person)
	}
	return nil
}

// readIssuedSeat is before_admission's local precondition, read before any
// network read: this binding's seat, pinned at the issuer's registry, with an
// installed chain that reads as the seat's chain.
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
	chain, err := readSeatChain(b, seat, self.chain)
	if err != nil {
		return issuedSeat{}, err
	}
	return issuedSeat{self: self, seatChain: chain}, nil
}

// checkIssuedSeat verifies the seat's installed chain.
func checkIssuedSeat(ctx context.Context, b seatBinding, seat issuedSeat, resolver awid.TXTResolver) (seatBindingSeatFacts, error) {
	return seat.check(ctx, b, seatBindingSeat{DIDKey: seat.self.record.DID}, resolver)
}

// check verifies c at the issuer's registry, checked against the issuer
// domain's _awid record: every link current, and the seat a valid agent
// whose nearest human is the bound person. It is the one verifier of a
// seat's chain, whether read from the seat's home or handed off.
func (c seatChain) check(ctx context.Context, b seatBinding, seat seatBindingSeat, resolver awid.TXTResolver) (seatBindingSeatFacts, error) {
	status, err := pinnedStatus(ctx, resolver, b.Issuer.Domain, b.Issuer.RegistryURL)
	if err != nil {
		return seatBindingSeatFacts{}, seatBindingUnavailable("read seat %s's status at %s: %v", seat.DIDKey, b.Issuer.RegistryURL, err)
	}
	subject := awid.IDChainSubject{ID: seat.DIDKey, DIDKey: seat.DIDKey}
	evidence := status.IDChainEvidence(ctx, c.bundle, subject, b.Issuer.Domain)
	verdict := awid.VerifyIDChain(c.bundle, subject, evidence, b.Issuer.Domain)
	if verdict.IdentityValid == nil {
		return seatBindingSeatFacts{}, seatBindingUnavailable("seat %s's chain could not be verified: %s", seat.DIDKey, verdict.Reason)
	}
	if !*verdict.IdentityValid {
		return seatBindingSeatFacts{}, seatBindingMismatch("seat %s's chain does not verify: %s", seat.DIDKey, verdict.Reason)
	}
	if verdict.Kind == nil || *verdict.Kind != "agent" {
		return seatBindingSeatFacts{}, seatBindingMismatch("seat %s is not an agent", seat.DIDKey)
	}
	if verdict.HumanID == nil || *verdict.HumanID != b.Person {
		return seatBindingSeatFacts{}, seatBindingMismatch("seat %s's nearest human is not the bound person %s", seat.DIDKey, b.Person)
	}
	return seatBindingSeatFacts{
		DIDKey: seat.DIDKey, IdentityScope: awid.IdentityModeLocal, CertificateID: c.leafID,
		ImmediateParent: b.Issuer.ID, NearestHuman: b.Person, Valid: true,
	}, nil
}
