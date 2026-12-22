package main

import (
	"context"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// seatBindingRequester is a helper's binding's requested_by: the seat of
// the agent whose session started it. DIDKey is "" only in a resolve's
// candidate, where it may be null.
type seatBindingRequester struct{ IdentityHome, DIDKey string }

// checkSeatStarter holds a helper's binding to the agent that asked for it
// (product spec sections 13 and 14; Protocol's ruling on adyx.25.7): a seat
// of the bound machine, issued by its key, whose chain verifies current with
// the bound person as its nearest human, and a current member of the bound
// team. It is the helper's attribution, not its authority: the machine signs
// the helper's seat. A binding no agent asked for has nothing to check. Its
// key is the starter home's when the binding names none yet: a resolve's
// candidate, whose machine key must then be filled in.
func checkSeatStarter(ctx context.Context, b seatBinding, resolver awid.TXTResolver) (string, error) {
	if b.RequestedBy == nil {
		return "", nil
	}
	r := *b.RequestedBy
	home, err := standinghome.Resolve("", &r.IdentityHome)
	if err != nil || home.State != standinghome.StateStanding {
		return "", seatBindingMismatch("the starting agent's seat %s is not a standing identity home", r.IdentityHome)
	}
	self, err := loadStandingIdentity(home, nil)
	if err != nil {
		return "", seatBindingMismatch("the starting agent's seat %s does not hold a readable identity and key: %v", r.IdentityHome, err)
	}
	if self.record.IdentityScope != awid.IdentityModeLocal || self.chain == nil || (r.DIDKey != "" && self.record.DID != r.DIDKey) {
		return "", seatBindingMismatch("the starting agent's seat %s is not the issued local seat %s", r.IdentityHome, r.DIDKey)
	}
	starter := seatBindingSeat{DIDKey: self.record.DID}
	if self.record.RegistryURL != b.Issuer.RegistryURL {
		return "", seatBindingMismatch("the starting agent's seat %s is pinned to %q, not the machine's registry %s", starter.DIDKey, self.record.RegistryURL, b.Issuer.RegistryURL)
	}
	chain, err := readSeatChain(b, starter, self.chain)
	if err != nil {
		return "", err
	}
	if err := chain.checkMachine(b, starter); err != nil {
		return "", err
	}
	status, err := readSeatStatus(ctx, b.Issuer, chain.bundle, starter.subject(), resolver)
	if err != nil {
		return "", err
	}
	if _, err := chain.check(b, starter, status); err != nil {
		return "", err
	}
	signed, err := standinghome.LoadSignedService(home, b.Team.ID)
	if err != nil || signed.Certificate == nil || signed.Certificate.Team != b.Team.ID || signed.Certificate.MemberDIDKey != starter.DIDKey {
		return "", seatBindingMismatch("the starting agent %s holds no membership of %s", starter.DIDKey, b.Team.ID)
	}
	registry, err := registrysel.Client(resolver, b.Team.RegistryURL)
	if err != nil {
		return "", seatBindingUnavailable("team %s's registry %s: %v", b.Team.ID, b.Team.RegistryURL, err)
	}
	current, readErr := registry.GetTeamCertificateStatus(ctx, b.Team.RegistryURL, b.Team.Namespace, b.Team.Name, signed.Certificate.CertificateID)
	if err := awid.CheckTeamCertificateStatus(awid.CurrentTeamCertificateCheck{RegistryURL: b.Team.RegistryURL, Certificate: signed.Certificate}, current, readErr); err != nil {
		return "", membershipRefusal(err)
	}
	return starter.DIDKey, nil
}
