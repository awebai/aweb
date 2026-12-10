package main

import (
	"context"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// seatEvidence is what the registry says of a binding: all its checks read,
// gathered in one place. The checks are functions over it and cannot fetch
// (docs/id-certificates.md, R-1).
type seatEvidence struct {
	// status is the one batched identity status: the person's and the
	// machine's, by which the seat's chain verifies too.
	status *awid.IDChainEvidence
	// membership is the registry's status of the person's certificate, or
	// membershipErr why it was not read.
	membership    *awid.TeamCertificateStatus
	membershipErr error
}

// readSeatEvidence reads b's evidence: the identity status of chain and its
// subject, at the issuer's registry, and the status of the person's
// membership, at the team's.
func readSeatEvidence(ctx context.Context, b seatBinding, chain map[string]any, subject awid.IDChainSubject, membership boundMembership, resolver awid.TXTResolver) (seatEvidence, error) {
	status, err := readSeatStatus(ctx, b.Issuer, chain, subject, resolver)
	if err != nil {
		return seatEvidence{}, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, b.Team.Namespace, b.Team.RegistryURL); err != nil {
		return seatEvidence{}, seatBindingUnavailable("check team %s's registry %s: %v", b.Team.ID, b.Team.RegistryURL, err)
	}
	registry, err := registrysel.Client(resolver, b.Team.RegistryURL)
	if err != nil {
		return seatEvidence{}, seatBindingUnavailable("team %s's registry %s: %v", b.Team.ID, b.Team.RegistryURL, err)
	}
	read := seatEvidence{status: status}
	read.membership, read.membershipErr = registry.GetTeamCertificateStatus(ctx, b.Team.RegistryURL, b.Team.Namespace, b.Team.Name, membership.cert.CertificateID)
	return read, nil
}

// readSeatStatus is the one batched identity status of chain and its subject,
// at the issuer's registry, checked against its domain's _awid record.
func readSeatStatus(ctx context.Context, issuer seatBindingIssuer, chain map[string]any, subject awid.IDChainSubject, resolver awid.TXTResolver) (*awid.IDChainEvidence, error) {
	status, err := pinnedStatus(ctx, resolver, issuer.Domain, issuer.RegistryURL)
	if err != nil {
		return nil, seatBindingUnavailable("read identity status in %s at %s: %v", issuer.Domain, issuer.RegistryURL, err)
	}
	return status.IDChainEvidence(ctx, chain, subject, issuer.Domain), nil
}
