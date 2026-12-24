package main

import (
	"context"
	"time"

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
	// readAt is when the first of these was read.
	readAt time.Time
}

// seatEvidenceLive is how long evidence read live may decide an act that
// creates authority (docs/id-certificates.md, R-1).
const seatEvidenceLive = 30 * time.Second

// seatEvidenceNow is the clock that bounds it, moved by a test.
var seatEvidenceNow = time.Now

// statusReadAt is when status, just read, was read.
func statusReadAt(status *awid.IDChainEvidence) time.Time {
	at := seatEvidenceNow()
	if status.AgeSeconds != nil {
		at = at.Add(-time.Duration(*status.AgeSeconds * float64(time.Second)))
	}
	return at
}

// requireLiveEvidence refuses to create authority on evidence read at readAt
// once it is no longer live.
func requireLiveEvidence(readAt time.Time) error {
	if age := seatEvidenceNow().Sub(readAt); age >= seatEvidenceLive {
		return seatBindingUnavailable("the registry evidence this decision read is %d seconds old, and may decide only under %d: run it again", int(age.Seconds()), int(seatEvidenceLive.Seconds()))
	}
	return nil
}

// readSeatEvidence reads b's evidence: the identity status of chain and its
// subject, at the issuer's registry, and the status of the person's
// membership, at the team's.
func readSeatEvidence(ctx context.Context, b seatBinding, chain map[string]any, subject awid.IDChainSubject, membership boundMembership, resolver awid.TXTResolver, use seatStatusUse) (seatEvidence, error) {
	if _, err := registrysel.CheckPin(ctx, resolver, b.Team.Namespace, b.Team.RegistryURL); err != nil {
		return seatEvidence{}, seatBindingUnavailable("check team %s's registry %s: %v", b.Team.ID, b.Team.RegistryURL, err)
	}
	registry, err := registrysel.Client(resolver, b.Team.RegistryURL)
	if err != nil {
		return seatEvidence{}, seatBindingUnavailable("team %s's registry %s: %v", b.Team.ID, b.Team.RegistryURL, err)
	}
	var read seatEvidence
	read.membership, read.membershipErr = registry.GetTeamCertificateStatus(ctx, b.Team.RegistryURL, b.Team.Namespace, b.Team.Name, membership.cert.CertificateID)
	// The status read that follows may wait for the registry: the membership
	// ages meanwhile.
	read.readAt = seatEvidenceNow()
	if read.status, err = readSeatStatus(ctx, b.Issuer, chain, subject, resolver, use); err != nil {
		return seatEvidence{}, err
	}
	return read, nil
}

// readSeatStatus is the one batched identity status of chain and its subject,
// at the issuer's registry, checked against its domain's _awid record.
func readSeatStatus(ctx context.Context, issuer seatBindingIssuer, chain map[string]any, subject awid.IDChainSubject, resolver awid.TXTResolver, use seatStatusUse) (*awid.IDChainEvidence, error) {
	status, err := sharedStatus(ctx, resolver, issuer.Domain, issuer.RegistryURL, issuer.IdentityHome, use)
	if err != nil {
		return nil, seatBindingUnavailable("read identity status in %s at %s: %v", issuer.Domain, issuer.RegistryURL, err)
	}
	return status.IDChainEvidence(ctx, chain, subject, issuer.Domain), nil
}
