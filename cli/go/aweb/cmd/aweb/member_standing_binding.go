package main

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// selectedMemberStanding binds the ordinary member statements to the
// credential and service lookup that the caller already verified.
func selectedMemberStanding(home standinghome.Home, signed standinghome.SignedService, resolver awid.TXTResolver) *teamStandingSource {
	identity := newKeptIDStatementSource(home, signed, resolver)
	return &teamStandingSource{home: home, signed: signed, cached: signed.Membership.Standing, identity: identity}
}

// recheckStandingTeamKey is aw's (cli/go/cmd/aw/team_key_confirmation.go):
// a membership whose team key is not yet confirmed for this certificate's key
// is checked at the registry, here the home's pinned registry, before the
// certificate is used, and the evidence is recorded under the standing
// home's lock.
func recheckStandingTeamKey(ctx context.Context, home standinghome.Home, membership *awconfig.TeamMembership, registryURL string, cert *awid.TeamCertificate) error {
	if membership.TeamKey == nil {
		return nil
	}
	if membership.TeamKey.State == awid.TeamKeyConfirmed && membership.TeamKey.DIDKey == cert.TeamDIDKey {
		return nil
	}
	registry := awid.NewAWIDRegistryClient(nil, nil)
	if err := registry.Resolver.TrustRegistryOrigin(registryURL); err != nil {
		return err
	}
	observation, err := registry.CheckTeamCertificateCurrentKey(ctx, awid.CurrentTeamCertificateCheck{
		RegistryURL: registryURL, Certificate: cert,
	})
	if err != nil {
		return err
	}
	if observation.Evidence.State == awid.TeamKeyUnconfirmed && membership.TeamKey.DIDKey == cert.TeamDIDKey {
		return nil
	}
	// teams.yaml is written, so under the standing home's lock, which every
	// writer of the home holds exclusively (docs/design/aweb-cli.md §3.1);
	// aw's update rechecks the membership and certificate under it.
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home.Root, standinghome.MarkerFile))
	if err != nil {
		return fmt.Errorf("lock %s: %w", filepath.ToSlash(home.Root), err)
	}
	defer lock.Close()
	return awconfig.RecordTeamKeyEvidence(awconfig.TeamKeyEvidenceUpdate{
		IdentityHome: home.Root, TeamID: cert.Team, CertificateID: cert.CertificateID,
		Evidence: observation.Evidence,
	})
}
