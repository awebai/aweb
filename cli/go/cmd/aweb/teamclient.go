package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	aweb "github.com/awebai/aw"
	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
)

// newTeamClient is aw's team-certificate client for a standing home
// (cli/go/cmd/aw/client_selection.go:74-110 buildSelectedCertificateClient,
// helpers.go:736-763 resolveCertificateClient and
// configureResolvedClientWithRoster, team_key_confirmation.go
// recheckUnconfirmedTeamKey). Every standing command that signs a team
// request builds its client here. What differs from aw is where the request
// goes: the base and the registry are the home's checked binding
// (standinghome.LoadService), never a configured or inherited service or
// registry, and the trust pins are aweb's own store. aw's answering-mount
// hint needs a configured server name, which a standing home does not have,
// and aw itself skips it then.
func newTeamClient(ctx context.Context, home standinghome.Home, team string) (*aweb.Client, standinghome.Service, error) {
	service, err := standinghome.LoadService(home, team)
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	teams, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		return nil, standinghome.Service{}, fmt.Errorf("read the teams of %s: %w", filepath.ToSlash(home.Root), err)
	}
	membership := teams.Membership(service.Team)
	if membership == nil {
		return nil, standinghome.Service{}, fmt.Errorf("%s is not a member of team %q", filepath.ToSlash(home.Root), service.Team)
	}
	certPath, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: home.Root}, membership.CertPath)
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	cert, err := awid.LoadTeamCertificate(certPath)
	if err != nil {
		return nil, standinghome.Service{}, fmt.Errorf("load the team certificate for %s: %w", service.Team, err)
	}
	if cert.Team != service.Team {
		return nil, standinghome.Service{}, fmt.Errorf("the certificate recorded for team %s is for team %s", service.Team, cert.Team)
	}
	signingKey, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return nil, standinghome.Service{}, fmt.Errorf("team certificate found but signing key missing: %w", err)
	}
	if member := awid.ComputeDIDKey(signingKey.Public().(ed25519.PublicKey)); member != cert.MemberDIDKey {
		return nil, standinghome.Service{}, fmt.Errorf("the certificate recorded for team %s is for another key than this home's", service.Team)
	}
	if err := recheckUnconfirmedTeamKey(ctx, home, membership, service.Registry, cert); err != nil {
		return nil, standinghome.Service{}, err
	}

	c, err := aweb.NewWithCertificate(service.Base, signingKey, cert)
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return nil, standinghome.Service{}, fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(home.Root), err)
	}
	global := strings.TrimSpace(identity.IdentityScope) == awid.IdentityModeGlobal
	c.SetAddress(strings.TrimSpace(identity.Address))
	if global {
		c.SetE2EESenderAddress(strings.TrimSpace(identity.Address))
	} else {
		c.SetE2EESenderAddress("")
	}
	if stableID := strings.TrimSpace(identity.StableID); stableID != "" {
		c.SetStableID(stableID)
	}
	c.SetRequireRecipientBindingForDirectAddresses(global || strings.TrimSpace(identity.StableID) != "")
	// The chain belongs to the identity, never the team.
	installed, err := awconfig.LoadInstalledIDChain(home.Root)
	if err != nil {
		return nil, standinghome.Service{}, fmt.Errorf("load ID chain %s: %w", filepath.Join(home.Root, "id-chain.json"), err)
	}
	if installed != nil {
		if err := c.SetIDChain(installed.Bundle); err != nil {
			return nil, standinghome.Service{}, err
		}
	}

	userHome, err := os.UserHomeDir()
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	pinPath, err := defaultKnownAgentsPathUnder(userHome)
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	// Fail closed, as aw does: anything but an absent store aborts, rather
	// than reopen first-contact trust.
	pins, err := awid.LoadPinStore(pinPath)
	if err != nil {
		return nil, standinghome.Service{}, fmt.Errorf("%w; refusing to continue without the trust database", err)
	}
	c.SetPinStore(pins, pinPath)
	c.SetPinStorePersister(compareAndSetPinStore)

	registry, err := pinnedRegistryResolver(c, service.Registry, identity.Address)
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	registry.TeamReadSigningKey = c.SigningKey()
	// Received addressless identities are verified at the selected team's
	// registry, which for a standing home is the same pinned registry.
	teamRegistry, err := pinnedRegistryResolver(c, service.Registry, "")
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	c.SetResolver(&awid.ChainResolver{
		DeliveryTeamRegistry: teamRegistry,
		DIDKey:               &awid.DIDKeyResolver{},
		Registry:             registry,
		Pin:                  &awid.PinResolver{Store: pins},
		Team:                 &awid.TeamRosterResolver{Client: c.Client, TeamID: service.Team},
	})
	return c, service, nil
}

// pinnedRegistryResolver is aw's registry resolver for a selection
// (cli/go/cmd/aw/helpers.go newSelectionRegistryResolver), trusting only the
// home's pinned registry: no command-line or environment registry is trusted.
// An addressed identity pins its own domain to the registry; an addressless
// one keeps aw's hard pin.
func pinnedRegistryResolver(c *aweb.Client, registryURL, address string) (*awid.RegistryResolver, error) {
	resolver := awid.NewRegistryResolver(c.Client.HTTPClient(), nil)
	if err := resolver.TrustRegistryOrigin(registryURL); err != nil {
		return nil, err
	}
	var err error
	if domain, _, ok := awconfig.CutIdentityAddress(address); ok {
		err = resolver.SetIdentityRegistryURL(registryURL, domain)
	} else {
		err = resolver.SetFallbackRegistryURL(registryURL)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid registry URL: %w", err)
	}
	return resolver, nil
}

// recheckUnconfirmedTeamKey is aw's (cli/go/cmd/aw/team_key_confirmation.go):
// a membership whose team key is not yet confirmed for this certificate's key
// is checked at the registry, here the home's pinned registry, before the
// certificate is used, and the evidence is recorded.
func recheckUnconfirmedTeamKey(ctx context.Context, home standinghome.Home, membership *awconfig.TeamMembership, registryURL string, cert *awid.TeamCertificate) error {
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
	return awconfig.RecordTeamKeyEvidence(awconfig.TeamKeyEvidenceUpdate{
		IdentityHome: home.Root, TeamID: cert.Team, CertificateID: cert.CertificateID,
		Evidence: observation.Evidence,
	})
}
