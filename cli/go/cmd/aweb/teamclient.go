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
// localCheck is a caller's own local check against the identity the client
// was checked for: its signing did:key and stable ID. It runs after the
// client's local checks and before any network use.
type localCheck func(signingDID, stableID string) error

func newTeamClient(ctx context.Context, home standinghome.Home, team string, checks ...localCheck) (*aweb.Client, standinghome.Service, error) {
	c, signed, err := signedTeamClient(ctx, home, team, nil, checks...)
	return c, signed.Service, err
}

// signedTeamClient is newTeamClient returning the whole locked reading it
// was built from, for a caller that also needs the home's workspace record.
// selection, when set, checks that reading first, before every other check
// and before any network use, so a caller's refusal is decided on the same
// selection the client signs with.
func signedTeamClient(ctx context.Context, home standinghome.Home, team string, selection func(standinghome.SignedService) error, checks ...localCheck) (*aweb.Client, standinghome.SignedService, error) {
	// The binding and every credential record the client uses (the
	// certificate, the signing key, the identity record, the membership's
	// team key evidence and the installed chain) are read in the home's one
	// locked reading: nothing below reads a credential record again.
	signed, err := standinghome.LoadSignedService(home, team)
	if err != nil {
		return nil, standinghome.SignedService{}, err
	}
	if selection != nil {
		if err := selection(signed); err != nil {
			return nil, standinghome.SignedService{}, err
		}
	}
	if afterBindingRead != nil {
		afterBindingRead()
	}
	service, identity, cert, signingKey := signed.Service, signed.Identity, signed.Certificate, signed.SigningKey
	membership := signed.Membership
	signingDID := awid.ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
	// Every local credential and trust-store check runs before the network:
	// the chain through the standing record reader, so a link, a special or
	// an oversized file refuses rather than reads as no chain, and the pin
	// store failing closed, as aw's does, rather than reopen first-contact
	// trust.
	chain := signed.Chain
	userHome, err := os.UserHomeDir()
	if err != nil {
		return nil, standinghome.SignedService{}, err
	}
	pinPath, err := defaultKnownAgentsPathUnder(userHome)
	if err != nil {
		return nil, standinghome.SignedService{}, err
	}
	pins, err := awid.LoadPinStore(pinPath)
	if err != nil {
		return nil, standinghome.SignedService{}, fmt.Errorf("%w; refusing to continue without the trust database", err)
	}
	for _, check := range checks {
		if err := check(signingDID, strings.TrimSpace(identity.StableID)); err != nil {
			return nil, standinghome.SignedService{}, err
		}
	}
	// The one network check before the client is returned.
	if err := recheckTeamKey(ctx, home, &membership, service.Registry, cert); err != nil {
		return nil, standinghome.SignedService{}, err
	}

	c, err := aweb.NewWithCertificate(service.Base, signingKey, cert)
	if err != nil {
		return nil, standinghome.SignedService{}, err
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
	if chain != nil {
		if err := c.SetIDChain(chain); err != nil {
			return nil, standinghome.SignedService{}, err
		}
	}

	c.SetPinStore(pins, pinPath)
	c.SetPinStorePersister(compareAndSetPinStore)

	registry, err := pinnedRegistryResolver(c, service.Registry, identity.Address)
	if err != nil {
		return nil, standinghome.SignedService{}, err
	}
	registry.TeamReadSigningKey = c.SigningKey()
	// Received addressless identities are verified at the selected team's
	// registry, which for a standing home is the same pinned registry.
	teamRegistry, err := pinnedRegistryResolver(c, service.Registry, "")
	if err != nil {
		return nil, standinghome.SignedService{}, err
	}
	c.SetResolver(&awid.ChainResolver{
		DeliveryTeamRegistry: teamRegistry,
		DIDKey:               &awid.DIDKeyResolver{},
		Registry:             registry,
		Pin:                  &awid.PinResolver{Store: pins},
		Team:                 &awid.TeamRosterResolver{Client: c.Client, TeamID: service.Team},
	})
	return c, signed, nil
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

// recheckTeamKey is the client's one network check; a variable so a test can
// count it.
var recheckTeamKey = recheckUnconfirmedTeamKey

// recheckUnconfirmedTeamKey is aw's (cli/go/cmd/aw/team_key_confirmation.go):
// a membership whose team key is not yet confirmed for this certificate's key
// is checked at the registry, here the home's pinned registry, before the
// certificate is used, and the evidence is recorded under the standing
// home's lock.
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

// afterBindingRead runs once the home's locked reading has returned; a test
// sets it to change the home there.
var afterBindingRead func()
