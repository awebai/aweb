package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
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
	service, cert, signingKey := signed.Service, signed.Certificate, signed.SigningKey
	membership := signed.Membership
	pins, pinPath, err := checkLocalTrust(signed, checks)
	if err != nil {
		return nil, standinghome.SignedService{}, err
	}
	// The one network check before the client is returned.
	if err := recheckTeamKey(ctx, home, &membership, service.Registry, cert); err != nil {
		return nil, standinghome.SignedService{}, err
	}

	c, err := aweb.NewWithCertificate(service.Base, signingKey, cert)
	if err != nil {
		return nil, standinghome.SignedService{}, err
	}
	if err := configureStandingClient(c, signed, pins, pinPath); err != nil {
		return nil, standinghome.SignedService{}, err
	}
	c.SetMemberStandingSource(ordinaryStandingSource(home, signed))
	return c, signed, nil
}

// ordinaryStandingSource is the resident's ordinary member evidence for the
// selection the request is signed with: its kept team statement, and its ID
// statement when its identity's registry is not the team's.
func ordinaryStandingSource(home standinghome.Home, signed standinghome.SignedService) *teamStandingSource {
	return selectedMemberStanding(home, signed, identityPinResolver)
}

// identityPinResolver reads the _awid record that allows the identity's pin
// before its ID statement is read; a test sets it to its own DNS.
var identityPinResolver awid.TXTResolver = &awid.NetTXTResolver{}

// pinnedRegistryResolver is aw's registry resolver for a selection
// (cli/go/cmd/aw/helpers.go newSelectionRegistryResolver), trusting only the
// home's pinned registry: no command-line or environment registry is trusted.
// An addressed identity pins its own domain to the registry; an addressless
// one pins every domain, which is right for the team's registry alone: a reader
// of mail sets its own domain too (configureSenderResolution). The pin is the only registry that stands in for a
// domain whose record names none, so the frozen registry is refused here as
// wherever it is named.
func pinnedRegistryResolver(c *aweb.Client, registryURL, address string) (*awid.RegistryResolver, error) {
	if registrysel.Frozen(registryURL) {
		return nil, &registrysel.FrozenRegistryError{Origin: registryURL}
	}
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
var recheckTeamKey = recheckStandingTeamKey

// afterBindingRead runs once the home's locked reading has returned; a test
// sets it to change the home there.
var afterBindingRead func()

// checkLocalTrust runs every local credential and trust-store check before
// the network: the pin store failing closed, as aw's does, rather than reopen
// first-contact trust, and the callers' local checks against the identity the
// reading names. The chain was read through the standing record reader in the
// reading itself.
func checkLocalTrust(signed standinghome.SignedService, checks []localCheck) (*awid.PinStore, string, error) {
	pins, pinPath, err := loadTrustPins()
	if err != nil {
		return nil, "", err
	}
	signingDID := awid.ComputeDIDKey(signed.SigningKey.Public().(ed25519.PublicKey))
	for _, check := range checks {
		if err := check(signingDID, strings.TrimSpace(signed.Identity.StableID)); err != nil {
			return nil, "", err
		}
	}
	return pins, pinPath, nil
}

// loadTrustPins is the user's trust database, failing closed, as aw's does,
// rather than reopening first-contact trust.
func loadTrustPins() (*awid.PinStore, string, error) {
	userHome, err := os.UserHomeDir()
	if err != nil {
		return nil, "", err
	}
	pinPath, err := defaultKnownAgentsPathUnder(userHome)
	if err != nil {
		return nil, "", err
	}
	pins, err := awid.LoadPinStore(pinPath)
	if err != nil {
		return nil, "", fmt.Errorf("%w; refusing to continue without the trust database", err)
	}
	return pins, pinPath, nil
}

// configureStandingClient gives a client built from the reading the
// identity's stable ID and chain, the address the team's certificate names,
// the trust pins and aw's resolvers, with every registry the home's pinned
// one. The certificate alone selects the sender's address: an identity may
// hold several, and the one its home names is not this team's
// (docs/trust-model.md).
func configureStandingClient(c *aweb.Client, signed standinghome.SignedService, pins *awid.PinStore, pinPath string) error {
	service, identity := signed.Service, signed.Identity
	global := strings.TrimSpace(identity.IdentityScope) == awid.IdentityModeGlobal
	address := strings.TrimSpace(signed.Certificate.MemberAddress)
	c.SetAddress(address)
	if global {
		c.SetE2EESenderAddress(address)
	} else {
		c.SetE2EESenderAddress("")
	}
	if stableID := strings.TrimSpace(identity.StableID); stableID != "" {
		c.SetStableID(stableID)
	}
	c.SetRequireRecipientBindingForDirectAddresses(global || strings.TrimSpace(identity.StableID) != "")
	// The chain belongs to the identity, never the team.
	if signed.Chain != nil {
		if err := c.SetIDChain(signed.Chain); err != nil {
			return err
		}
	}

	return configureSenderResolution(c, pins, pinPath, service, identity.Address)
}

// configureSenderResolution sets how c verifies the senders it presents: the
// trust pins, and aw's resolver chain with the home's pinned registries.
// Members and grant seats resolve senders the same way.
func configureSenderResolution(c *aweb.Client, pins *awid.PinStore, pinPath string, service standinghome.Service, address string) error {
	c.SetPinStore(pins, pinPath)
	c.SetPinStorePersister(compareAndSetPinStore)

	registry, err := pinnedRegistryResolver(c, service.IdentityRegistry, address)
	if err != nil {
		return err
	}
	registry.TeamReadSigningKey = c.SigningKey()
	// Either registry may be the home of an identity (awid/home_registry.go).
	if err := registry.TrustRegistryOrigin(service.Registry); err != nil {
		return err
	}
	if _, _, addressed := awconfig.CutIdentityAddress(address); !addressed {
		// Its own domain is the team's, and every other one is looked up.
		teamDomain, _, err := awid.ParseTeamID(service.Team)
		if err != nil {
			return err
		}
		if err := registry.SetAddresslessReaderRegistryURL(service.IdentityRegistry, service.Registry, teamDomain); err != nil {
			return fmt.Errorf("invalid registry URL: %w", err)
		}
	}
	// Received addressless identities are verified at the selected team's
	// registry, which for a standing home is its team pin.
	teamRegistry, err := pinnedRegistryResolver(c, service.Registry, "")
	if err != nil {
		return err
	}
	if err := teamRegistry.TrustRegistryOrigin(service.IdentityRegistry); err != nil {
		return err
	}
	// A received sender's presented ID chain names a domain whose own _awid
	// record may select another registry (aweb-adyx.43.2); that record is
	// read here, never through the team's pin.
	teamRegistry.DNSResolver = identityPinResolver
	c.SetResolver(&awid.ChainResolver{
		DeliveryTeamRegistry: teamRegistry,
		DIDKey:               &awid.DIDKeyResolver{},
		Registry:             registry,
		External:             &awid.StrictFederationExternalResolver{},
		Pin:                  &awid.PinResolver{Store: pins},
		Team:                 &awid.TeamRosterResolver{Client: c.Client, TeamID: service.Team},
	})
	return nil
}

// continuationTeamClient is the client a conversation is continued with: the
// team client, or, as aw's continuation does
// (cli/go/cmd/aw/mail_sender_selection.go:60-87), when the team certificate
// names another key than the home's because a global identity's key rotated,
// a client signed by that identity's current key alone. This grants no team
// authority: the service verifies the did:aw and the stored participant
// route again, and nothing is sent to the registry first. The fallback is
// aw's and no wider: no explicit team selection, a self-custodied global
// identity with a did:aw, the certificate's own did:aw, and the identity's
// current key the home's signing key. Otherwise the certificate is refused
// with aw's recovery.
func continuationTeamClient(ctx context.Context, home standinghome.Home, team string, checks ...localCheck) (*aweb.Client, standinghome.Service, error) {
	c, service, err := newTeamClient(ctx, home, team, checks...)
	var mismatch *awid.TeamCertificateKeyMismatchError
	if !errors.As(err, &mismatch) {
		return c, service, err
	}
	recovery := fmt.Errorf("%w; ask the team controller to reissue a certificate for the current signing key", err)
	if strings.TrimSpace(team) != "" {
		return nil, standinghome.Service{}, recovery
	}
	signed, err := standinghome.LoadSignedService(home, team)
	if !errors.As(err, &mismatch) {
		if err == nil {
			err = errors.New("the certificate was reissued while it was read; run the command again")
		}
		return nil, standinghome.Service{}, err
	}
	identity := signed.Identity
	stableID := strings.TrimSpace(identity.StableID)
	if strings.TrimSpace(identity.IdentityScope) != awid.IdentityModeGlobal || strings.TrimSpace(identity.Custody) != awid.CustodySelf ||
		!strings.HasPrefix(stableID, "did:aw:") || stableID != mismatch.MemberDIDAW || strings.TrimSpace(identity.DID) != mismatch.SigningDIDKey {
		return nil, standinghome.Service{}, recovery
	}
	pins, pinPath, err := checkLocalTrust(signed, checks)
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	raw, err := awid.NewWithIdentity(signed.Service.Base, signed.SigningKey, mismatch.SigningDIDKey)
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	c = &aweb.Client{Client: raw}
	if err := configureStandingClient(c, signed, pins, pinPath); err != nil {
		return nil, standinghome.Service{}, err
	}
	if c.StableID() != stableID || c.DID() != mismatch.SigningDIDKey {
		return nil, standinghome.Service{}, recovery
	}
	return c, signed.Service, nil
}
