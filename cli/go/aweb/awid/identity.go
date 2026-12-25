package awid

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ResolvedIdentity holds resolved identity information for an identity reference.
type ResolvedIdentity struct {
	DID            string
	StableID       string
	Address        string // address when known; may be empty for addressless references
	ControllerDID  string
	Handle         string
	PublicKey      ed25519.PublicKey
	EncryptionKey  *EncryptionKeyAssertion
	RegistryURL    string
	DeliveryOrigin string
	Custody        string // "self" or "custodial"
	IdentityScope  string // "local" or "global"
	ResolvedAt     time.Time
	ResolvedVia    string // "did:key", "registry", "pin", ResolvedViaPinAfterRegistryMiss
	// addressGone is, with ResolvedViaPinAfterRegistryMiss, the registry's
	// answer, when it was one (addressGoneError).
	addressGone *addressGoneError
}

// ResolvedViaPinAfterRegistryMiss marks an identity answered from a pin
// because the registry answered that the address does not exist.
const ResolvedViaPinAfterRegistryMiss = "pin_after_registry_miss"

// IdentityResolver resolves an identifier to a ResolvedIdentity.
type IdentityResolver interface {
	Resolve(ctx context.Context, identifier string) (*ResolvedIdentity, error)
}

// FreshIdentityResolver bypasses resolver and HTTP caches for an authoritative
// continuity check after a non-registry sender mismatch.
type FreshIdentityResolver interface {
	ResolveFresh(ctx context.Context, identifier string) (*ResolvedIdentity, error)
}

type StableIdentityVerifier interface {
	VerifyStableIdentity(ctx context.Context, address, stableID string) *StableIdentityVerification
}

type CurrentStableIdentityVerifier interface {
	VerifyStableIdentityCurrent(ctx context.Context, address, stableID, expectedCurrentDIDKey string) *StableIdentityVerification
}

// CheckpointedStableIdentityVerifier verifies a stable identity against the
// caller's anti-rollback checkpoint for whichever registry answers.
type CheckpointedStableIdentityVerifier interface {
	VerifyStableIdentityCheckpointed(ctx context.Context, address, stableID, expectedCurrentDIDKey string, checkpoint func(registryURL string) *VerifiedLogHead) *StableIdentityVerification
}

// HandleFromAddress extracts the handle/name portion from a public address.
func HandleFromAddress(address string) string {
	address = strings.TrimSpace(address)
	if address == "" || strings.HasPrefix(address, "did:") {
		return ""
	}
	if idx := strings.LastIndexByte(address, '/'); idx >= 0 && idx+1 < len(address) {
		return strings.TrimSpace(address[idx+1:])
	}
	if idx := strings.LastIndexByte(address, '~'); idx >= 0 && idx+1 < len(address) {
		return strings.TrimSpace(address[idx+1:])
	}
	return address
}

// DIDKeyResolver extracts the public key from a did:key string.
// No network call required.
type DIDKeyResolver struct{}

func (r *DIDKeyResolver) Resolve(_ context.Context, identifier string) (*ResolvedIdentity, error) {
	pub, err := ExtractPublicKey(identifier)
	if err != nil {
		return nil, fmt.Errorf("DIDKeyResolver: %w", err)
	}
	return &ResolvedIdentity{
		DID:         identifier,
		PublicKey:   pub,
		ResolvedAt:  time.Now().UTC(),
		ResolvedVia: "did:key",
	}, nil
}

// PinResolver looks up identity from the local TOFU pin store.
type PinResolver struct {
	Store *PinStore
}

func (r *PinResolver) Resolve(_ context.Context, identifier string) (*ResolvedIdentity, error) {
	if r == nil || r.Store == nil {
		return nil, fmt.Errorf("PinResolver: no pin store")
	}
	// Try direct DID lookup.
	if pin, ok := r.Store.Pins[identifier]; ok {
		return resolvedIdentityFromPin(identifier, pin), nil
	}
	// Try reverse lookup by address.
	if did, ok := r.Store.Addresses[identifier]; ok {
		pin, exists := r.Store.Pins[did]
		if !exists {
			return nil, fmt.Errorf("PinResolver: address %q maps to DID %q not in pins", identifier, did)
		}
		return resolvedIdentityFromPin(did, pin), nil
	}
	return nil, fmt.Errorf("PinResolver: no pin for %q", identifier)
}

func resolvedIdentityFromPin(pinKey string, pin *Pin) *ResolvedIdentity {
	stableID := strings.TrimSpace(pin.StableID)
	did := strings.TrimSpace(pinKey)
	if strings.HasPrefix(did, "did:aw:") {
		stableID = did
		if key := strings.TrimSpace(pin.DIDKey); key != "" {
			did = key
		}
	}
	return &ResolvedIdentity{
		DID:         did,
		StableID:    stableID,
		Address:     pin.Address,
		Handle:      pin.Handle,
		RegistryURL: pin.Server,
		ResolvedAt:  time.Now().UTC(),
		ResolvedVia: "pin",
	}
}

// CrossRegistryNotFoundError reports that an outbound recipient address could
// not be verified at its independently selected registry.
// NotFound is true only when that registry confirms the address is absent.
type CrossRegistryNotFoundError struct {
	Address    string
	Registries []string
	NotFound   bool
	Err        error
}

func (e *CrossRegistryNotFoundError) Error() string {
	if e == nil {
		return ""
	}
	asked := "none"
	if len(e.Registries) > 0 {
		asked = strings.Join(e.Registries, ", ")
	}
	if e.NotFound {
		if e.Err != nil {
			return fmt.Sprintf("no registry holds address %q (asked: %s): %v", e.Address, asked, e.Err)
		}
		return fmt.Sprintf("no registry holds address %q (asked: %s)", e.Address, asked)
	}
	if e.Err != nil {
		return fmt.Sprintf("external registry lookup for %q could not be checked (asked: %s): %v", e.Address, asked, e.Err)
	}
	return fmt.Sprintf("external registry lookup for %q could not be checked (asked: %s)", e.Address, asked)
}

func (e *CrossRegistryNotFoundError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// RecipientIdentityResolver is optionally implemented by resolvers that support
// cross-registry lookup when binding an outbound recipient before signing.
// Inbound sender verification never calls ResolveRecipient.
type RecipientIdentityResolver interface {
	ResolveRecipient(ctx context.Context, identifier string) (*ResolvedIdentity, error)
}

// ChainResolver dispatches resolution by identifier format.
type ChainResolver struct {
	// DeliveryTeamRegistry is configured from team membership, never the sender.
	DeliveryTeamRegistry *RegistryResolver
	DIDKey               *DIDKeyResolver
	Registry             *RegistryResolver
	// External independently discovers and verifies the authority for outbound
	// recipient addresses. Inbound verification uses Resolve instead.
	External *StrictFederationExternalResolver
	Pin      *PinResolver
	Team     *TeamRosterResolver
}

// Resolve answers identifier. AWID answers an address first. An address in
// the selected team's own namespace that AWID does not know names a local
// member of that team, which the authenticated team roster answers, as it
// answers that member's alias.
func (r *ChainResolver) Resolve(ctx context.Context, identifier string) (*ResolvedIdentity, error) {
	identity, err := r.resolveIdentifier(ctx, identifier)
	if err == nil || r.Team == nil {
		return identity, err
	}
	if statusCode, ok := HTTPStatusCode(err); !ok || statusCode != http.StatusNotFound {
		return nil, err
	}
	_, _, qualifiedTeamMember := splitTeamMemberReference(identifier)
	if _, _, ownNamespace := r.Team.reference(identifier); qualifiedTeamMember || !ownNamespace {
		return nil, err
	}
	member, rosterErr := r.Team.resolve(ctx, identifier, false)
	if rosterErr != nil {
		return nil, err
	}
	return r.withAddressCustody(ctx, member, false)
}

// errAddressOfAnother is a registry's answer that an address names another ID
// than the one asked about.
var errAddressOfAnother = errors.New("address did:aw mismatch")

// withAddressCustody gives a team member the roster answered who holds their
// key. The roster carries no custody, so a member with a registered address
// is read at the registry, as an address is: a teammate reached by name
// reads verified_custodial when their key is held, exactly as when reached by
// address (docs/trust-model.md, "Hosted authority and custodial identity").
// A member with no stable ID, or whose address the registry does not hold
// (404), has no custody statement and holds their own key: a held person
// always has a registered address. Any other failure of the read refuses.
func (r *ChainResolver) withAddressCustody(ctx context.Context, member *ResolvedIdentity, forceRefresh bool) (*ResolvedIdentity, error) {
	if r.Registry == nil || member.StableID == "" {
		return member, nil
	}
	if _, _, teamMember := splitTeamMemberReference(member.Address); teamMember {
		return member, nil
	}
	domain, name, ok := splitRegistryAddress(member.Address)
	if !ok {
		return member, nil
	}
	address, err := r.Registry.resolveAddressForRead(ctx, domain, name, forceRefresh)
	if code, ok := HTTPStatusCode(err); ok && code == http.StatusNotFound {
		return member, nil
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(address.response.DIDAW) != member.StableID {
		return nil, fmt.Errorf("ChainResolver: team member %w: %s", errAddressOfAnother, member.Address)
	}
	custody, err := addressIdentityCustody(address.response)
	if err != nil {
		return nil, fmt.Errorf("ChainResolver: %w", err)
	}
	member.Custody = custody
	return member, nil
}

func (r *ChainResolver) resolveIdentifier(ctx context.Context, identifier string) (*ResolvedIdentity, error) {
	if _, _, ok := splitTeamMemberReference(identifier); ok && r.Team != nil {
		member, err := r.Team.Resolve(ctx, identifier)
		if err != nil {
			return nil, err
		}
		return r.withAddressCustody(ctx, member, false)
	}
	if strings.HasPrefix(identifier, didKeyPrefix) {
		identity, err := r.DIDKey.Resolve(ctx, identifier)
		if err != nil {
			return nil, err
		}
		// Supplement with pin metadata if available.
		if r.Pin != nil {
			if pinIdentity, pinErr := r.Pin.Resolve(ctx, identifier); pinErr == nil {
				identity.Address = pinIdentity.Address
				identity.Handle = pinIdentity.Handle
				identity.RegistryURL = pinIdentity.RegistryURL
			}
		}
		return identity, nil
	}

	if strings.Contains(identifier, "/") {
		if r.Registry != nil {
			identity, err := r.Registry.Resolve(ctx, identifier)
			if err == nil {
				return identity, nil
			}
			if r.Pin != nil && registryMissAllowsPinFallback(err) {
				if pinIdentity, pinErr := r.Pin.Resolve(ctx, identifier); pinErr == nil {
					// The registry no longer has the address: the answer is the
					// pin's, and says so (docs/trust-model.md).
					pinIdentity.ResolvedVia = ResolvedViaPinAfterRegistryMiss
					errors.As(err, &pinIdentity.addressGone)
					return pinIdentity, nil
				}
			}
			return nil, err
		}
		if r.Pin != nil {
			return r.Pin.Resolve(ctx, identifier)
		}
		return nil, fmt.Errorf("ChainResolver: no registry resolver for address %q", identifier)
	}

	if r.Registry == nil {
		return nil, fmt.Errorf("ChainResolver: no registry resolver for address %q", identifier)
	}
	identity, err := r.Registry.Resolve(ctx, identifier)
	if err != nil {
		return nil, err
	}
	if identity.DID != "" {
		pub, err := ExtractPublicKey(identity.DID)
		if err != nil {
			return nil, fmt.Errorf("ChainResolver: registry-reported DID invalid: %w", err)
		}
		identity.PublicKey = pub
	}
	return identity, nil
}

// ResolveRecipient binds an outbound address using the configured own-domain
// pin or its foreign authority, with a configured fallback on DNS absence
// or availability failures. All three cases require fresh evidence.
func (r *ChainResolver) ResolveRecipient(ctx context.Context, identifier string) (*ResolvedIdentity, error) {
	_, _, teamMember := splitTeamMemberReference(identifier)
	if r.External == nil || teamMember || !strings.Contains(identifier, "/") {
		return r.Resolve(ctx, identifier)
	}

	// No checkpoint is carried across sends. The receiving service independently
	// checks the binding when admitting the message.
	evidence, origin, err := r.External.fetchEvidenceWithOrigin(ctx, identifier, 1, nil, "recipient_identity_not_found", true, r.Registry)
	if err == nil {
		pub, keyErr := ExtractPublicKey(evidence.CurrentDIDKey)
		if keyErr != nil {
			return nil, fmt.Errorf("invalid did:key from %s: %w", origin, keyErr)
		}
		return &ResolvedIdentity{
			DID:            evidence.CurrentDIDKey,
			StableID:       evidence.DIDAW,
			Address:        evidence.CanonicalAddress,
			PublicKey:      pub,
			RegistryURL:    evidence.RegistryOrigin,
			DeliveryOrigin: evidence.DeliveryOrigin,
			Custody:        CustodySelf,
			IdentityScope:  IdentityModeGlobal,
			ResolvedVia:    "external-registry",
		}, nil
	}
	failure := &CrossRegistryNotFoundError{
		Address: identifier, NotFound: IsFederationReason(err, "recipient_identity_not_found"), Err: err,
	}
	if origin != "" {
		failure.Registries = []string{origin}
	}
	if failure.NotFound && r.Team != nil {
		if _, _, ownNamespace := r.Team.reference(identifier); ownNamespace {
			member, rosterErr := r.Team.ResolveFresh(ctx, identifier)
			if rosterErr == nil && member.IdentityScope == IdentityModeLocal && member.StableID == "" {
				return member, nil
			}
		}
	}
	return nil, failure
}

func (r *ChainResolver) ResolveFresh(ctx context.Context, identifier string) (*ResolvedIdentity, error) {
	if r.Team != nil {
		if _, _, ok := r.Team.reference(identifier); ok {
			identity, err := r.Team.ResolveFresh(ctx, identifier)
			if err == nil {
				return r.withAddressCustody(ctx, identity, true)
			}
			_, _, qualifiedTeamMember := splitTeamMemberReference(identifier)
			_, _, projectedAddress := splitRegistryAddress(identifier)
			statusCode, hasStatus := HTTPStatusCode(err)
			if !qualifiedTeamMember && projectedAddress && hasStatus && statusCode == http.StatusNotFound && r.Registry != nil {
				return r.Registry.ResolveFresh(ctx, identifier)
			}
			return nil, err
		}
	}
	return r.Resolve(ctx, identifier)
}

func registryMissAllowsPinFallback(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

func (r *ChainResolver) VerifyStableIdentity(ctx context.Context, address, stableID string) *StableIdentityVerification {
	return r.VerifyStableIdentityCurrent(ctx, address, stableID, "")
}

func (r *ChainResolver) VerifyStableIdentityCurrent(ctx context.Context, address, stableID, expectedCurrentDIDKey string) *StableIdentityVerification {
	if r.Registry == nil || !strings.Contains(strings.TrimSpace(address), "/") {
		return &StableIdentityVerification{Outcome: StableIdentityDegraded}
	}
	return r.Registry.VerifyStableIdentityCurrent(ctx, address, stableID, expectedCurrentDIDKey)
}

func (r *ChainResolver) VerifyStableIdentityCheckpointed(ctx context.Context, address, stableID, expectedCurrentDIDKey string, checkpoint func(registryURL string) *VerifiedLogHead) *StableIdentityVerification {
	if r.Registry == nil || !strings.Contains(strings.TrimSpace(address), "/") {
		return &StableIdentityVerification{Outcome: StableIdentityDegraded}
	}
	return r.Registry.VerifyStableIdentityCheckpointed(ctx, address, stableID, expectedCurrentDIDKey, checkpoint)
}
