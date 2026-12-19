package awid

import (
	"context"
	"crypto/ed25519"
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

// ChainResolver dispatches resolution by identifier format.
// did:key identifiers use DIDKeyResolver; registry identifiers use RegistryResolver.
// CrossRegistryNotFoundError reports that an outbound recipient address could
// not be resolved at the client's own registry or via strict external-registry
// discovery, naming the address and every registry origin that was asked.
// NotFound is true for a definite not-found answer; false for an outage or
// verification failure.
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

type ChainResolver struct {
	// DeliveryTeamRegistry is configured from team membership, never the sender.
	DeliveryTeamRegistry *RegistryResolver
	DIDKey               *DIDKeyResolver
	Registry             *RegistryResolver
	// External optionally resolves outbound recipient addresses whose domain the
	// home's own registry does not hold, using strict federation external-registry
	// discovery and verification (federation_external_registry.go). It is used
	// only by ResolveRecipient (outbound signing), never by inbound Resolve.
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
	return member, nil
}

func (r *ChainResolver) resolveIdentifier(ctx context.Context, identifier string) (*ResolvedIdentity, error) {
	if _, _, ok := splitTeamMemberReference(identifier); ok && r.Team != nil {
		return r.Team.Resolve(ctx, identifier)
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

// ResolveRecipient resolves an outbound recipient identifier before signing.
// For a direct address (domain/name) outside the caller's own team namespace,
// a clean 404 from the home registry falls back to strict external-registry
// discovery when External is configured. Inbound sender verification uses
// Resolve directly and never enters this external fallback.
func (r *ChainResolver) ResolveRecipient(ctx context.Context, identifier string) (*ResolvedIdentity, error) {
	if r.External != nil && r.Registry != nil && strings.Contains(identifier, "/") {
		if _, _, qualifiedTeamMember := splitTeamMemberReference(identifier); !qualifiedTeamMember {
			ownNamespace := false
			if r.Team != nil {
				_, _, ownNamespace = r.Team.reference(identifier)
			}
			if !ownNamespace {
				identity, err := r.Registry.Resolve(ctx, identifier)
				if err == nil {
					return identity, nil
				}
				if statusCode, hasStatus := HTTPStatusCode(err); hasStatus && statusCode == http.StatusNotFound {
					// Outbound recipient binding uses checkpoint=nil and generation 1 (no
					// cross-send anti-rollback memory): the receiving service independently
					// verifies the recipient binding on delivery.
					ev, extOrigin, extErr := r.External.FetchContactEvidenceWithOrigin(ctx, identifier, 1, nil)
					if extErr == nil && ev != nil {
						pub, pubErr := ExtractPublicKey(ev.CurrentDIDKey)
						if pubErr != nil {
							return nil, &CrossRegistryNotFoundError{
								Address:    identifier,
								Registries: askedRegistries(r.Registry.fallbackRegistryURL, extOrigin),
								NotFound:   false,
								Err:        fmt.Errorf("invalid did:key from %s: %w", extOrigin, pubErr),
							}
						}
						return &ResolvedIdentity{
							DID:         ev.CurrentDIDKey,
							StableID:    ev.DIDAW,
							Address:     ev.CanonicalAddress,
							PublicKey:   pub,
							RegistryURL: ev.RegistryOrigin,
							Custody:     CustodySelf,
							ResolvedVia: "external-registry",
						}, nil
					}
					return nil, &CrossRegistryNotFoundError{
						Address:    identifier,
						Registries: askedRegistries(r.Registry.fallbackRegistryURL, extOrigin),
						NotFound:   IsFederationReason(extErr, "recipient_identity_not_found"),
						Err:        extErr,
					}
				}
				return nil, err
			}
		}
	}
	return r.Resolve(ctx, identifier)
}

func askedRegistries(urls ...string) []string {
	var out []string
	seen := make(map[string]bool, len(urls))
	for _, u := range urls {
		trimmed := strings.TrimSpace(u)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	return out
}

func (r *ChainResolver) ResolveFresh(ctx context.Context, identifier string) (*ResolvedIdentity, error) {
	if r.Team != nil {
		if _, _, ok := r.Team.reference(identifier); ok {
			identity, err := r.Team.ResolveFresh(ctx, identifier)
			if err == nil {
				return identity, nil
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
	apiErr, ok := err.(*APIError)
	return ok && apiErr.StatusCode == http.StatusNotFound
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
