package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
)

type namespaceRegisterRequest struct {
	Domain                string `json:"domain"`
	ControllerDID         string `json:"controller_did"`
	DefaultDeliveryOrigin string `json:"default_delivery_origin,omitempty"`
}

type namespaceUpdateRequest struct {
	DefaultDeliveryOrigin string `json:"default_delivery_origin"`
}

type addressRegisterRequest struct {
	Name          string `json:"name"`
	DIDAW         string `json:"did_aw"`
	CurrentDIDKey string `json:"current_did_key"`
}

// AtomicAddressClaimParams binds an address claim to both identity and namespace signatures.
type AtomicAddressClaimParams struct {
	Domain                        string
	AddressName                   string
	DIDAW                         string
	CurrentDIDKey                 string
	IdentitySigningKey            ed25519.PrivateKey
	NamespaceControllerSigningKey ed25519.PrivateKey
	DryRun                        bool
	IdentityCustody               string
	NamespaceCustody              string
}

type atomicAddressClaimRequest struct {
	Operation          string                 `json:"operation"`
	AddressName        string                 `json:"address_name"`
	DIDAW              string                 `json:"did_aw"`
	CurrentDIDKey      string                 `json:"current_did_key"`
	RegistryURL        string                 `json:"registry_url"`
	Timestamp          string                 `json:"timestamp"`
	DryRun             bool                   `json:"dry_run"`
	IdentityCustody    string                 `json:"identity_custody"`
	NamespaceCustody   string                 `json:"namespace_custody"`
	IdentitySignature  string                 `json:"identity_signature"`
	NamespaceSignature string                 `json:"namespace_signature"`
	DIDLogProof        atomicClaimDIDLogProof `json:"did_log_proof"`
}

type atomicClaimDIDLogProof struct {
	DIDAW          string  `json:"did_aw"`
	Seq            int     `json:"seq"`
	Operation      string  `json:"operation"`
	PreviousDIDKey *string `json:"previous_did_key"`
	NewDIDKey      string  `json:"new_did_key"`
	PrevEntryHash  *string `json:"prev_entry_hash"`
	StateHash      string  `json:"state_hash"`
	AuthorizedBy   string  `json:"authorized_by"`
	Timestamp      string  `json:"timestamp"`
	Signature      string  `json:"signature"`
}

// AtomicAddressClaimResult reports the registry decision and the resulting address, if committed.
type AtomicAddressClaimResult struct {
	Status           string           `json:"status"`
	DryRun           bool             `json:"dry_run"`
	Domain           string           `json:"domain"`
	Name             string           `json:"name"`
	DIDAW            string           `json:"did_aw"`
	CurrentDIDKey    string           `json:"current_did_key"`
	IdentityCustody  string           `json:"identity_custody"`
	NamespaceCustody string           `json:"namespace_custody"`
	DIDStatus        string           `json:"did_status"`
	AddressStatus    string           `json:"address_status"`
	Address          *RegistryAddress `json:"address,omitempty"`
}

type deleteReasonRequest struct {
	Reason string `json:"reason,omitempty"`
}

type conditionalAddressDeleteRequest struct {
	Reason                string `json:"reason,omitempty"`
	ExpectedAddressID     string `json:"expected_address_id"`
	ExpectedDIDAW         string `json:"expected_did_aw"`
	ExpectedCurrentDIDKey string `json:"expected_current_did_key"`
}

// NamespaceReverifyResult reports a namespace DNS recheck and any controller change.
type NamespaceReverifyResult struct {
	NamespaceID        string `json:"namespace_id"`
	Domain             string `json:"domain"`
	ControllerDID      string `json:"controller_did,omitempty"`
	VerificationStatus string `json:"verification_status"`
	LastVerifiedAt     string `json:"last_verified_at,omitempty"`
	CreatedAt          string `json:"created_at"`
	OldControllerDID   string `json:"old_controller_did,omitempty"`
	NewControllerDID   string `json:"new_controller_did,omitempty"`
}

// GetNamespaceAddress discovers the namespace registry and returns its address record and URL.
func (c *RegistryClient) GetNamespaceAddress(ctx context.Context, domain, name string) (*RegistryAddress, string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return nil, "", err
	}
	return c.GetNamespaceAddressAt(ctx, registryURL, domain, name)
}

// GetNamespaceAddressSigned preserves the public signed-read API; address records are public reads.
func (c *RegistryClient) GetNamespaceAddressSigned(
	ctx context.Context,
	domain, name string,
	signingKey ed25519.PrivateKey,
) (*RegistryAddress, string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return nil, "", err
	}
	return c.GetNamespaceAddressAtSigned(ctx, registryURL, domain, name, signingKey)
}

// GetNamespaceAddressAt reads an address record from the explicitly selected registry.
func (c *RegistryClient) GetNamespaceAddressAt(ctx context.Context, registryURL, domain, name string) (*RegistryAddress, string, error) {
	var out RegistryAddress
	path := "/v1/namespaces/" + urlPathEscape(canonicalizeDomain(domain)) + "/addresses/" + urlPathEscape(strings.TrimSpace(name))
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, path, nil, nil, &out); err != nil {
		return nil, "", err
	}
	return &out, registryURL, nil
}

// GetNamespaceAddressAtSigned preserves the signed-read API without adding authority to a public read.
func (c *RegistryClient) GetNamespaceAddressAtSigned(
	ctx context.Context,
	registryURL, domain, name string,
	signingKey ed25519.PrivateKey,
) (*RegistryAddress, string, error) {
	return c.GetNamespaceAddressAt(ctx, registryURL, domain, name)
}

// RegisterNamespace discovers the registry and submits a controller-signed namespace registration.
func (c *RegistryClient) RegisterNamespace(
	ctx context.Context,
	domain string,
	controllerDID string,
	signingKey ed25519.PrivateKey,
) (*RegistryNamespace, string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return nil, "", err
	}
	namespace, err := c.RegisterNamespaceAt(ctx, registryURL, domain, controllerDID, signingKey)
	return namespace, registryURL, err
}

// RegisterNamespaceWithDeliveryOrigin registers a namespace with a signed default delivery origin.
func (c *RegistryClient) RegisterNamespaceWithDeliveryOrigin(
	ctx context.Context,
	domain string,
	controllerDID string,
	signingKey ed25519.PrivateKey,
	defaultDeliveryOrigin string,
) (*RegistryNamespace, string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return nil, "", err
	}
	namespace, err := c.RegisterNamespaceWithDeliveryOriginAt(ctx, registryURL, domain, controllerDID, signingKey, defaultDeliveryOrigin)
	return namespace, registryURL, err
}

// RegisterNamespaceAt registers a namespace at the selected registry without a delivery origin.
func (c *RegistryClient) RegisterNamespaceAt(
	ctx context.Context,
	registryURL string,
	domain string,
	controllerDID string,
	signingKey ed25519.PrivateKey,
) (*RegistryNamespace, error) {
	return c.RegisterNamespaceWithDeliveryOriginAt(ctx, registryURL, domain, controllerDID, signingKey, "")
}

// RegisterNamespaceWithDeliveryOriginAt verifies the signing key matches the controller before registration.
func (c *RegistryClient) RegisterNamespaceWithDeliveryOriginAt(
	ctx context.Context,
	registryURL string,
	domain string,
	controllerDID string,
	signingKey ed25519.PrivateKey,
	defaultDeliveryOrigin string,
) (*RegistryNamespace, error) {
	domain = canonicalizeDomain(domain)
	controllerDID = strings.TrimSpace(controllerDID)
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if !strings.HasPrefix(controllerDID, "did:key:") {
		return nil, fmt.Errorf("controllerDID must start with did:key:")
	}
	if err := requireSigningKeyMatchesDID(signingKey, controllerDID); err != nil {
		return nil, err
	}
	defaultDeliveryOrigin = strings.TrimSpace(defaultDeliveryOrigin)
	claims := map[string]any(nil)
	if defaultDeliveryOrigin != "" {
		canonicalOrigin, err := CanonicalServerOrigin(defaultDeliveryOrigin)
		if err != nil {
			return nil, fmt.Errorf("default delivery origin: %w", err)
		}
		defaultDeliveryOrigin = canonicalOrigin
		claims = map[string]any{"default_delivery_origin": defaultDeliveryOrigin}
	}

	var out RegistryNamespace
	if err := c.controllerWrite(
		ctx,
		http.MethodPost,
		registryURL,
		"/v1/namespaces",
		domain, "register", claims,
		namespaceRegisterRequest{
			Domain:                domain,
			ControllerDID:         controllerDID,
			DefaultDeliveryOrigin: defaultDeliveryOrigin,
		},
		KeySigner(signingKey), nil,
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateNamespaceDeliveryOrigin discovers the registry and signs a default delivery origin update.
func (c *RegistryClient) UpdateNamespaceDeliveryOrigin(
	ctx context.Context,
	domain string,
	controllerSigningKey ed25519.PrivateKey,
	deliveryOrigin string,
) (*RegistryNamespace, string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return nil, "", err
	}
	namespace, err := c.UpdateNamespaceDeliveryOriginAt(ctx, registryURL, domain, controllerSigningKey, deliveryOrigin)
	return namespace, registryURL, err
}

// UpdateNamespaceDeliveryOriginAt signs a canonical delivery origin update at the selected registry.
func (c *RegistryClient) UpdateNamespaceDeliveryOriginAt(
	ctx context.Context,
	registryURL string,
	domain string,
	controllerSigningKey ed25519.PrivateKey,
	deliveryOrigin string,
) (*RegistryNamespace, error) {
	domain = canonicalizeDomain(domain)
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if controllerSigningKey == nil {
		return nil, fmt.Errorf("controller signing key is required")
	}
	canonicalOrigin, err := CanonicalServerOrigin(deliveryOrigin)
	if err != nil {
		return nil, fmt.Errorf("delivery origin: %w", err)
	}

	var out RegistryNamespace
	if err := c.controllerWrite(
		ctx,
		http.MethodPatch,
		registryURL,
		"/v1/namespaces/"+urlPathEscape(domain),
		domain, "update_namespace", map[string]any{"default_delivery_origin": canonicalOrigin},
		namespaceUpdateRequest{DefaultDeliveryOrigin: canonicalOrigin},
		KeySigner(controllerSigningKey), nil,
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteNamespace discovers the registry and submits a controller-signed namespace deletion.
func (c *RegistryClient) DeleteNamespace(
	ctx context.Context,
	domain string,
	controllerSigningKey ed25519.PrivateKey,
	reason string,
) (string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return "", err
	}
	return registryURL, c.DeleteNamespaceAt(ctx, registryURL, domain, controllerSigningKey, reason)
}

// DeleteNamespaceAt signs a namespace deletion at the selected registry, with an optional reason.
func (c *RegistryClient) DeleteNamespaceAt(
	ctx context.Context,
	registryURL string,
	domain string,
	controllerSigningKey ed25519.PrivateKey,
	reason string,
) error {
	domain = canonicalizeDomain(domain)
	if domain == "" {
		return fmt.Errorf("domain is required")
	}
	if controllerSigningKey == nil {
		return fmt.Errorf("controller signing key is required")
	}

	path := "/v1/namespaces/" + urlPathEscape(domain)
	var body any
	if strings.TrimSpace(reason) != "" {
		body = deleteReasonRequest{Reason: strings.TrimSpace(reason)}
	}
	return c.controllerWrite(
		ctx,
		http.MethodDelete,
		registryURL,
		path,
		domain, "delete_namespace", nil,
		body,
		KeySigner(controllerSigningKey), nil,
		nil,
	)
}

// ReverifyNamespaceAt asks the selected registry to recheck namespace DNS authority.
func (c *RegistryClient) ReverifyNamespaceAt(
	ctx context.Context,
	registryURL string,
	domain string,
) (*NamespaceReverifyResult, error) {
	domain = canonicalizeDomain(domain)
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}

	var out NamespaceReverifyResult
	if err := c.requestJSON(
		ctx,
		http.MethodPost,
		registryURL,
		"/v1/namespaces/"+urlPathEscape(domain)+"/reverify",
		nil,
		nil,
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// RegisterAddress discovers the registry and signs an address binding to a stable identity and current key.
func (c *RegistryClient) RegisterAddress(
	ctx context.Context,
	domain string,
	name string,
	didAW string,
	currentDIDKey string,
	controllerSigningKey ed25519.PrivateKey,
) (*RegistryAddress, string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return nil, "", err
	}
	address, err := c.RegisterAddressAt(ctx, registryURL, domain, name, didAW, currentDIDKey, controllerSigningKey)
	return address, registryURL, err
}

// RegisterAddressAt signs an address binding at the selected registry using namespace controller authority.
func (c *RegistryClient) RegisterAddressAt(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	didAW string,
	currentDIDKey string,
	controllerSigningKey ed25519.PrivateKey,
) (*RegistryAddress, error) {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	didAW = strings.TrimSpace(didAW)
	currentDIDKey = strings.TrimSpace(currentDIDKey)
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if err := RequireAddressName(name); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(didAW, "did:aw:") {
		return nil, fmt.Errorf("didAW must start with did:aw:")
	}
	if !strings.HasPrefix(currentDIDKey, "did:key:") {
		return nil, fmt.Errorf("currentDIDKey must start with did:key:")
	}
	if controllerSigningKey == nil {
		return nil, fmt.Errorf("controller signing key is required")
	}

	path := "/v1/namespaces/" + urlPathEscape(domain) + "/addresses"
	var out RegistryAddress
	if err := c.controllerWrite(
		ctx,
		http.MethodPost,
		registryURL,
		path,
		domain, "register_address", map[string]any{"name": name},
		addressRegisterRequest{
			Name:          name,
			DIDAW:         didAW,
			CurrentDIDKey: currentDIDKey,
		},
		KeySigner(controllerSigningKey), nil,
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}

// ClaimIdentityAddressAt submits both authorities for one atomic identity and address claim.
func (c *RegistryClient) ClaimIdentityAddressAt(
	ctx context.Context,
	registryURL string,
	params AtomicAddressClaimParams,
) (*AtomicAddressClaimResult, error) {
	if params.NamespaceControllerSigningKey == nil {
		return nil, fmt.Errorf("namespace controller signing key is required")
	}
	body, namespaceCanonical, err := c.identityAddressClaim(ctx, registryURL, params)
	if err != nil {
		return nil, err
	}
	registryURL = body.RegistryURL
	body.NamespaceSignature = base64.RawStdEncoding.EncodeToString(
		signaturewire.SignBytes(params.NamespaceControllerSigningKey, []byte(namespaceCanonical)),
	)

	path := "/v1/namespaces/" + urlPathEscape(canonicalizeDomain(params.Domain)) + "/addresses/claims"
	var out AtomicAddressClaimResult
	if err := c.requestJSON(ctx, http.MethodPost, registryURL, path, nil, body, &out); err != nil {
		return nil, atomicAddressClaimConflictFromError(err)
	}
	return &out, nil
}

// SignIdentityAddressClaimAt is the claim of ClaimIdentityAddressAt with the
// identity's signature alone, for a namespace whose key somebody else holds and
// countersigns with: the members that name the claim and prove it.
func (c *RegistryClient) SignIdentityAddressClaimAt(ctx context.Context, registryURL string, params AtomicAddressClaimParams) (map[string]any, error) {
	claim, _, err := c.identityAddressClaim(ctx, registryURL, params)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(claim.DIDLogProof)
	if err != nil {
		return nil, err
	}
	var proof map[string]any
	if err := json.Unmarshal(raw, &proof); err != nil {
		return nil, err
	}
	return map[string]any{
		"address_name": claim.AddressName, "did_aw": claim.DIDAW, "current_did_key": claim.CurrentDIDKey, "timestamp": claim.Timestamp,
		"identity_custody": claim.IdentityCustody, "namespace_custody": claim.NamespaceCustody,
		"identity_signature": claim.IdentitySignature, "did_log_proof": proof,
	}, nil
}

// identityAddressClaim is a claim that the identity has signed, and the text
// that the namespace's controller signs for it.
func (c *RegistryClient) identityAddressClaim(ctx context.Context, registryURL string, params AtomicAddressClaimParams) (*atomicAddressClaimRequest, string, error) {
	registryURL, err := CanonicalRegistryServerOrigin(registryURL)
	if err != nil {
		return nil, "", fmt.Errorf("registry_url: %w", err)
	}
	params.Domain = canonicalizeDomain(params.Domain)
	params.AddressName = strings.ToLower(strings.TrimSpace(params.AddressName))
	params.DIDAW = strings.TrimSpace(params.DIDAW)
	params.CurrentDIDKey = strings.TrimSpace(params.CurrentDIDKey)
	if params.Domain == "" {
		return nil, "", fmt.Errorf("domain is required")
	}
	if params.AddressName == "" {
		return nil, "", fmt.Errorf("address name is required")
	}
	if !strings.HasPrefix(params.DIDAW, "did:aw:") {
		return nil, "", fmt.Errorf("did_aw must start with did:aw:")
	}
	if !strings.HasPrefix(params.CurrentDIDKey, "did:key:") {
		return nil, "", fmt.Errorf("current_did_key must start with did:key:")
	}
	if params.IdentitySigningKey == nil {
		return nil, "", fmt.Errorf("identity signing key is required")
	}
	if did := ComputeDIDKey(params.IdentitySigningKey.Public().(ed25519.PublicKey)); did != params.CurrentDIDKey {
		return nil, "", fmt.Errorf("identity signing key does not match current_did_key")
	}
	identityCustody := strings.TrimSpace(params.IdentityCustody)
	if identityCustody == "" {
		identityCustody = string(AddressClaimCustodySelf)
	}
	namespaceCustody := strings.TrimSpace(params.NamespaceCustody)
	if namespaceCustody == "" {
		namespaceCustody = string(AddressClaimCustodySelf)
	}

	timestamp := c.now().Format(time.RFC3339)
	logProof, err := c.atomicAddressClaimDIDLogProof(ctx, registryURL, params.DIDAW, params.CurrentDIDKey, params.IdentitySigningKey, timestamp)
	if err != nil {
		return nil, "", err
	}
	fields := AtomicAddressClaimFields{
		Operation:        AtomicAddressClaimOperation,
		Domain:           params.Domain,
		AddressName:      params.AddressName,
		DIDAW:            params.DIDAW,
		CurrentDIDKey:    params.CurrentDIDKey,
		RegistryURL:      registryURL,
		Timestamp:        timestamp,
		DryRun:           params.DryRun,
		IdentityCustody:  identityCustody,
		NamespaceCustody: namespaceCustody,
	}
	identityCanonical, err := AtomicAddressClaimIdentityCanonical(fields)
	if err != nil {
		return nil, "", err
	}
	identitySignature := base64.RawStdEncoding.EncodeToString(
		signaturewire.SignBytes(params.IdentitySigningKey, []byte(identityCanonical)),
	)
	identityProofHash, err := AtomicAddressClaimIdentityProofHash(identityCanonical, identitySignature)
	if err != nil {
		return nil, "", err
	}
	namespaceCanonical, err := AtomicAddressClaimNamespaceCanonical(fields, identityProofHash)
	if err != nil {
		return nil, "", err
	}
	claim := &atomicAddressClaimRequest{
		Operation:         AtomicAddressClaimOperation,
		AddressName:       params.AddressName,
		DIDAW:             params.DIDAW,
		CurrentDIDKey:     params.CurrentDIDKey,
		RegistryURL:       registryURL,
		Timestamp:         timestamp,
		DryRun:            params.DryRun,
		IdentityCustody:   identityCustody,
		NamespaceCustody:  namespaceCustody,
		IdentitySignature: identitySignature,
		DIDLogProof: atomicClaimDIDLogProof{
			DIDAW:          params.DIDAW,
			Seq:            logProof.Seq,
			Operation:      strings.TrimSpace(logProof.Operation),
			PreviousDIDKey: logProof.PreviousDIDKey,
			NewDIDKey:      strings.TrimSpace(logProof.NewDIDKey),
			PrevEntryHash:  logProof.PrevEntryHash,
			StateHash:      strings.TrimSpace(logProof.StateHash),
			AuthorizedBy:   strings.TrimSpace(logProof.AuthorizedBy),
			Timestamp:      strings.TrimSpace(logProof.Timestamp),
			Signature:      strings.TrimSpace(logProof.Signature),
		},
	}
	return claim, namespaceCanonical, nil
}

func (c *RegistryClient) atomicAddressClaimDIDLogProof(ctx context.Context, registryURL, didAW, currentDIDKey string, signingKey ed25519.PrivateKey, timestamp string) (*DidKeyEvidence, error) {
	if stableID := ComputeStableID(signingKey.Public().(ed25519.PublicKey)); stableID == strings.TrimSpace(didAW) {
		stateHash := stableIdentityStateHash(didAW, currentDIDKey)
		didLogPayload := CanonicalDidLogPayload(didAW, &DidKeyEvidence{
			Seq:            1,
			Operation:      "register_did",
			PreviousDIDKey: nil,
			NewDIDKey:      currentDIDKey,
			PrevEntryHash:  nil,
			StateHash:      stateHash,
			AuthorizedBy:   currentDIDKey,
			Timestamp:      timestamp,
		})
		return &DidKeyEvidence{
			Seq:            1,
			Operation:      "register_did",
			PreviousDIDKey: nil,
			NewDIDKey:      currentDIDKey,
			PrevEntryHash:  nil,
			StateHash:      stateHash,
			AuthorizedBy:   currentDIDKey,
			Timestamp:      timestamp,
			Signature: base64.RawStdEncoding.EncodeToString(
				signaturewire.SignBytes(signingKey, []byte(didLogPayload)),
			),
		}, nil
	}
	resolution, err := c.ResolveKeyAt(ctx, registryURL, didAW)
	if err != nil {
		return nil, fmt.Errorf("resolve did log head for rotated identity %s: %w", didAW, err)
	}
	if strings.TrimSpace(resolution.CurrentDIDKey) != strings.TrimSpace(currentDIDKey) {
		return nil, fmt.Errorf("registry current did:key for %s is %s, not %s", didAW, resolution.CurrentDIDKey, currentDIDKey)
	}
	if resolution.LogHead == nil {
		return nil, fmt.Errorf("registry did log for rotated identity %s has no log head", didAW)
	}
	return resolution.LogHead, nil
}

// DeleteAddress discovers the registry and submits a namespace-controller-signed address deletion.
func (c *RegistryClient) DeleteAddress(
	ctx context.Context,
	domain string,
	name string,
	controllerSigningKey ed25519.PrivateKey,
	reason string,
) (string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return "", err
	}
	return registryURL, c.DeleteAddressAt(ctx, registryURL, domain, name, controllerSigningKey, reason)
}

// DeleteAddressAt signs deletion of the named address at the explicitly selected registry.
func (c *RegistryClient) DeleteAddressAt(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	controllerSigningKey ed25519.PrivateKey,
	reason string,
) error {
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	if domain == "" {
		return fmt.Errorf("domain is required")
	}
	if name == "" {
		return fmt.Errorf("name is required")
	}
	if controllerSigningKey == nil {
		return fmt.Errorf("controller signing key is required")
	}

	path := "/v1/namespaces/" + urlPathEscape(domain) + "/addresses/" + urlPathEscape(name)
	var body any
	if strings.TrimSpace(reason) != "" {
		body = deleteReasonRequest{Reason: strings.TrimSpace(reason)}
	}
	return c.controllerWrite(
		ctx,
		http.MethodDelete,
		registryURL,
		path,
		domain, "delete_address", map[string]any{"name": name},
		body,
		KeySigner(controllerSigningKey), nil,
		nil,
	)
}

// DeleteAddressIfMatchesAt deletes only the exact address ID, stable identity
// and current key supplied by the caller. The service compares all three
// preconditions atomically; it never deletes a replacement address by name.
func (c *RegistryClient) DeleteAddressIfMatchesAt(
	ctx context.Context,
	registryURL string,
	domain string,
	name string,
	expectedAddressID string,
	expectedDIDAW string,
	expectedCurrentDIDKey string,
	controllerSigningKey ed25519.PrivateKey,
	reason string,
) error {
	return c.deleteMatchingAddress(ctx, addressMatchDeletion{
		RegistryURL: registryURL, Domain: domain, Name: name,
		AddressID: expectedAddressID, DIDAW: expectedDIDAW, CurrentDIDKey: expectedCurrentDIDKey,
		ControllerKey: controllerSigningKey, Reason: reason,
	})
}

type addressMatchDeletion struct {
	RegistryURL   string
	Domain        string
	Name          string
	AddressID     string
	DIDAW         string
	CurrentDIDKey string
	ControllerKey ed25519.PrivateKey
	Reason        string
}

func (c *RegistryClient) deleteMatchingAddress(ctx context.Context, input addressMatchDeletion) error {
	registryURL := input.RegistryURL
	domain := input.Domain
	name := input.Name
	expectedAddressID := input.AddressID
	expectedDIDAW := input.DIDAW
	expectedCurrentDIDKey := input.CurrentDIDKey
	controllerSigningKey := input.ControllerKey
	reason := input.Reason
	domain = canonicalizeDomain(domain)
	name = strings.TrimSpace(name)
	expectedAddressID = strings.TrimSpace(expectedAddressID)
	expectedDIDAW = strings.TrimSpace(expectedDIDAW)
	expectedCurrentDIDKey = strings.TrimSpace(expectedCurrentDIDKey)
	if domain == "" || name == "" {
		return fmt.Errorf("domain and name are required")
	}
	if expectedAddressID == "" || expectedDIDAW == "" || expectedCurrentDIDKey == "" {
		return fmt.Errorf("expected address id, did:aw, and current did:key are required")
	}
	if controllerSigningKey == nil {
		return fmt.Errorf("controller signing key is required")
	}

	claims := map[string]any{
		"name":                     name,
		"expected_address_id":      expectedAddressID,
		"expected_did_aw":          expectedDIDAW,
		"expected_current_did_key": expectedCurrentDIDKey,
	}
	return c.controllerWrite(
		ctx,
		http.MethodDelete,
		registryURL,
		"/v1/namespaces/"+urlPathEscape(domain)+"/addresses/"+urlPathEscape(name),
		domain, "delete_address", claims,
		conditionalAddressDeleteRequest{
			Reason:                strings.TrimSpace(reason),
			ExpectedAddressID:     expectedAddressID,
			ExpectedDIDAW:         expectedDIDAW,
			ExpectedCurrentDIDKey: expectedCurrentDIDKey,
		},
		KeySigner(controllerSigningKey), nil,
		nil,
	)
}

func requireSigningKeyMatchesDID(signingKey ed25519.PrivateKey, expectedDID string) error {
	if signingKey == nil {
		return fmt.Errorf("signing key is required")
	}
	actual := ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
	if actual != strings.TrimSpace(expectedDID) {
		return fmt.Errorf("signing key does not match %s", strings.TrimSpace(expectedDID))
	}
	return nil
}
