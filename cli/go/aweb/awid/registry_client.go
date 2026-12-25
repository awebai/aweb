package awid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
)

type RegistryError struct {
	StatusCode int
	Detail     string
	Code       string
	Message    string
	RetryAfter string // the answer's Retry-After header, as sent
}

func (e *RegistryError) Error() string {
	if strings.TrimSpace(e.Detail) == "" {
		return fmt.Sprintf("registry http %d", e.StatusCode)
	}
	return fmt.Sprintf("registry http %d: %s", e.StatusCode, e.Detail)
}

type AlreadyRegisteredError struct {
	DIDAW          string
	ExistingDIDKey string
}

func (e *AlreadyRegisteredError) Error() string {
	return fmt.Sprintf("did:aw %s is already registered to %s", e.DIDAW, e.ExistingDIDKey)
}

type DIDRotationOutcome string

const (
	DIDRotationDefinitelyNotApplied DIDRotationOutcome = "definitely_not_applied"
	DIDRotationOutcomeUnknown       DIDRotationOutcome = "outcome_unknown"
)

type DIDRotationError struct {
	Outcome DIDRotationOutcome
	Cause   error
}

func (e *DIDRotationError) Error() string {
	if e.Outcome == DIDRotationDefinitelyNotApplied {
		return fmt.Sprintf("DID rotation definitely not applied: registry still reports the old did:key: %v", e.Cause)
	}
	return fmt.Sprintf("DID rotation outcome unknown: authoritative reconciliation failed: %v", e.Cause)
}

func (e *DIDRotationError) Unwrap() error { return e.Cause }

type DIDMapping struct {
	DIDAW         string    `json:"did_aw"`
	CurrentDIDKey string    `json:"current_did_key"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	// RotationsRemaining is how many key rotations the identity has left, as the
	// registry answered the one just made. Nil when that answer was lost.
	RotationsRemaining *int `json:"-"`
	// Standing is the registry-signed ID statement for the holder's exact
	// current registered ID certificate, present when the registry can attest
	// it (docs/awid-sot.md, "Acquiring the statement"). The holder verifies it
	// before use.
	Standing json.RawMessage `json:"standing,omitempty"`
}

type RegistryNamespace struct {
	OrganisationRecord    json.RawMessage `json:"organisation_record,omitempty"`
	Delegation            map[string]any  `json:"delegation,omitempty"`
	NamespaceID           string          `json:"namespace_id"`
	Domain                string          `json:"domain"`
	ControllerDID         string          `json:"controller_did,omitempty"`
	VerificationStatus    string          `json:"verification_status"`
	DefaultDeliveryOrigin string          `json:"default_delivery_origin,omitempty"`
	LastVerifiedAt        string          `json:"last_verified_at,omitempty"`
	CreatedAt             string          `json:"created_at"`
}

type RegistryDelivery struct {
	Origin string `json:"origin,omitempty"`
	Source string `json:"source,omitempty"`
}

type RegistryAddress struct {
	AddressID       string            `json:"address_id"`
	Domain          string            `json:"domain"`
	Name            string            `json:"name"`
	DIDAW           string            `json:"did_aw"`
	CurrentDIDKey   string            `json:"current_did_key"`
	Reachability    string            `json:"reachability"`
	VisibleToTeamID *string           `json:"visible_to_team_id,omitempty"`
	Delivery        *RegistryDelivery `json:"delivery,omitempty"`
	CreatedAt       string            `json:"created_at"`
}

type RegistryAddressList struct {
	Addresses []RegistryAddress `json:"addresses"`
}

type RegistryClient struct {
	DefaultRegistryURL string
	Resolver           *RegistryResolver
	HTTPClient         *http.Client
	RequestID          string
	// Now supplies the timestamps this client signs. It is per-client so tests
	// can pin a clock without mutating shared process state: a package-global
	// clock swapped by one test is read by every parallel test through
	// production code, which is a data race (default-aajc.15).
	Now func() time.Time
}

// now returns the client's clock, defaulting to wall-clock UTC.
func (c *RegistryClient) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

const registryTransientMaxRetries = 3

// registryNow is the clock for package-level helpers that have no client to
// carry one. Never reassign it: see RegistryClient.Now.
var registryNow = func() time.Time { return time.Now().UTC() }

type didUpdateRequest struct {
	Operation     string `json:"operation"`
	NewDIDKey     string `json:"new_did_key"`
	Seq           int    `json:"seq"`
	PrevEntryHash string `json:"prev_entry_hash"`
	StateHash     string `json:"state_hash"`
	AuthorizedBy  string `json:"authorized_by"`
	Timestamp     string `json:"timestamp"`
	Signature     string `json:"signature"`
}

func NewAWIDRegistryClient(httpClient *http.Client, dnsResolver TXTResolver) *RegistryClient {
	resolver := NewRegistryResolver(httpClient, dnsResolver)
	return &RegistryClient{
		Resolver:   resolver,
		HTTPClient: resolver.HTTPClient,
	}
}

func (c *RegistryClient) SetFallbackRegistryURL(raw string) error {
	if c == nil {
		return fmt.Errorf("nil registry client")
	}
	if err := c.Resolver.SetFallbackRegistryURL(raw); err != nil {
		return err
	}
	canonical, err := CanonicalRegistryServerOrigin(raw)
	if err != nil {
		return err
	}
	c.DefaultRegistryURL = canonical
	return nil
}

func (c *RegistryClient) DiscoverRegistry(ctx context.Context, domain string) (string, error) {
	return c.Resolver.DiscoverRegistry(ctx, domain)
}

func (c *RegistryClient) ResolveKey(ctx context.Context, didAW string) (*DidKeyResolution, error) {
	registryURL := c.defaultRegistryURL()
	if registryURL == "" {
		return nil, ErrNoRegistrySelected
	}
	return c.ResolveKeyAt(ctx, registryURL, didAW)
}

func (c *RegistryClient) ResolveKeyAt(ctx context.Context, registryURL, didAW string) (*DidKeyResolution, error) {
	return c.resolveKeyAt(ctx, registryURL, didAW, true)
}

// ResolveKeyAtOnce reads the same key projection for callers that can continue
// through their own recovery path after an unsuccessful lookup.
func (c *RegistryClient) ResolveKeyAtOnce(ctx context.Context, registryURL, didAW string) (*DidKeyResolution, error) {
	return c.resolveKeyAt(ctx, registryURL, didAW, false)
}

// VerifyFreshStableIdentityAt checks the current key and its DID log at a
// registry whose authority the caller has established independently.
func (c *RegistryClient) VerifyFreshStableIdentityAt(ctx context.Context, registryURL, didAW string) *StableIdentityVerification {
	return c.Resolver.verifyStableIdentityAtRegistry(ctx, registryURL, didAW, "", true)
}

func (c *RegistryClient) resolveKeyAt(ctx context.Context, registryURL, didAW string, retry bool) (*DidKeyResolution, error) {
	didAW = strings.TrimSpace(didAW)
	var wire didKeyResolutionWire
	if err := c.requestBytesWithRetry(ctx, http.MethodGet, registryURL, "/v1/did/"+urlPathEscape(didAW)+"/key", nil, nil, &wire, retry); err != nil {
		return nil, err
	}
	res := &DidKeyResolution{
		idTree:          wire.idTreeEnrollment(),
		idTreeFetchedAt: c.now(),
		DIDAW:           wire.DIDAW,
		CurrentDIDKey:   wire.CurrentDIDKey,
		EncryptionKey:   wire.EncryptionKey,
	}
	if wire.LogHead != nil {
		res.LogHead = &DidKeyEvidence{
			Seq:            wire.LogHead.Seq,
			Operation:      wire.LogHead.Operation,
			PreviousDIDKey: wire.LogHead.PreviousDIDKey,
			NewDIDKey:      wire.LogHead.NewDIDKey,
			PrevEntryHash:  wire.LogHead.PrevEntryHash,
			EntryHash:      wire.LogHead.EntryHash,
			StateHash:      wire.LogHead.StateHash,
			AuthorizedBy:   wire.LogHead.AuthorizedBy,
			Signature:      wire.LogHead.Signature,
			Timestamp:      wire.LogHead.Timestamp,
		}
	}
	return res, nil
}

func (c *RegistryClient) GetDIDFull(ctx context.Context, registryURL, didAW string, signingKey ed25519.PrivateKey) (*DIDMapping, error) {
	if signingKey == nil {
		return nil, fmt.Errorf("signing key is required")
	}
	did := ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
	return c.GetDIDFullWithSigner(ctx, registryURL, didAW, did, func(payload []byte, _ string) (string, []byte, error) {
		return KeySigner(signingKey)(payload)
	})
}

// GetDIDFullWithSigner is GetDIDFull for a holder whose key signs through an
// interactive signer as did.
func (c *RegistryClient) GetDIDFullWithSigner(ctx context.Context, registryURL, didAW, did string, sign InteractiveSigner) (*DIDMapping, error) {
	path := "/v1/did/" + urlPathEscape(strings.TrimSpace(didAW)) + "/full"
	headers, err := interactiveSignedPathHeaders(http.MethodGet, path, did, sign, "read "+strings.TrimSpace(didAW)+"'s ID statement")
	if err != nil {
		return nil, err
	}
	var out DIDMapping
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, path, headers, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *RegistryClient) GetDIDLog(ctx context.Context, registryURL, didAW string) ([]DidKeyEvidence, error) {
	path := "/v1/did/" + urlPathEscape(strings.TrimSpace(didAW)) + "/log"
	var out []DidKeyEvidence
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *RegistryClient) ListDIDAddressesAt(ctx context.Context, registryURL, didAW string) ([]RegistryAddress, error) {
	path := "/v1/did/" + urlPathEscape(strings.TrimSpace(didAW)) + "/addresses"
	var out RegistryAddressList
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return out.Addresses, nil
}

func (c *RegistryClient) GetNamespace(ctx context.Context, domain string) (*RegistryNamespace, string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return nil, "", err
	}
	return c.GetNamespaceAt(ctx, registryURL, domain)
}

func (c *RegistryClient) GetNamespaceAt(ctx context.Context, registryURL, domain string) (*RegistryNamespace, string, error) {
	var out RegistryNamespace
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, "/v1/namespaces/"+urlPathEscape(canonicalizeDomain(domain)), nil, nil, &out); err != nil {
		return nil, "", err
	}
	return &out, registryURL, nil
}

func (c *RegistryClient) ListNamespaceAddresses(ctx context.Context, domain string) ([]RegistryAddress, string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return nil, "", err
	}
	return c.ListNamespaceAddressesAt(ctx, registryURL, domain)
}

func (c *RegistryClient) ListNamespaceAddressesSigned(
	ctx context.Context,
	domain string,
	signingKey ed25519.PrivateKey,
) ([]RegistryAddress, string, error) {
	registryURL, err := c.DiscoverRegistry(ctx, domain)
	if err != nil {
		return nil, "", err
	}
	return c.ListNamespaceAddressesAtSigned(ctx, registryURL, domain, signingKey)
}

func (c *RegistryClient) ListNamespaceAddressesAt(ctx context.Context, registryURL, domain string) ([]RegistryAddress, string, error) {
	var out RegistryAddressList
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, "/v1/namespaces/"+urlPathEscape(canonicalizeDomain(domain))+"/addresses", nil, nil, &out); err != nil {
		return nil, "", err
	}
	return out.Addresses, registryURL, nil
}

func (c *RegistryClient) ListNamespaceAddressesAtSigned(
	ctx context.Context,
	registryURL, domain string,
	signingKey ed25519.PrivateKey,
) ([]RegistryAddress, string, error) {
	return c.ListNamespaceAddressesAt(ctx, registryURL, domain)
}

func (c *RegistryClient) RegisterIdentity(
	ctx context.Context,
	registryURL string,
	did string,
	stableID string,
	signingKey ed25519.PrivateKey,
) (*DIDMapping, error) {
	registryURL = strings.TrimSpace(registryURL)
	did = strings.TrimSpace(did)
	stableID = strings.TrimSpace(stableID)

	if stableID == "" {
		return nil, fmt.Errorf("stableID is required")
	}
	if !strings.HasPrefix(stableID, "did:aw:") {
		return nil, fmt.Errorf("stableID must start with did:aw:")
	}
	if signingKey == nil {
		return nil, fmt.Errorf("signing key is required")
	}
	if pub := signingKey.Public().(ed25519.PublicKey); ComputeDIDKey(pub) != did {
		return nil, fmt.Errorf("did does not match signing key")
	}
	if err := c.RegisterIdentitySigned(ctx, registryURL, did, stableID, KeySigner(signingKey)); err != nil {
		return nil, err
	}
	return c.GetDIDFull(ctx, registryURL, stableID, signingKey)
}

// RegisterIdentitySigned registers stableID's did:aw key log with did as its
// first key. sign proves did over the log entry; a human signs through its
// own prompt, so no private key crosses this call. A registry that already
// holds stableID refuses with *AlreadyRegisteredError.
func (c *RegistryClient) RegisterIdentitySigned(ctx context.Context, registryURL, did, stableID string, sign IDCertificateSigner) error {
	registryURL = strings.TrimSpace(registryURL)
	did = strings.TrimSpace(did)
	stableID = strings.TrimSpace(stableID)
	if !strings.HasPrefix(stableID, "did:aw:") {
		return fmt.Errorf("stableID must start with did:aw:")
	}
	stateHash := stableIdentityStateHash(stableID, did)
	timestamp := c.now().Format(time.RFC3339)
	proofPayload := CanonicalDidLogPayload(stableID, &DidKeyEvidence{
		Seq:            1,
		Operation:      "register_did",
		PreviousDIDKey: nil,
		NewDIDKey:      did,
		PrevEntryHash:  nil,
		StateHash:      stateHash,
		AuthorizedBy:   did,
		Timestamp:      timestamp,
	})
	payload := didRegisterRequest{
		AuthorizedBy:   did,
		DIDAW:          stableID,
		NewDIDKey:      did,
		Operation:      "register_did",
		PrevEntryHash:  nil,
		PreviousDIDKey: nil,
		Seq:            1,
		StateHash:      stateHash,
		Timestamp:      timestamp,
	}
	signer, proof, err := sign([]byte(proofPayload))
	if err != nil {
		return err
	}
	if signer != did {
		return fmt.Errorf("did does not match signing key")
	}
	payload.Proof = base64.RawStdEncoding.EncodeToString(proof)
	if err := c.requestJSON(ctx, http.MethodPost, registryURL, "/v1/did", nil, payload, nil); err != nil {
		var regErr *RegistryError
		if !errors.As(err, &regErr) || regErr.StatusCode != http.StatusConflict {
			return err
		}
		existing, resolveErr := c.ResolveKeyAt(ctx, registryURL, stableID)
		if resolveErr != nil {
			return err
		}
		return &AlreadyRegisteredError{
			DIDAW:          stableID,
			ExistingDIDKey: strings.TrimSpace(existing.CurrentDIDKey),
		}
	}
	return nil
}

func (c *RegistryClient) PublishEncryptionKey(
	ctx context.Context,
	registryURL string,
	didAW string,
	assertion *EncryptionKeyAssertion,
) error {
	didAW = strings.TrimSpace(didAW)
	if didAW == "" {
		return fmt.Errorf("did:aw is required")
	}
	if assertion == nil {
		return fmt.Errorf("encryption key assertion is required")
	}
	return c.requestJSON(ctx, http.MethodPost, registryURL, "/v1/did/"+urlPathEscape(didAW)+"/encryption-key", nil, assertion, nil)
}

func (c *RegistryClient) RotateDIDKey(
	ctx context.Context,
	registryURL string,
	didAW string,
	oldSigningKey ed25519.PrivateKey,
	newSigningKey ed25519.PrivateKey,
) (*DIDMapping, error) {
	if oldSigningKey == nil || newSigningKey == nil {
		return nil, fmt.Errorf("both old and new signing keys are required")
	}
	oldDID := ComputeDIDKey(oldSigningKey.Public().(ed25519.PublicKey))
	newDID := ComputeDIDKey(newSigningKey.Public().(ed25519.PublicKey))
	current, err := c.GetDIDFull(ctx, registryURL, didAW, oldSigningKey)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(current.CurrentDIDKey) != oldDID {
		return nil, fmt.Errorf("old signing key does not match the current did:key")
	}
	resolution, err := c.ResolveKeyAt(ctx, registryURL, didAW)
	if err != nil {
		return nil, err
	}
	if resolution.LogHead == nil {
		return nil, fmt.Errorf("DID registry response is missing log_head")
	}
	timestamp := c.now().Format(time.RFC3339)
	prevEntryHash := strings.TrimSpace(resolution.LogHead.EntryHash)
	stateHash := stableIdentityStateHash(didAW, newDID)
	signaturePayload := CanonicalDidLogPayload(didAW, &DidKeyEvidence{
		Seq:            resolution.LogHead.Seq + 1,
		Operation:      "rotate_key",
		PreviousDIDKey: &oldDID,
		NewDIDKey:      newDID,
		PrevEntryHash:  &prevEntryHash,
		StateHash:      stateHash,
		AuthorizedBy:   oldDID,
		Timestamp:      timestamp,
	})
	signature := signaturewire.SignStd(oldSigningKey, []byte(signaturePayload))
	req := didUpdateRequest{
		Operation:     "rotate_key",
		NewDIDKey:     newDID,
		Seq:           resolution.LogHead.Seq + 1,
		PrevEntryHash: prevEntryHash,
		StateHash:     stateHash,
		AuthorizedBy:  oldDID,
		Timestamp:     timestamp,
		Signature:     signature,
	}
	path := "/v1/did/" + urlPathEscape(strings.TrimSpace(didAW))
	for retried, hadAmbiguousSubmit := false, false; ; {
		var answer struct {
			RotationsRemaining *int `json:"rotations_remaining"`
		}
		submitErr := c.requestJSON(ctx, http.MethodPut, registryURL, path, nil, req, &answer)
		if submitErr == nil {
			return &DIDMapping{DIDAW: didAW, CurrentDIDKey: newDID, RotationsRemaining: answer.RotationsRemaining}, nil
		}
		ambiguousSubmit := isAmbiguousDIDRotationSubmitError(submitErr)
		hadAmbiguousSubmit = hadAmbiguousSubmit || ambiguousSubmit

		resolution, resolveErr := c.ResolveKeyAt(ctx, registryURL, didAW)
		if resolveErr != nil {
			return nil, &DIDRotationError{
				Outcome: DIDRotationOutcomeUnknown,
				Cause:   fmt.Errorf("submit failed (%v); resolve current key: %w", submitErr, resolveErr),
			}
		}
		if strings.TrimSpace(resolution.DIDAW) != strings.TrimSpace(didAW) {
			return nil, &DIDRotationError{
				Outcome: DIDRotationOutcomeUnknown,
				Cause:   fmt.Errorf("registry returned a different did:aw during reconciliation"),
			}
		}

		switch strings.TrimSpace(resolution.CurrentDIDKey) {
		case newDID:
			return &DIDMapping{DIDAW: didAW, CurrentDIDKey: newDID}, nil
		case oldDID:
			if !retried && ambiguousSubmit {
				retried = true
				continue
			}
			if hadAmbiguousSubmit {
				return nil, &DIDRotationError{
					Outcome: DIDRotationOutcomeUnknown,
					Cause:   fmt.Errorf("an earlier submit had an ambiguous outcome; latest submit failed while registry still reports the old did:key: %w", submitErr),
				}
			}
			return nil, &DIDRotationError{Outcome: DIDRotationDefinitelyNotApplied, Cause: submitErr}
		default:
			return nil, &DIDRotationError{
				Outcome: DIDRotationOutcomeUnknown,
				Cause:   fmt.Errorf("registry reports neither the old nor proposed replacement did:key after submit failed: %w", submitErr),
			}
		}
	}
}

func isAmbiguousDIDRotationSubmitError(err error) bool {
	if err == nil {
		return false
	}
	var registryErr *RegistryError
	if errors.As(err, &registryErr) {
		return registryErr.StatusCode >= http.StatusInternalServerError
	}
	if errors.Is(err, ErrResponseTooLarge) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

func (c *RegistryClient) requestJSON(ctx context.Context, method, registryURL, path string, headers map[string]string, body any, out any) error {
	var raw []byte
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		raw = data
	}
	return c.requestBytes(ctx, method, registryURL, path, headers, raw, out)
}

// requestBytes sends raw (nil for no body) as it is. A retry, where the
// request is replay-safe, resends the same bytes and the same headers: a
// signature made once covers every attempt.
func (c *RegistryClient) requestBytes(ctx context.Context, method, registryURL, path string, headers map[string]string, raw []byte, out any) error {
	return c.requestBytesWithRetry(ctx, method, registryURL, path, headers, raw, out, true)
}

func (c *RegistryClient) requestBytesWithRetry(ctx context.Context, method, registryURL, path string, headers map[string]string, raw []byte, out any, retry bool) error {
	for attempt := 0; ; attempt++ {
		req, err := c.newRequest(ctx, method, registryURL, path, headers, raw)
		if err != nil {
			return err
		}
		resp, err := DoNoRedirectWithTimeout(c.httpClientFor(registryURL), req, APITimeout())
		if err != nil {
			if retry && shouldRetryRegistryTransportError(ctx, method, path, attempt, err) {
				if waitErr := waitForRegistryRetry(ctx, attempt); waitErr != nil {
					return waitErr
				}
				continue
			}
			return err
		}
		if retry && shouldRetryRegistryResponse(ctx, method, path, attempt, resp) {
			_, _ = ReadAllBounded(resp.Body, MaxErrorResponseSize)
			_ = resp.Body.Close()
			if waitErr := waitForRegistryRetry(ctx, attempt); waitErr != nil {
				return waitErr
			}
			continue
		}

		err = decodeRegistryResponse(resp, out)
		if retry && err != nil && shouldRetryRegistryTransportError(ctx, method, path, attempt, err) {
			if waitErr := waitForRegistryRetry(ctx, attempt); waitErr != nil {
				return waitErr
			}
			continue
		}
		if (method == http.MethodGet || method == http.MethodHead) && waitOutRegistryThrottle(ctx, err, attempt) {
			continue
		}
		return err
	}
}

func decodeRegistryResponse(resp *http.Response, out any) error {
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseRegistryError(resp)
	}
	if out == nil {
		_, err := ReadAllBounded(resp.Body, MaxResponseSize)
		return err
	}
	body, err := ReadAllBounded(resp.Body, MaxResponseSize)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

func shouldRetryRegistryTransportError(ctx context.Context, method, path string, attempt int, err error) bool {
	if attempt >= registryTransientMaxRetries || err == nil || ctx.Err() != nil || !isReplaySafeRegistryRequest(method, path) {
		return false
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func shouldRetryRegistryResponse(ctx context.Context, method, path string, attempt int, resp *http.Response) bool {
	return resp != nil &&
		resp.StatusCode == http.StatusServiceUnavailable &&
		attempt < registryTransientMaxRetries &&
		ctx.Err() == nil &&
		isReplaySafeRegistryRequest(method, path)
}

func waitForRegistryRetry(ctx context.Context, attempt int) error {
	delay := registryTransientBackoffDelay(attempt)
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func registryTransientBackoffDelay(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	delay := 100 * time.Millisecond
	for i := 0; i < attempt; i++ {
		delay *= 2
	}
	return delay
}

func isReplaySafeRegistryRequest(method, path string) bool {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return true
	}
	// A convergent state set or deterministic conflict is not enough. These two
	// creates have route tests proving an exact replay receives the same success
	// response; all other mutations require endpoint-specific reconciliation or
	// a durable idempotency key before they can enter the generic retry loop.
	if method != http.MethodPost {
		return false
	}
	segments := registryPathSegments(path)
	return (len(segments) == 2 && segments[0] == "v1" && segments[1] == "did") ||
		(len(segments) == 4 && segments[0] == "v1" && segments[1] == "namespaces" && segments[3] == "addresses")
}

func registryPathSegments(path string) []string {
	path, _, _ = strings.Cut(strings.TrimSpace(path), "?")
	return strings.Split(strings.Trim(path, "/"), "/")
}

func (c *RegistryClient) newRequest(ctx context.Context, method, registryURL, path string, headers map[string]string, raw []byte) (*http.Request, error) {
	registryURL = strings.TrimSpace(registryURL)
	if registryURL == "" {
		registryURL = c.defaultRegistryURL()
	}
	if registryURL == "" {
		return nil, ErrNoRegistrySelected
	}
	registryURL, err := CanonicalRegistryServerOrigin(registryURL)
	if err != nil {
		return nil, err
	}
	var reader io.Reader
	if raw != nil {
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(registryURL, "/")+path, reader)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	setUserAgent(req, "")
	if requestID := strings.TrimSpace(c.RequestID); requestID != "" {
		req.Header.Set("X-Request-ID", requestID)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	return req, nil
}

// defaultRegistryURL is the registry the person selected for this client,
// or "" when none was: the client has no registry of its own choosing.
func (c *RegistryClient) defaultRegistryURL() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.DefaultRegistryURL)
}

func (c *RegistryClient) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: APITimeout(), Transport: NewAPITransport()}
}

// optionalSignedPathHeaders signs like signedPathHeaders when a key is
// present and stays anonymous when it is not. Any query string is excluded
// from the signed payload: the registry verifies over request.url.path only
// (awid_service/routes/teams.py _verify_path_signature), so signing the query
// would fail verification on every paginated read.
// interactiveSignedPathHeaders is signedPathHeaders for a holder whose key
// signs through an interactive signer as did, described as description.
func interactiveSignedPathHeaders(method, path, did string, sign InteractiveSigner, description string) (map[string]string, error) {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	timestamp := time.Now().UTC().Format(time.RFC3339)
	signature, err := checkedInteractiveSignature(did, sign, []byte(timestamp+"\n"+method+"\n"+path), description)
	if err != nil {
		return nil, err
	}
	return map[string]string{"Authorization": fmt.Sprintf("DIDKey %s %s", did, signature), "X-AWEB-Timestamp": timestamp}, nil
}

func optionalSignedPathHeaders(method, path string, signingKey ed25519.PrivateKey) map[string]string {
	if signingKey == nil {
		return nil
	}
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return signedPathHeaders(method, path, signingKey)
}

func signedPathHeaders(method, path string, signingKey ed25519.PrivateKey) map[string]string {
	timestamp := time.Now().UTC().Format(time.RFC3339)
	did := ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
	payload := timestamp + "\n" + method + "\n" + path
	signature := signaturewire.SignStd(signingKey, []byte(payload))
	return map[string]string{
		"Authorization":    fmt.Sprintf("DIDKey %s %s", did, signature),
		"X-AWEB-Timestamp": timestamp,
	}
}

func parseRegistryError(resp *http.Response) error {
	body := readBodyString(resp)
	regErr := &RegistryError{
		StatusCode: resp.StatusCode,
		Detail:     body,
		RetryAfter: resp.Header.Get("Retry-After"),
	}
	var parsed struct {
		Detail any `json:"detail"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err == nil {
		if detail, ok := parsed.Detail.(map[string]any); ok {
			if code, ok := detail["code"].(string); ok {
				regErr.Code = SanitizeErrorText(code)
			}
			if message, ok := detail["message"].(string); ok {
				regErr.Message = SanitizeErrorText(message)
			}
		}
	}
	return regErr
}

func (e *RegistryError) HasCode(code string) bool {
	if e == nil {
		return false
	}
	return strings.TrimSpace(e.Code) == strings.TrimSpace(code)
}
