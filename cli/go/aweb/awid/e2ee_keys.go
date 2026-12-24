package awid

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
)

const (
	EncryptionKeyAssertionVersion = "aweb-e2ee-key-v1"
	EncryptionKeyAlgorithmX25519  = "x25519"
	EncryptionKeyCustodySelf      = "self"
	EncryptionKeyCustodyHosted    = "hosted_custodial"
)

// EncryptionKeyAssertion is the identity-signed public assertion distributed by
// AWID and used by senders to encrypt E2E message content keys. The registry is
// only a distributor; clients must verify the assertion against the identity's
// current signing did:key before use.
type EncryptionKeyAssertion struct {
	Operation               string  `json:"operation"`
	Version                 string  `json:"version"`
	IdentityDID             string  `json:"identity_did"`
	IdentityStableID        *string `json:"identity_stable_id,omitempty"`
	Custody                 string  `json:"custody,omitempty"`
	EncryptionKeyID         string  `json:"encryption_key_id"`
	EncryptionPublicKey     string  `json:"encryption_public_key"`
	Algorithm               string  `json:"algorithm"`
	CreatedAt               string  `json:"created_at"`
	NotBefore               string  `json:"not_before"`
	ExpiresAt               string  `json:"expires_at"`
	PreviousEncryptionKeyID *string `json:"previous_encryption_key_id,omitempty"`
	Signature               string  `json:"signature"`
}

// ComputeEncryptionKeyID returns the contract key id for a raw 32-byte X25519
// public key.
func ComputeEncryptionKeyID(rawPublicKey []byte) (string, error) {
	if len(rawPublicKey) != 32 {
		return "", fmt.Errorf("encryption public key must be 32 bytes, got %d", len(rawPublicKey))
	}
	sum := sha256.Sum256(append([]byte("aweb-e2ee-v2 encryption-key\n"), rawPublicKey...))
	return "sha256:" + base64.RawStdEncoding.EncodeToString(sum[:]), nil
}

func encryptionAssertionSignedPayload(assertion *EncryptionKeyAssertion) (string, error) {
	if assertion == nil {
		return "", fmt.Errorf("missing encryption key assertion")
	}
	payload := map[string]any{
		"operation":             assertion.Operation,
		"version":               assertion.Version,
		"identity_did":          assertion.IdentityDID,
		"encryption_key_id":     assertion.EncryptionKeyID,
		"encryption_public_key": assertion.EncryptionPublicKey,
		"algorithm":             assertion.Algorithm,
		"created_at":            assertion.CreatedAt,
		"not_before":            assertion.NotBefore,
		"expires_at":            assertion.ExpiresAt,
	}
	if assertion.IdentityStableID != nil {
		payload["identity_stable_id"] = strings.TrimSpace(*assertion.IdentityStableID)
	}
	if strings.TrimSpace(assertion.Custody) != "" {
		payload["custody"] = strings.TrimSpace(assertion.Custody)
	}
	if assertion.PreviousEncryptionKeyID != nil && strings.TrimSpace(*assertion.PreviousEncryptionKeyID) != "" {
		payload["previous_encryption_key_id"] = strings.TrimSpace(*assertion.PreviousEncryptionKeyID)
	}
	return CanonicalJSONValue(payload)
}

func GenerateX25519Keypair() (*ecdh.PrivateKey, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate x25519 keypair: %w", err)
	}
	return priv, priv.PublicKey().Bytes(), nil
}

func SaveX25519PrivateKey(path string, priv *ecdh.PrivateKey) error {
	if priv == nil {
		return fmt.Errorf("missing x25519 private key")
	}
	return writePrivatePEM(privateKeyFile{Path: path, Kind: x25519PrivateKey, Bytes: priv.Bytes(), Mode: replaceKeyAtomically})
}

func LoadX25519PrivateKey(path string) (*ecdh.PrivateKey, error) {
	data, err := ReadPrivateKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	seed, err := parsePrivatePEM(data, x25519PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("%w in %s", err, path)
	}
	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("parse x25519 private key %s: %w", path, err)
	}
	return priv, nil
}

func BuildEncryptionKeyAssertion(
	signingKey ed25519.PrivateKey,
	identityDID string,
	identityStableID string,
	rawPublicKey []byte,
	previousEncryptionKeyID string,
	now time.Time,
) (*EncryptionKeyAssertion, error) {
	if signingKey == nil {
		return nil, fmt.Errorf("signing key is required")
	}
	return BuildEncryptionKeyAssertionWith(KeySigner(signingKey), identityDID, identityStableID, EncryptionKeyCustodySelf, rawPublicKey, previousEncryptionKeyID, now)
}

// personEncryptionKeyInfo is the HKDF info of a person's derived encryption
// keys (docs/e2e-messaging-contract.md, "A person's own encryption keys").
const personEncryptionKeyInfo = "aweb person encryption key v1"

// DerivePersonEncryptionKey is the X25519 key number counter, with custody, of
// the person whose Ed25519 signing key is signing: HKDF-SHA256 of the key's
// 32-byte seed, with no salt and the info "aweb person encryption key v1", a
// newline, the custody, a newline and the counter in decimal. A person's
// encryption keys are not stored: every machine that holds the signing key
// derives the same ones, and one derived key says nothing about the seed or
// about another key. A key that only the person holds ("self") and one that
// they share with a service ("hosted_custodial") are different keys for every
// number, so no machine publishes as the person's own a key that a service has.
func DerivePersonEncryptionKey(signing ed25519.PrivateKey, custody string, counter uint32) (*ecdh.PrivateKey, error) {
	if len(signing) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("a person's encryption key is derived from their Ed25519 signing key")
	}
	if err := requireEncryptionKeyCustody(custody); err != nil {
		return nil, err
	}
	raw, err := hkdf.Key(sha256.New, signing.Seed(), nil, personEncryptionKeyInfo+"\n"+custody+"\n"+strconv.FormatUint(uint64(counter), 10), 32)
	if err != nil {
		return nil, fmt.Errorf("derive a person's encryption key: %w", err)
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

func requireEncryptionKeyCustody(custody string) error {
	if custody != EncryptionKeyCustodySelf && custody != EncryptionKeyCustodyHosted {
		return fmt.Errorf("unsupported encryption key custody %q", custody)
	}
	return nil
}

// BuildEncryptionKeyAssertionWith is BuildEncryptionKeyAssertion for a key
// that signs through sign, which never yields it, and for the custody named:
// a person's own client signs both a key that only it holds ("self") and the
// key it shares with a service ("hosted_custodial"). The signature is
// verified against identityDID before the assertion is returned.
func BuildEncryptionKeyAssertionWith(
	sign IDCertificateSigner,
	identityDID string,
	identityStableID string,
	custody string,
	rawPublicKey []byte,
	previousEncryptionKeyID string,
	now time.Time,
) (*EncryptionKeyAssertion, error) {
	if sign == nil {
		return nil, fmt.Errorf("signing key is required")
	}
	identityDID = strings.TrimSpace(identityDID)
	if identityDID == "" {
		return nil, fmt.Errorf("identity did:key is required")
	}
	if err := requireEncryptionKeyCustody(custody); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC().Truncate(time.Second)
	keyID, err := ComputeEncryptionKeyID(rawPublicKey)
	if err != nil {
		return nil, err
	}
	assertion := &EncryptionKeyAssertion{
		Operation:           "publish_encryption_key",
		Version:             EncryptionKeyAssertionVersion,
		IdentityDID:         identityDID,
		Custody:             custody,
		EncryptionKeyID:     keyID,
		EncryptionPublicKey: base64.RawStdEncoding.EncodeToString(rawPublicKey),
		Algorithm:           EncryptionKeyAlgorithmX25519,
		CreatedAt:           now.Format(time.RFC3339),
		NotBefore:           now.Format(time.RFC3339),
		ExpiresAt:           now.Add(90 * 24 * time.Hour).Format(time.RFC3339),
	}
	if strings.TrimSpace(identityStableID) != "" {
		stableID := strings.TrimSpace(identityStableID)
		assertion.IdentityStableID = &stableID
	}
	if strings.TrimSpace(previousEncryptionKeyID) != "" {
		prev := strings.TrimSpace(previousEncryptionKeyID)
		assertion.PreviousEncryptionKeyID = &prev
	}
	payload, err := encryptionAssertionSignedPayload(assertion)
	if err != nil {
		return nil, err
	}
	signer, signature, err := sign([]byte(payload))
	if err != nil {
		return nil, err
	}
	if signer != identityDID {
		return nil, fmt.Errorf("identity did:key %s does not match signing key %s", identityDID, signer)
	}
	assertion.Signature = base64.RawStdEncoding.EncodeToString(signature)
	if err := VerifyEncryptionKeyAssertion(assertion, identityDID, strings.TrimSpace(identityStableID), now); err != nil {
		return nil, fmt.Errorf("the signed encryption key assertion does not verify: %w", err)
	}
	return assertion, nil
}

func SignEncryptionKeyAssertion(assertion *EncryptionKeyAssertion, signingKey ed25519.PrivateKey) error {
	if assertion == nil {
		return fmt.Errorf("missing encryption key assertion")
	}
	if signingKey == nil {
		return fmt.Errorf("signing key is required")
	}
	payload, err := encryptionAssertionSignedPayload(assertion)
	if err != nil {
		return err
	}
	assertion.Signature = signaturewire.SignStd(signingKey, []byte(payload))
	return nil
}

// VerifyEncryptionKeyAssertion verifies the identity-authorized encryption key
// assertion against the current identity signing did:key and stable id.
func VerifyEncryptionKeyAssertion(assertion *EncryptionKeyAssertion, currentDIDKey, stableID string, now time.Time) error {
	if assertion == nil {
		return fmt.Errorf("missing encryption key assertion")
	}
	if assertion.Operation != "publish_encryption_key" {
		return fmt.Errorf("encryption key assertion operation=%q", assertion.Operation)
	}
	if assertion.Version != EncryptionKeyAssertionVersion {
		return fmt.Errorf("unsupported encryption key assertion version %q", assertion.Version)
	}
	if assertion.Algorithm != EncryptionKeyAlgorithmX25519 {
		return fmt.Errorf("unsupported encryption key algorithm %q", assertion.Algorithm)
	}
	custody := strings.TrimSpace(assertion.Custody)
	if custody != "" && custody != EncryptionKeyCustodySelf && custody != EncryptionKeyCustodyHosted {
		return fmt.Errorf("unsupported encryption key custody %q", assertion.Custody)
	}
	currentDIDKey = strings.TrimSpace(currentDIDKey)
	if assertion.IdentityDID != currentDIDKey {
		return fmt.Errorf("encryption key assertion identity_did does not match current did:key")
	}
	if strings.TrimSpace(stableID) != "" {
		if assertion.IdentityStableID == nil || strings.TrimSpace(*assertion.IdentityStableID) != strings.TrimSpace(stableID) {
			return fmt.Errorf("encryption key assertion identity_stable_id does not match did:aw")
		}
	} else if assertion.IdentityStableID != nil {
		return fmt.Errorf("local encryption key assertions must omit identity_stable_id")
	}
	rawPub, err := base64.RawStdEncoding.DecodeString(assertion.EncryptionPublicKey)
	if err != nil {
		return fmt.Errorf("decode encryption_public_key: %w", err)
	}
	expectedKeyID, err := ComputeEncryptionKeyID(rawPub)
	if err != nil {
		return err
	}
	if assertion.EncryptionKeyID != expectedKeyID {
		return fmt.Errorf("encryption_key_id does not match encryption_public_key")
	}
	notBefore, err := parseContractTime(assertion.NotBefore)
	if err != nil {
		return fmt.Errorf("invalid not_before: %w", err)
	}
	expiresAt, err := parseContractTime(assertion.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid expires_at: %w", err)
	}
	createdAt, err := parseContractTime(assertion.CreatedAt)
	if err != nil {
		return fmt.Errorf("invalid created_at: %w", err)
	}
	if !expiresAt.After(notBefore) {
		return fmt.Errorf("expires_at must be after not_before")
	}
	if !now.IsZero() {
		if createdAt.After(now) {
			return fmt.Errorf("created_at must not be in the future")
		}
		if notBefore.After(now) {
			return fmt.Errorf("encryption key assertion is not active yet")
		}
		if !expiresAt.After(now) {
			return fmt.Errorf("encryption key assertion is expired")
		}
	}
	payload, err := encryptionAssertionSignedPayload(assertion)
	if err != nil {
		return err
	}
	pub, err := ExtractPublicKey(currentDIDKey)
	if err != nil {
		return fmt.Errorf("extract current did:key: %w", err)
	}
	sig, err := signaturewire.DecodeStd(assertion.Signature)
	if err != nil {
		return fmt.Errorf("decode encryption key assertion signature: %w", err)
	}
	if !signaturewire.Verify(signaturewire.Proof{PublicKey: pub, Payload: []byte(payload), Signature: sig}) {
		return fmt.Errorf("invalid encryption key assertion signature")
	}
	return nil
}

func parseContractTime(value string) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}
