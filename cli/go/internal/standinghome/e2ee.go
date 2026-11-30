package standinghome

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/atomicfile"
)

const (
	// KeyringFile lists the home's X25519 encryption keys: the active one and
	// the archived ones that still open what was sealed to them (B9 §3.1).
	KeyringFile = "e2ee-keyring.json"
	// EncryptionKeysDir holds one private key and one signed assertion per key
	// ID. Only the files the keyring names are ever read.
	EncryptionKeysDir = "e2ee-keys"

	maxKeyringBytes   = 256 * 1024
	maxAssertionBytes = 16 * 1024
)

// keyFileName is the only shape a keyring may name: a file directly inside
// EncryptionKeysDir, so a keyring can never point outside it.
var keyFileName = regexp.MustCompile(`^sha256-[A-Za-z0-9_-]+\.(x25519\.key|assertion\.json)$`)

var keyIDUnsafe = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

type keyring struct {
	ActiveKeyID string       `json:"active_key_id"`
	Keys        []keyringKey `json:"keys"`
}

type keyringKey struct {
	KeyID       string `json:"key_id"`
	PublicKey   string `json:"public_key"`
	PrivateKey  string `json:"private_key"`
	Assertion   string `json:"assertion"`
	CreatedAt   string `json:"created_at"`
	NotBefore   string `json:"not_before"`
	ExpiresAt   string `json:"expires_at"`
	PublishedAt string `json:"published_at,omitempty"`
}

// Bound is the identity a home's signing key is bound to: its did:key and,
// for a registered identity, its did:aw. Create holds it from its bound
// attempt before identity.json exists; later callers read it from
// identity.json.
type Bound struct {
	DIDKey string
	DIDAW  string
}

// EncryptionKey is one of the home's X25519 keys with the assertion that
// publishes it.
type EncryptionKey struct {
	Assertion *awid.EncryptionKeyAssertion
	Private   *ecdh.PrivateKey
}

// AddEncryptionKey makes a new X25519 key the home's active encryption key.
// signing must be the key bound's did:key names; it signs the key's
// assertion, which names the previous active key. The private key is written exclusively and
// synced, then its assertion, then the keyring, so a crash leaves at most an
// unreferenced file that nothing reads. All of this is local: the caller holds
// the home lock, and publishes the assertion after releasing it.
func AddEncryptionKey(root string, signing ed25519.PrivateKey, bound Bound, now time.Time) (*awid.EncryptionKeyAssertion, error) {
	ring, err := loadKeyring(root)
	if errors.Is(err, os.ErrNotExist) {
		ring = keyring{}
	} else if err != nil {
		return nil, err
	}
	priv, public, err := awid.GenerateX25519Keypair()
	if err != nil {
		return nil, err
	}
	assertion, err := awid.BuildEncryptionKeyAssertion(signing, bound.DIDKey, bound.DIDAW, public, ring.ActiveKeyID, now)
	if err != nil {
		return nil, fmt.Errorf("add an encryption key to %s: %w", filepath.ToSlash(root), err)
	}
	base := keyFileBase(assertion.EncryptionKeyID)
	record := keyringKey{
		KeyID:      assertion.EncryptionKeyID,
		PublicKey:  assertion.EncryptionPublicKey,
		PrivateKey: base + ".x25519.key",
		Assertion:  base + ".assertion.json",
		CreatedAt:  assertion.CreatedAt,
		NotBefore:  assertion.NotBefore,
		ExpiresAt:  assertion.ExpiresAt,
	}
	dir := filepath.Join(root, EncryptionKeysDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := awid.SaveX25519PrivateKeyExclusive(filepath.Join(dir, record.PrivateKey), priv); err != nil {
		return nil, err
	}
	data, err := json.Marshal(assertion)
	if err != nil {
		return nil, err
	}
	if err := atomicfile.WriteExclusive(filepath.Join(dir, record.Assertion), append(data, '\n'), 0o600); err != nil {
		return nil, err
	}
	ring.ActiveKeyID = record.KeyID
	ring.Keys = append(ring.Keys, record)
	data, err = json.MarshalIndent(ring, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := atomicfile.Write(filepath.Join(root, KeyringFile), append(data, '\n'), 0o600); err != nil {
		return nil, err
	}
	return assertion, nil
}

// LoadActiveEncryptionKey reads the key the home seals new messages for.
func LoadActiveEncryptionKey(root string) (EncryptionKey, error) {
	ring, err := loadKeyring(root)
	if err != nil {
		return EncryptionKey{}, err
	}
	if ring.ActiveKeyID == "" {
		return EncryptionKey{}, fmt.Errorf("the keyring of %s has no active key", filepath.ToSlash(root))
	}
	return loadKey(root, ring, ring.ActiveKeyID)
}

// LoadEncryptionKey reads the key with exactly keyID, active or archived, as
// a wrap names it.
func LoadEncryptionKey(root, keyID string) (EncryptionKey, error) {
	ring, err := loadKeyring(root)
	if err != nil {
		return EncryptionKey{}, err
	}
	return loadKey(root, ring, keyID)
}

func loadKeyring(root string) (keyring, error) {
	data, err := readRecord(filepath.Join(root, KeyringFile), maxKeyringBytes)
	if err != nil {
		return keyring{}, fmt.Errorf("read the keyring of %s: %w", filepath.ToSlash(root), err)
	}
	var ring keyring
	if err := json.Unmarshal(data, &ring); err != nil {
		return keyring{}, fmt.Errorf("read the keyring of %s: %w", filepath.ToSlash(root), err)
	}
	return ring, nil
}

func loadKey(root string, ring keyring, keyID string) (EncryptionKey, error) {
	var record *keyringKey
	for i := range ring.Keys {
		if ring.Keys[i].KeyID == keyID {
			record = &ring.Keys[i]
			break
		}
	}
	if record == nil {
		return EncryptionKey{}, fmt.Errorf("the keyring of %s has no key %s", filepath.ToSlash(root), keyID)
	}
	if !keyFileName.MatchString(record.PrivateKey) || !keyFileName.MatchString(record.Assertion) {
		return EncryptionKey{}, fmt.Errorf("the keyring of %s names a file outside %s for key %s", filepath.ToSlash(root), EncryptionKeysDir, keyID)
	}
	dir := filepath.Join(root, EncryptionKeysDir)
	keyPath := filepath.Join(dir, record.PrivateKey)
	if info, err := os.Lstat(keyPath); err != nil {
		return EncryptionKey{}, err
	} else if !info.Mode().IsRegular() {
		return EncryptionKey{}, fmt.Errorf("%s is not a regular file", filepath.ToSlash(keyPath))
	}
	priv, err := awid.LoadX25519PrivateKey(keyPath)
	if err != nil {
		return EncryptionKey{}, err
	}
	data, err := readRecord(filepath.Join(dir, record.Assertion), maxAssertionBytes)
	if err != nil {
		return EncryptionKey{}, err
	}
	var assertion awid.EncryptionKeyAssertion
	if err := json.Unmarshal(data, &assertion); err != nil {
		return EncryptionKey{}, fmt.Errorf("read the assertion of key %s: %w", keyID, err)
	}
	if assertion.EncryptionKeyID != keyID {
		return EncryptionKey{}, fmt.Errorf("the assertion of key %s names key %s", keyID, assertion.EncryptionKeyID)
	}
	if actual, err := awid.ComputeEncryptionKeyID(priv.PublicKey().Bytes()); err != nil || actual != keyID {
		return EncryptionKey{}, fmt.Errorf("the private key filed for %s is not that key", keyID)
	}
	return EncryptionKey{Assertion: &assertion, Private: priv}, nil
}

// keyFileBase names a key's files after its ID, with only filename-safe
// characters.
func keyFileBase(keyID string) string {
	return "sha256-" + keyIDUnsafe.ReplaceAllString(strings.TrimPrefix(keyID, "sha256:"), "_")
}
