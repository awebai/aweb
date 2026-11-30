package standinghome

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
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

	maxKeyringBytes    = 256 * 1024
	maxAssertionBytes  = 16 * 1024
	maxPrivateKeyBytes = 4 * 1024

	privateKeySuffix = ".x25519.key"
	assertionSuffix  = ".assertion.json"
)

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
// assertion, which names the previous active key. A rotation is strictly
// later, at whole-second resolution, than the active key's assertion. The
// candidate keyring is checked against the reader's limit before any file is
// written. Then the private key is written exclusively and synced, then its
// assertion, then the keyring, so a crash leaves at most an unreferenced file
// that nothing reads. All of this is local: the caller holds the home lock,
// and publishes the assertion after releasing it.
func AddEncryptionKey(root string, signing ed25519.PrivateKey, bound Bound, now time.Time) (*awid.EncryptionKeyAssertion, error) {
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second)
	ring, err := loadKeyring(root)
	if errors.Is(err, os.ErrNotExist) {
		ring = keyring{}
	} else if err != nil {
		return nil, err
	}
	if ring.ActiveKeyID != "" {
		active := ring.record(ring.ActiveKeyID)
		if active == nil {
			return nil, fmt.Errorf("the keyring of %s names an active key it does not hold", filepath.ToSlash(root))
		}
		previous, err := time.Parse(time.RFC3339, active.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("the active key of %s has no valid created_at: %w", filepath.ToSlash(root), err)
		}
		if !now.After(previous) {
			return nil, fmt.Errorf("a new encryption key for %s must be later than the active key's %s", filepath.ToSlash(root), active.CreatedAt)
		}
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
		PrivateKey: base + privateKeySuffix,
		Assertion:  base + assertionSuffix,
		CreatedAt:  assertion.CreatedAt,
		NotBefore:  assertion.NotBefore,
		ExpiresAt:  assertion.ExpiresAt,
	}
	ring.ActiveKeyID = record.KeyID
	ring.Keys = append(ring.Keys, record)
	ringData, err := json.MarshalIndent(ring, "", "  ")
	if err != nil {
		return nil, err
	}
	ringData = append(ringData, '\n')
	if len(ringData) > maxKeyringBytes {
		return nil, fmt.Errorf("the keyring of %s would be larger than %d bytes; it is left as it is", filepath.ToSlash(root), maxKeyringBytes)
	}
	assertionData, err := json.Marshal(assertion)
	if err != nil {
		return nil, err
	}
	dir, err := keyDirectory(root, true)
	if err != nil {
		return nil, err
	}
	if err := awid.SaveX25519PrivateKeyExclusive(filepath.Join(dir, record.PrivateKey), priv); err != nil {
		return nil, err
	}
	if err := atomicfile.WriteExclusive(filepath.Join(dir, record.Assertion), append(assertionData, '\n'), 0o600); err != nil {
		return nil, err
	}
	if err := atomicfile.Write(filepath.Join(root, KeyringFile), ringData, 0o600); err != nil {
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

func (ring keyring) record(keyID string) *keyringKey {
	for i := range ring.Keys {
		if ring.Keys[i].KeyID == keyID {
			return &ring.Keys[i]
		}
	}
	return nil
}

func loadKey(root string, ring keyring, keyID string) (EncryptionKey, error) {
	record := ring.record(keyID)
	if record == nil {
		return EncryptionKey{}, fmt.Errorf("the keyring of %s has no key %s", filepath.ToSlash(root), keyID)
	}
	base := keyFileBase(keyID)
	if record.PrivateKey != base+privateKeySuffix || record.Assertion != base+assertionSuffix {
		return EncryptionKey{}, fmt.Errorf("the keyring of %s names other files than key %s's own", filepath.ToSlash(root), keyID)
	}
	dir, err := keyDirectory(root, false)
	if err != nil {
		return EncryptionKey{}, err
	}
	keyData, err := readRecord(filepath.Join(dir, record.PrivateKey), maxPrivateKeyBytes)
	if err != nil {
		return EncryptionKey{}, err
	}
	priv, err := awid.ParseX25519PrivateKey(keyData)
	if err != nil {
		return EncryptionKey{}, fmt.Errorf("read the private key of %s: %w", keyID, err)
	}
	data, err := readRecord(filepath.Join(dir, record.Assertion), maxAssertionBytes)
	if err != nil {
		return EncryptionKey{}, err
	}
	var assertion awid.EncryptionKeyAssertion
	if err := json.Unmarshal(data, &assertion); err != nil {
		return EncryptionKey{}, fmt.Errorf("read the assertion of key %s: %w", keyID, err)
	}
	public := priv.PublicKey().Bytes()
	if actual, err := awid.ComputeEncryptionKeyID(public); err != nil || actual != keyID {
		return EncryptionKey{}, fmt.Errorf("the private key filed for %s is not that key", keyID)
	}
	if assertion.EncryptionKeyID != keyID || assertion.EncryptionPublicKey != base64.RawStdEncoding.EncodeToString(public) {
		return EncryptionKey{}, fmt.Errorf("the assertion filed for %s is not for that key", keyID)
	}
	return EncryptionKey{Assertion: &assertion, Private: priv}, nil
}

// keyDirectory is the home's own key directory: a real directory, never a
// link, so no key is read from or written outside the home.
func keyDirectory(root string, create bool) (string, error) {
	dir := filepath.Join(root, EncryptionKeysDir)
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) && create {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return "", err
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s is not a directory of this home", filepath.ToSlash(dir))
	}
	return dir, nil
}

// keyFileBase names a key's files after its ID, with only filename-safe
// characters.
func keyFileBase(keyID string) string {
	return "sha256-" + keyIDUnsafe.ReplaceAllString(strings.TrimPrefix(keyID, "sha256:"), "_")
}
