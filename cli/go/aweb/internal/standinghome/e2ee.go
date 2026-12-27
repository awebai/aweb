package standinghome

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

const (
	// KeyringFile is aw's encryption state file: the active X25519 key and the
	// archived ones (awconfig.EncryptionKeyState).
	KeyringFile = "encryption.yaml"
	// EncryptionKeysDir is aw's directory of private keys and their signed
	// assertions, one pair per key ID.
	EncryptionKeysDir = "encryption-keys"

	maxPrivateKeyBytes = 4 * 1024
	maxAssertionBytes  = 16 * 1024

	// rotationClockBudget is aw's: how long a rotation waits for the clock to
	// pass the active key's second.
	rotationClockBudget = 3 * time.Second
)

// Bound is the identity a home's signing key is bound to: its did:key and,
// for a registered identity, its did:aw. Create holds it before identity.yaml
// exists; later callers read it from identity.yaml.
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

// AddEncryptionKey makes a new X25519 key the home's active encryption key, as
// aw's key setup and rotation do (cli/go/cmd/aw/id_encryption_key.go:615-688):
// a rotation waits for the clock to pass the active key's second, the key is
// signed for bound and names the previous active key, and the key, its
// assertion and the state are written in aw's format. It differs from aw only
// in refusing a linked key directory (install 625e7bb4). All of it is local:
// the caller holds the home lock and publishes the assertion after releasing
// it.
func AddEncryptionKey(ctx context.Context, root string, signing ed25519.PrivateKey, bound Bound, clock func() time.Time) (*awid.EncryptionKeyAssertion, error) {
	statePath := filepath.Join(root, KeyringFile)
	state, err := awconfig.LoadEncryptionKeyStateFrom(statePath)
	if errors.Is(err, os.ErrNotExist) {
		state = &awconfig.EncryptionKeyState{}
	} else if err != nil {
		return nil, err
	}
	now := clock().UTC()
	previousKeyID := ""
	if active := state.ActiveRecord(); active != nil {
		previousKeyID = active.KeyID
		if now, err = rotationCreatedAt(ctx, root, active, clock); err != nil {
			return nil, err
		}
	}
	priv, rawPublic, err := awid.GenerateX25519Keypair()
	if err != nil {
		return nil, err
	}
	assertion, err := awid.BuildEncryptionKeyAssertion(signing, strings.TrimSpace(bound.DIDKey), strings.TrimSpace(bound.DIDAW), rawPublic, previousKeyID, now)
	if err != nil {
		return nil, err
	}
	if _, err := keyDirectory(root, true); err != nil {
		return nil, err
	}
	record := awconfig.EncryptionKeyRecord{
		KeyID:          assertion.EncryptionKeyID,
		PublicKey:      assertion.EncryptionPublicKey,
		PrivateKeyPath: keyFilePath(assertion.EncryptionKeyID),
		AssertionPath:  assertionFilePath(assertion.EncryptionKeyID),
		CreatedAt:      assertion.CreatedAt,
		NotBefore:      assertion.NotBefore,
		ExpiresAt:      assertion.ExpiresAt,
	}
	if err := awid.SaveX25519PrivateKey(filepath.Join(root, record.PrivateKeyPath), priv); err != nil {
		return nil, err
	}
	if err := saveAssertion(root, &record, assertion); err != nil {
		return nil, err
	}
	state.ActiveKeyID = record.KeyID
	state.UpsertRecord(record)
	if err := awconfig.SaveEncryptionKeyStateTo(statePath, state); err != nil {
		return nil, err
	}
	return assertion, nil
}

// RebindEncryptionKey re-signs the active key's assertion for bound, keeping
// the key itself, as aw refreshes a key whose assertion names another
// identity binding (cli/go/cmd/aw/id_encryption_key.go:691-726
// rebindLocalEncryptionKeyRecord). The re-signed assertion has not been
// published, so published_at is cleared. The caller holds the home lock.
func RebindEncryptionKey(root string, signing ed25519.PrivateKey, bound Bound, now time.Time) (*awid.EncryptionKeyAssertion, error) {
	statePath := filepath.Join(root, KeyringFile)
	state, err := awconfig.LoadEncryptionKeyStateFrom(statePath)
	if err != nil {
		return nil, err
	}
	record := state.ActiveRecord()
	if record == nil {
		return nil, errors.New("cannot rebind: the home has no active encryption key")
	}
	key, err := loadKey(root, record)
	if err != nil {
		return nil, err
	}
	previousKeyID := ""
	if key.Assertion.PreviousEncryptionKeyID != nil {
		previousKeyID = strings.TrimSpace(*key.Assertion.PreviousEncryptionKeyID)
	}
	assertion, err := awid.BuildEncryptionKeyAssertion(signing, strings.TrimSpace(bound.DIDKey), strings.TrimSpace(bound.DIDAW), key.Private.PublicKey().Bytes(), previousKeyID, now.UTC())
	if err != nil {
		return nil, err
	}
	if assertion.EncryptionKeyID != record.KeyID {
		return nil, errors.New("re-signed E2E assertion changed the active encryption key id")
	}
	if err := saveAssertion(root, record, assertion); err != nil {
		return nil, err
	}
	next := *record
	next.PublicKey = assertion.EncryptionPublicKey
	next.CreatedAt, next.NotBefore, next.ExpiresAt = assertion.CreatedAt, assertion.NotBefore, assertion.ExpiresAt
	next.PublishedAt = ""
	state.UpsertRecord(next)
	if err := awconfig.SaveEncryptionKeyStateTo(statePath, state); err != nil {
		return nil, err
	}
	return assertion, nil
}

// RecordEncryptionKeyPublished records, as aw's published_at, that assertion
// was published at. It is recorded only while assertion is still the active
// key's saved assertion: a key rotated or re-signed while it was being
// published is refused, and the next command publishes the current one. The
// caller holds the home lock.
func RecordEncryptionKeyPublished(root string, assertion *awid.EncryptionKeyAssertion, at time.Time) error {
	statePath := filepath.Join(root, KeyringFile)
	state, err := awconfig.LoadEncryptionKeyStateFrom(statePath)
	if err != nil {
		return err
	}
	record := state.ActiveRecord()
	if record == nil || record.KeyID != assertion.EncryptionKeyID {
		return fmt.Errorf("the active encryption key of %s changed while it was published", filepath.ToSlash(root))
	}
	saved, err := loadAssertion(root, record)
	if err != nil {
		return err
	}
	if saved.Signature != assertion.Signature {
		return fmt.Errorf("the encryption key assertion of %s changed while it was published", filepath.ToSlash(root))
	}
	next := *record
	next.PublishedAt = at.UTC().Format(time.RFC3339)
	state.UpsertRecord(next)
	return awconfig.SaveEncryptionKeyStateTo(statePath, state)
}

// Renewal is aw's (cli/go/cmd/aw/encryption_renewal.go): an assertion
// expiring within the renewal window is re-signed for another
// encryptionAssertionLifetime, at most once per failure backoff.
const (
	encryptionAssertionRenewalWindow  = 14 * 24 * time.Hour
	encryptionAssertionFailureBackoff = time.Hour
	encryptionAssertionLifetime       = 90 * 24 * time.Hour
)

// Renewal is a renewed assertion of the active key, signed and not yet saved,
// with the signature of the assertion it renews.
type Renewal struct {
	Assertion *awid.EncryptionKeyAssertion
	Renews    string
}

// RenewalDue reports whether assertion expires within the renewal window,
// and the time to verify it as of: now, or just before its expiry when it has
// expired, so that an expired assertion of the right key can be renewed.
func RenewalDue(assertion *awid.EncryptionKeyAssertion, now time.Time) (due bool, verifyAt time.Time, err error) {
	expiry, err := time.Parse(time.RFC3339Nano, assertion.ExpiresAt)
	if err != nil {
		return false, time.Time{}, err
	}
	if !expiry.After(now) {
		return true, expiry.Add(-time.Nanosecond), nil
	}
	return !expiry.After(now.Add(encryptionAssertionRenewalWindow)), now, nil
}

// PrepareRenewal is the local half of aw's
// renewIdentityEncryptionAssertionWithBackoff
// (cli/go/cmd/aw/encryption_renewal.go:26-109): when the active assertion
// expires within the renewal window, and, unless force, no attempt was made
// within the backoff, it is re-signed for a new window, copying every other
// signed field, and the attempt is recorded before any publication. It
// returns nil when nothing is due, including when the home has no keyring.
// The assertion must be the key's, for this identity, as of just before its
// expiry. The caller holds the home lock, publishes the renewal without it,
// and then saves it with SaveRenewal.
func PrepareRenewal(root string, signing ed25519.PrivateKey, did, stableID string, force bool, now time.Time) (*Renewal, error) {
	statePath := filepath.Join(root, KeyringFile)
	state, err := awconfig.LoadEncryptionKeyStateFrom(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	record := state.ActiveRecord()
	if record == nil {
		return nil, nil
	}
	if !force {
		if last, err := time.Parse(time.RFC3339Nano, record.LastRenewalAttempt); err == nil && now.Before(last.Add(encryptionAssertionFailureBackoff)) {
			return nil, nil
		}
	}
	key, err := loadKey(root, record)
	if err != nil {
		return nil, err
	}
	due, at, err := RenewalDue(key.Assertion, now)
	if err != nil || !due {
		return nil, err
	}
	if err := awid.VerifyEncryptionKeyAssertion(key.Assertion, did, stableID, at); err != nil {
		return nil, err
	}
	if awid.ComputeDIDKey(signing.Public().(ed25519.PublicKey)) != did {
		return nil, errors.New("identity signing key does not match assertion identity")
	}
	renewed := *key.Assertion
	start := now.UTC().Truncate(time.Second)
	renewed.CreatedAt = start.Format(time.RFC3339)
	renewed.NotBefore = renewed.CreatedAt
	renewed.ExpiresAt = start.Add(encryptionAssertionLifetime).Format(time.RFC3339)
	if err := awid.SignEncryptionKeyAssertion(&renewed, signing); err != nil {
		return nil, err
	}
	next := *record
	next.LastRenewalAttempt = start.Format(time.RFC3339)
	state.UpsertRecord(next)
	if err := awconfig.SaveEncryptionKeyStateTo(statePath, state); err != nil {
		return nil, err
	}
	return &Renewal{Assertion: &renewed, Renews: key.Assertion.Signature}, nil
}

// SaveRenewal saves a published renewal as the active key's assertion and
// records it published at, as aw does once its renewal is published. It is
// saved only while the assertion it renews is still the active key's: a key
// rotated or re-signed while the renewal was published is refused. The caller
// holds the home lock.
func SaveRenewal(root string, renewal *Renewal, at time.Time) error {
	statePath := filepath.Join(root, KeyringFile)
	state, err := awconfig.LoadEncryptionKeyStateFrom(statePath)
	if err != nil {
		return err
	}
	record := state.ActiveRecord()
	if record == nil || record.KeyID != renewal.Assertion.EncryptionKeyID {
		return fmt.Errorf("the active encryption key of %s changed while its renewal was published", filepath.ToSlash(root))
	}
	saved, err := loadAssertion(root, record)
	if err != nil {
		return err
	}
	if saved.Signature != renewal.Renews {
		return fmt.Errorf("the encryption key assertion of %s changed while its renewal was published", filepath.ToSlash(root))
	}
	if err := saveAssertion(root, record, renewal.Assertion); err != nil {
		return err
	}
	next := *record
	next.CreatedAt, next.NotBefore, next.ExpiresAt = renewal.Assertion.CreatedAt, renewal.Assertion.NotBefore, renewal.Assertion.ExpiresAt
	next.PublishedAt = at.UTC().Format(time.RFC3339)
	next.LastRenewalAttempt = ""
	state.UpsertRecord(next)
	return awconfig.SaveEncryptionKeyStateTo(statePath, state)
}

// saveAssertion writes assertion as record's assertion file, in aw's format.
func saveAssertion(root string, record *awconfig.EncryptionKeyRecord, assertion *awid.EncryptionKeyAssertion) error {
	if record.AssertionPath != assertionFilePath(record.KeyID) {
		return fmt.Errorf("the encryption state of %s names another assertion than key %s's own", filepath.ToSlash(root), record.KeyID)
	}
	if _, err := keyDirectory(root, false); err != nil {
		return err
	}
	data, err := json.MarshalIndent(assertion, "", "  ")
	if err != nil {
		return err
	}
	return awid.AtomicWriteFile(filepath.Join(root, record.AssertionPath), append(data, '\n'))
}

// rotationCreatedAt is aw's (cli/go/cmd/aw/id_encryption_key.go:615-643): a
// rotation must be strictly newer, at whole-second resolution, than the key it
// replaces, so it waits up to rotationClockBudget for the clock to pass the
// predecessor's created_at.
func rotationCreatedAt(ctx context.Context, root string, predecessor *awconfig.EncryptionKeyRecord, clock func() time.Time) (time.Time, error) {
	predecessorCreatedAt := strings.TrimSpace(predecessor.CreatedAt)
	if assertion, err := loadAssertion(root, predecessor); err == nil {
		predecessorCreatedAt = strings.TrimSpace(assertion.CreatedAt)
	}
	after, err := time.Parse(time.RFC3339, predecessorCreatedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("current E2E encryption key %s has no readable created_at (%q): %w", predecessor.KeyID, predecessorCreatedAt, err)
	}
	return RotationTime(ctx, after, clock)
}

// RotationTime is the creation time of a key that replaces one created at
// predecessor: the clock's, once it is past that second, waited for up to
// rotationClockBudget. A key held in a home and a person's derived key rotate
// by this one rule.
func RotationTime(ctx context.Context, predecessor time.Time, clock func() time.Time) (time.Time, error) {
	after := predecessor.UTC().Truncate(time.Second)
	deadline := time.NewTimer(rotationClockBudget)
	defer deadline.Stop()
	for {
		now := clock().UTC()
		if err := ctx.Err(); err != nil {
			return time.Time{}, err
		}
		if now.Truncate(time.Second).After(after) {
			return now, nil
		}
		select {
		case <-ctx.Done():
			return time.Time{}, ctx.Err()
		case <-deadline.C:
			return time.Time{}, fmt.Errorf("cannot rotate: the clock reads %s, not after the current E2E encryption key's created_at %s; a rotation must be strictly newer than the key it replaces", now.Format(time.RFC3339), after.Format(time.RFC3339))
		case <-time.After(max(time.Until(now.Truncate(time.Second).Add(time.Second)), 0) + 10*time.Millisecond):
		}
	}
}

// LoadActiveEncryptionKey reads the key the home seals new messages for.
func LoadActiveEncryptionKey(root string) (EncryptionKey, error) {
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, KeyringFile))
	if err != nil {
		return EncryptionKey{}, err
	}
	record := state.ActiveRecord()
	if record == nil {
		return EncryptionKey{}, fmt.Errorf("the encryption state of %s: %w", filepath.ToSlash(root), ErrNoActiveEncryptionKey)
	}
	return loadKey(root, record)
}

// ErrNoActiveEncryptionKey is a valid keyring that names no active key, aw's
// "no active encryption key in state": reads go without decryption, and
// setup creates the key (cli/go/cmd/aw/mail.go:640-645,
// id_encryption_key.go:239-276).
var ErrNoActiveEncryptionKey = errors.New("has no active key")

// LoadEncryptionKey reads the key with exactly keyID, active or archived, as a
// wrap names it.
func LoadEncryptionKey(root, keyID string) (EncryptionKey, error) {
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, KeyringFile))
	if err != nil {
		return EncryptionKey{}, err
	}
	record := state.RecordForKeyID(keyID)
	if record == nil {
		return EncryptionKey{}, fmt.Errorf("the encryption state of %s has no key %s", filepath.ToSlash(root), keyID)
	}
	return loadKey(root, record)
}

// loadKey reads a record's key and assertion only from their own exact paths
// inside the home's key directory, through the record reader, so a linked
// file, a linked directory or a path outside the home is refused
// (install 625e7bb4).
func loadKey(root string, record *awconfig.EncryptionKeyRecord) (EncryptionKey, error) {
	if record.PrivateKeyPath != keyFilePath(record.KeyID) || record.AssertionPath != assertionFilePath(record.KeyID) {
		return EncryptionKey{}, fmt.Errorf("the encryption state of %s names other files than key %s's own", filepath.ToSlash(root), record.KeyID)
	}
	if _, err := keyDirectory(root, false); err != nil {
		return EncryptionKey{}, err
	}
	data, err := readRecord(filepath.Join(root, record.PrivateKeyPath), maxPrivateKeyBytes)
	if err != nil {
		return EncryptionKey{}, err
	}
	priv, err := parseX25519Key(data)
	if err != nil {
		return EncryptionKey{}, fmt.Errorf("read the private key of %s: %w", record.KeyID, err)
	}
	assertion, err := loadAssertion(root, record)
	if err != nil {
		return EncryptionKey{}, err
	}
	// The file must hold the key its ID names, and the assertion must publish
	// that key, so a wrap's key ID selects the actual key
	// (docs/e2e-messaging-contract.md:215-228, 256-260; install 58bc801b).
	public := priv.PublicKey().Bytes()
	if derived, err := awid.ComputeEncryptionKeyID(public); err != nil || derived != record.KeyID {
		return EncryptionKey{}, fmt.Errorf("the private key filed for %s is not that key", record.KeyID)
	}
	if assertion.EncryptionKeyID != record.KeyID || assertion.EncryptionPublicKey != base64.RawStdEncoding.EncodeToString(public) {
		return EncryptionKey{}, fmt.Errorf("the assertion filed for %s is not for that key", record.KeyID)
	}
	return EncryptionKey{Assertion: assertion, Private: priv}, nil
}

func loadAssertion(root string, record *awconfig.EncryptionKeyRecord) (*awid.EncryptionKeyAssertion, error) {
	if record.AssertionPath != assertionFilePath(record.KeyID) {
		return nil, fmt.Errorf("the encryption state of %s names another assertion than key %s's own", filepath.ToSlash(root), record.KeyID)
	}
	data, err := readRecord(filepath.Join(root, record.AssertionPath), maxAssertionBytes)
	if err != nil {
		return nil, err
	}
	var assertion awid.EncryptionKeyAssertion
	if err := json.Unmarshal(data, &assertion); err != nil {
		return nil, fmt.Errorf("parse the assertion of key %s: %w", record.KeyID, err)
	}
	return &assertion, nil
}

// EncryptionKeyFiles are the absolute paths of key keyID's private key and
// assertion in the home, as aw files them.
func EncryptionKeyFiles(root, keyID string) (privateKey, assertion string) {
	return filepath.Join(root, keyFilePath(keyID)), filepath.Join(root, assertionFilePath(keyID))
}

// keyFilePath and assertionFilePath are aw's paths for a key ID, relative to an
// external identity home, as aw records them there.
func keyFilePath(keyID string) string {
	return strings.TrimPrefix(awconfig.WorktreeEncryptionPrivateKeyRelativePath(keyID), ".aw/")
}

func assertionFilePath(keyID string) string {
	return strings.TrimPrefix(awconfig.WorktreeEncryptionAssertionRelativePath(keyID), ".aw/")
}

// keyDirectory is the home's own key directory: a real directory, never a
// link, so no key is read from or written outside the home (install 625e7bb4).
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
