package standinghome

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

func makeSigningHome(t *testing.T) (string, ed25519.PrivateKey, Bound) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bound := Bound{DIDKey: awid.ComputeDIDKey(pub), DIDAW: "did:aw:example"}
	root := filepath.Join(canonicalTempDir(t), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	return root, priv, bound
}

var keyTime = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func fixedClock(at time.Time) func() time.Time { return func() time.Time { return at } }

func addKey(t *testing.T, root string, signing ed25519.PrivateKey, bound Bound, at time.Time) *awid.EncryptionKeyAssertion {
	t.Helper()
	assertion, err := AddEncryptionKey(context.Background(), root, signing, bound, fixedClock(at))
	if err != nil {
		t.Fatal(err)
	}
	return assertion
}

// The first key is written in aw's format: aw's state file, read by aw's own
// loader, names a key file and an assertion inside encryption-keys/.
func TestAddEncryptionKeyWritesAwsFormat(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	assertion := addKey(t, root, signing, bound, keyTime)
	if err := awid.VerifyEncryptionKeyAssertion(assertion, bound.DIDKey, bound.DIDAW, keyTime); err != nil {
		t.Fatalf("the assertion does not verify for the bound identity: %v", err)
	}

	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, KeyringFile))
	if err != nil {
		t.Fatalf("aw's loader cannot read the keyring: %v", err)
	}
	record := state.ActiveRecord()
	if record == nil || record.KeyID != assertion.EncryptionKeyID {
		t.Fatalf("active record %+v", record)
	}
	wantKey := strings.TrimPrefix(awconfig.WorktreeEncryptionPrivateKeyRelativePath(record.KeyID), ".aw/")
	wantAssertion := strings.TrimPrefix(awconfig.WorktreeEncryptionAssertionRelativePath(record.KeyID), ".aw/")
	if record.PrivateKeyPath != wantKey || record.AssertionPath != wantAssertion {
		t.Fatalf("paths %q and %q, want aw's %q and %q", record.PrivateKeyPath, record.AssertionPath, wantKey, wantAssertion)
	}
	priv, err := awid.LoadX25519PrivateKey(filepath.Join(root, record.PrivateKeyPath))
	if err != nil {
		t.Fatalf("aw's key loader cannot read the key: %v", err)
	}

	active, err := LoadActiveEncryptionKey(root)
	if err != nil {
		t.Fatal(err)
	}
	if !active.Private.Equal(priv) || active.Assertion.Signature != assertion.Signature {
		t.Fatalf("the active key read back is not the one written")
	}
	home, err := Resolve(canonicalTempDir(t), ptr(root))
	if err != nil || home.State != StateStanding {
		t.Fatalf("a home with a keyring resolves as %+v, %v", home, err)
	}
}

// A rotation archives the previous key, which still opens what was sealed to
// it, and names it in its assertion.
func TestAddEncryptionKeyArchivesThePreviousKey(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	first := addKey(t, root, signing, bound, keyTime)
	second := addKey(t, root, signing, bound, keyTime.Add(time.Hour))
	if second.PreviousEncryptionKeyID == nil || *second.PreviousEncryptionKeyID != first.EncryptionKeyID {
		t.Fatalf("the new key names previous %v, want %q", second.PreviousEncryptionKeyID, first.EncryptionKeyID)
	}
	active, err := LoadActiveEncryptionKey(root)
	if err != nil || active.Assertion.EncryptionKeyID != second.EncryptionKeyID {
		t.Fatalf("active %+v, %v", active.Assertion, err)
	}
	archived, err := LoadEncryptionKey(root, first.EncryptionKeyID)
	if err != nil || archived.Assertion.EncryptionKeyID != first.EncryptionKeyID {
		t.Fatalf("archived %+v, %v", archived.Assertion, err)
	}
}

// As in aw, a rotation waits for the clock to pass the active key's second.
// A clock that never passes it refuses with the keyring unchanged.
func TestAddEncryptionKeyRotatesOnlyAfterTheActiveKeysSecond(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	first := addKey(t, root, signing, bound, keyTime)
	before, err := os.ReadFile(filepath.Join(root, KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddEncryptionKey(context.Background(), root, signing, bound, fixedClock(keyTime.Add(500*time.Millisecond))); err == nil {
		t.Fatal("rotated within the active key's second")
	}
	after, err := os.ReadFile(filepath.Join(root, KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("a refused rotation changed the keyring")
	}

	calls := 0
	advancing := func() time.Time {
		calls++
		if calls == 1 {
			return keyTime
		}
		return keyTime.Add(time.Second)
	}
	second, err := AddEncryptionKey(context.Background(), root, signing, bound, advancing)
	if err != nil || *second.PreviousEncryptionKeyID != first.EncryptionKeyID {
		t.Fatalf("a clock that passes the second did not rotate: %v", err)
	}
}

// A signing key that is not the bound key signs nothing, and nothing is
// written.
func TestAddEncryptionKeyRefusesAnotherSigningKey(t *testing.T) {
	root, _, bound := makeSigningHome(t)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddEncryptionKey(context.Background(), root, other, bound, fixedClock(keyTime)); err == nil {
		t.Fatal("signed an assertion with a key that is not the bound key")
	}
	for _, name := range []string{KeyringFile, EncryptionKeysDir} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("%s written for a refused key: %v", name, err)
		}
	}
}

// Create adds the key under the lock before registration, when only its bound
// key exists and identity.yaml does not yet.
func TestAddEncryptionKeyWorksBeforeTheIdentityRecord(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	if _, err := os.Lstat(filepath.Join(root, "identity.yaml")); !os.IsNotExist(err) {
		t.Fatalf("the fixture already has an identity record: %v", err)
	}
	assertion := addKey(t, root, signing, bound, keyTime)
	if err := awid.VerifyEncryptionKeyAssertion(assertion, bound.DIDKey, bound.DIDAW, keyTime); err != nil {
		t.Fatal(err)
	}
}

// Only the files the keyring names are read. A staging file left by a kill
// inside a key write, or an orphan key, changes nothing, and an unknown key ID
// is refused.
func TestLoadEncryptionKeyReadsOnlyTheKeyringsFiles(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	assertion := addKey(t, root, signing, bound, keyTime)
	writeFile(t, filepath.Join(root, EncryptionKeysDir, ".tmp.123456"), "partial")
	orphan, _, err := awid.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveX25519PrivateKey(filepath.Join(root, EncryptionKeysDir, "sha256-orphan.x25519.key"), orphan); err != nil {
		t.Fatal(err)
	}
	active, err := LoadActiveEncryptionKey(root)
	if err != nil || active.Assertion.EncryptionKeyID != assertion.EncryptionKeyID {
		t.Fatalf("active %+v, %v", active.Assertion, err)
	}
	if _, err := LoadEncryptionKey(root, "sha256:unknown"); err == nil {
		t.Fatal("loaded a key the keyring does not name")
	}
}

func rewriteActiveRecord(t *testing.T, root string, edit func(*awconfig.EncryptionKeyRecord)) {
	t.Helper()
	path := filepath.Join(root, KeyringFile)
	state, err := awconfig.LoadEncryptionKeyStateFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	record := *state.ActiveRecord()
	edit(&record)
	state.UpsertRecord(record)
	if err := awconfig.SaveEncryptionKeyStateTo(path, state); err != nil {
		t.Fatal(err)
	}
}

// The keyring may name only its own key ID's files of their own kind inside
// encryption-keys/: a copy of the real key outside, or the two files swapped,
// is refused (install 625e7bb4).
func TestLoadEncryptionKeyRefusesAnEscapingOrMisfiledName(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	addKey(t, root, signing, bound, keyTime)
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	original := *state.ActiveRecord()
	realKey, err := os.ReadFile(filepath.Join(root, original.PrivateKeyPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "escaped.x25519.key"), realKey, 0o600); err != nil {
		t.Fatal(err)
	}

	rewriteActiveRecord(t, root, func(r *awconfig.EncryptionKeyRecord) { r.PrivateKeyPath = "escaped.x25519.key" })
	if _, err := LoadActiveEncryptionKey(root); err == nil {
		t.Fatal("read a key from outside the key directory")
	}
	rewriteActiveRecord(t, root, func(r *awconfig.EncryptionKeyRecord) {
		r.PrivateKeyPath, r.AssertionPath = original.AssertionPath, original.PrivateKeyPath
	})
	if _, err := LoadActiveEncryptionKey(root); err == nil {
		t.Fatal("read a keyring whose fields name each other's files")
	}
}

// A linked key file, or a linked key directory, is refused on read, and a
// linked directory on write, so nothing reaches outside the home
// (install 625e7bb4).
func TestEncryptionKeysRefuseLinks(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	addKey(t, root, signing, bound, keyTime)
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(root, state.ActiveRecord().PrivateKeyPath)
	if err := os.Rename(keyPath, keyPath+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyPath+".real", keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadActiveEncryptionKey(root); err == nil {
		t.Fatal("read a linked key file")
	}

	home, signing, bound := makeSigningHome(t)
	addKey(t, home, signing, bound, keyTime)
	moved := filepath.Join(canonicalTempDir(t), "moved")
	if err := os.Rename(filepath.Join(home, EncryptionKeysDir), moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, filepath.Join(home, EncryptionKeysDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadActiveEncryptionKey(home); err == nil {
		t.Fatal("read a key through a linked key directory")
	}

	fresh, signing, bound := makeSigningHome(t)
	outside := filepath.Join(canonicalTempDir(t), "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(fresh, EncryptionKeysDir)); err != nil {
		t.Fatal(err)
	}
	if _, err := AddEncryptionKey(context.Background(), fresh, signing, bound, fixedClock(keyTime)); err == nil {
		t.Fatal("wrote a key through a linked key directory")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("wrote %d files outside the home", len(entries))
	}
}

// The file filed under a key ID must hold that key, and its assertion must
// publish that key's public half: another valid key in its place is refused,
// beside the valid pair.
func TestLoadEncryptionKeyRefusesAMisfiledKey(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	addKey(t, root, signing, bound, keyTime)
	if _, err := LoadActiveEncryptionKey(root); err != nil {
		t.Fatalf("the valid pair: %v", err)
	}
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := awid.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveX25519PrivateKey(filepath.Join(root, state.ActiveRecord().PrivateKeyPath), other); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadActiveEncryptionKey(root); err == nil {
		t.Fatal("read another key filed under the active key's ID")
	}
}

// Rebinding re-signs the active key for the new binding: the key and its ID
// stay, the assertion verifies for the new identity and keeps its
// predecessor, and the unpublished re-signing clears published_at.
func TestRebindEncryptionKeyKeepsTheKeyForTheNewBinding(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	now := time.Now().UTC().Truncate(time.Second)
	addKey(t, root, signing, bound, now.Add(-2*time.Second))
	first := addKey(t, root, signing, bound, now.Add(-time.Second))
	if err := RecordEncryptionKeyPublished(root, first, now); err != nil {
		t.Fatal(err)
	}

	rebound := Bound{DIDKey: bound.DIDKey, DIDAW: awid.ComputeStableID(signing.Public().(ed25519.PublicKey))}
	assertion, err := RebindEncryptionKey(root, signing, rebound, now)
	if err != nil {
		t.Fatal(err)
	}
	if assertion.EncryptionKeyID != first.EncryptionKeyID || assertion.EncryptionPublicKey != first.EncryptionPublicKey {
		t.Fatalf("rebinding changed the key: %+v", assertion)
	}
	if err := awid.VerifyEncryptionKeyAssertion(assertion, rebound.DIDKey, rebound.DIDAW, now); err != nil {
		t.Fatalf("the rebound assertion does not verify for the new binding: %v", err)
	}
	if assertion.PreviousEncryptionKeyID == nil || first.PreviousEncryptionKeyID == nil || *assertion.PreviousEncryptionKeyID != *first.PreviousEncryptionKeyID {
		t.Fatalf("rebinding lost the predecessor: %v", assertion.PreviousEncryptionKeyID)
	}
	active, err := LoadActiveEncryptionKey(root)
	if err != nil || active.Assertion.Signature != assertion.Signature {
		t.Fatalf("the rebound assertion is not the saved one: %v", err)
	}
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, KeyringFile))
	if err != nil || state.ActiveRecord().PublishedAt != "" {
		t.Fatalf("published_at survived the re-signing: %+v %v", state.ActiveRecord(), err)
	}
}

// A publication is recorded only for the active key's saved assertion: a key
// rotated, or an assertion re-signed, while it was being published is refused.
func TestRecordEncryptionKeyPublishedOnlyForTheSavedAssertion(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	now := time.Now().UTC().Truncate(time.Second)
	first := addKey(t, root, signing, bound, now.Add(-2*time.Second))

	if err := RecordEncryptionKeyPublished(root, first, now); err != nil {
		t.Fatal(err)
	}
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, KeyringFile))
	if err != nil || state.ActiveRecord().PublishedAt != now.Format(time.RFC3339) {
		t.Fatalf("published_at %+v %v", state.ActiveRecord(), err)
	}

	resigned, err := RebindEncryptionKey(root, signing, bound, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordEncryptionKeyPublished(root, first, now); err == nil {
		t.Fatal("recorded the publication of an assertion re-signed since")
	}
	addKey(t, root, signing, bound, now.Add(time.Second))
	if err := RecordEncryptionKeyPublished(root, resigned, now); err == nil {
		t.Fatal("recorded the publication of a key rotated since")
	}
}

// Renewal is aw's: nothing is due outside the window; inside it the active
// key's assertion is re-signed for a new window, keeping the key and every
// other signed field, with the attempt recorded first; a second attempt waits
// out the backoff unless forced; and the renewal is saved only over the
// assertion it renews.
func TestRenewalReSignsOnlyAnExpiringAssertion(t *testing.T) {
	root, signing, bound := makeSigningHome(t)
	now := time.Now().UTC().Truncate(time.Second)
	fresh := addKey(t, root, signing, bound, now)
	if renewal, err := PrepareRenewal(root, signing, bound.DIDKey, bound.DIDAW, true, now); err != nil || renewal != nil {
		t.Fatalf("a fresh assertion was renewed: %+v %v", renewal, err)
	}

	root, signing, bound = makeSigningHome(t)
	old := addKey(t, root, signing, bound, now.Add(-80*24*time.Hour))
	renewal, err := PrepareRenewal(root, signing, bound.DIDKey, bound.DIDAW, false, now)
	if err != nil || renewal == nil {
		t.Fatalf("an assertion expiring in ten days was not renewed: %v", err)
	}
	r := renewal.Assertion
	if r.EncryptionKeyID != old.EncryptionKeyID || r.EncryptionPublicKey != old.EncryptionPublicKey || renewal.Renews != old.Signature {
		t.Fatalf("the renewal changed the key: %+v", r)
	}
	if err := awid.VerifyEncryptionKeyAssertion(r, bound.DIDKey, bound.DIDAW, now); err != nil {
		t.Fatalf("the renewal does not verify: %v", err)
	}
	if expiry, _ := time.Parse(time.RFC3339, r.ExpiresAt); expiry.Before(now.Add(89 * 24 * time.Hour)) {
		t.Fatalf("the renewal expires at %s", r.ExpiresAt)
	}
	if again, err := PrepareRenewal(root, signing, bound.DIDKey, bound.DIDAW, false, now); err != nil || again != nil {
		t.Fatalf("a renewal inside the backoff was attempted again: %+v %v", again, err)
	}
	if forced, err := PrepareRenewal(root, signing, bound.DIDKey, bound.DIDAW, true, now); err != nil || forced == nil {
		t.Fatalf("a forced renewal inside the backoff was not made: %v", err)
	}

	if err := SaveRenewal(root, &Renewal{Assertion: r, Renews: fresh.Signature}, now); err == nil {
		t.Fatal("saved a renewal over an assertion it does not renew")
	}
	if err := SaveRenewal(root, renewal, now); err != nil {
		t.Fatal(err)
	}
	active, err := LoadActiveEncryptionKey(root)
	if err != nil || active.Assertion.Signature != r.Signature {
		t.Fatalf("the saved assertion is not the renewal: %v", err)
	}
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(root, KeyringFile))
	if err != nil || state.ActiveRecord().LastRenewalAttempt != "" || state.ActiveRecord().ExpiresAt != r.ExpiresAt || state.ActiveRecord().PublishedAt == "" {
		t.Fatalf("the record after the renewal: %+v %v", state.ActiveRecord(), err)
	}
}
