package standinghome

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/awid"
)

func makeSigningHome(t *testing.T) (string, ed25519.PrivateKey, Identity) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := Identity{DIDKey: awid.ComputeDIDKey(pub), DIDAW: "did:aw:example", Registry: "https://api.awdid.org"}
	root := filepath.Join(canonicalTempDir(t), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if err := SaveIdentity(root, identity); err != nil {
		t.Fatal(err)
	}
	return root, priv, identity
}

var keyTime = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

// The first key becomes the active one: a durable private key and an
// assertion the home's own identity signed, recorded in the keyring.
func TestAddEncryptionKeyWritesAnActiveKey(t *testing.T) {
	root, signing, identity := makeSigningHome(t)

	assertion, err := AddEncryptionKey(root, signing, Bound{DIDKey: identity.DIDKey, DIDAW: identity.DIDAW}, keyTime)
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.VerifyEncryptionKeyAssertion(assertion, identity.DIDKey, identity.DIDAW, keyTime); err != nil {
		t.Fatalf("the assertion does not verify for the home's identity: %v", err)
	}
	if assertion.PreviousEncryptionKeyID != nil {
		t.Fatalf("a first key names a previous key %q", *assertion.PreviousEncryptionKeyID)
	}

	active, err := LoadActiveEncryptionKey(root)
	if err != nil {
		t.Fatal(err)
	}
	if active.Assertion.EncryptionKeyID != assertion.EncryptionKeyID || active.Assertion.Signature != assertion.Signature {
		t.Fatalf("active key %+v, want %+v", active.Assertion, assertion)
	}
	publicKey, err := awid.ComputeEncryptionKeyID(active.Private.PublicKey().Bytes())
	if err != nil || publicKey != assertion.EncryptionKeyID {
		t.Fatalf("the private key is not the asserted one: %q, %v", publicKey, err)
	}

	entries, err := os.ReadDir(filepath.Join(root, EncryptionKeysDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s has mode %o", entry.Name(), info.Mode().Perm())
		}
	}
	home, err := Resolve(canonicalTempDir(t), ptr(root))
	if err != nil || home.State != StateStanding {
		t.Fatalf("a home with a keyring resolves as %+v, %v", home, err)
	}
}

// A new key archives the previous one, which still opens what was sealed to
// it, and names it in its assertion.
func TestAddEncryptionKeyArchivesThePreviousKey(t *testing.T) {
	root, signing, identity := makeSigningHome(t)
	first, err := AddEncryptionKey(root, signing, Bound{DIDKey: identity.DIDKey, DIDAW: identity.DIDAW}, keyTime)
	if err != nil {
		t.Fatal(err)
	}
	second, err := AddEncryptionKey(root, signing, Bound{DIDKey: identity.DIDKey, DIDAW: identity.DIDAW}, keyTime.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if second.PreviousEncryptionKeyID == nil || *second.PreviousEncryptionKeyID != first.EncryptionKeyID {
		t.Fatalf("the new key names previous %v, want %q", second.PreviousEncryptionKeyID, first.EncryptionKeyID)
	}
	if err := awid.VerifyEncryptionKeyAssertion(second, identity.DIDKey, identity.DIDAW, keyTime.Add(time.Hour)); err != nil {
		t.Fatal(err)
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

// A signing key that is not the home's identity signs nothing, and nothing is
// written.
func TestAddEncryptionKeyRefusesAnotherSigningKey(t *testing.T) {
	root, _, identity := makeSigningHome(t)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddEncryptionKey(root, other, Bound{DIDKey: identity.DIDKey, DIDAW: identity.DIDAW}, keyTime); err == nil {
		t.Fatal("signed an assertion with a key that is not the home's identity")
	}
	for _, name := range []string{KeyringFile, EncryptionKeysDir} {
		if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("%s written for a refused key: %v", name, err)
		}
	}
}

// Only the files the keyring names are read. A staging file left by a kill
// inside a key write, or an orphan key from an interrupted add, changes
// nothing, and an unknown key ID is refused.
func TestLoadEncryptionKeyReadsOnlyTheKeyringsFiles(t *testing.T) {
	root, signing, identity := makeSigningHome(t)
	assertion, err := AddEncryptionKey(root, signing, Bound{DIDKey: identity.DIDKey, DIDAW: identity.DIDAW}, keyTime)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, EncryptionKeysDir, ".tmp.123456"), "partial")
	orphan, _, err := awid.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveX25519PrivateKeyExclusive(filepath.Join(root, EncryptionKeysDir, "sha256-orphan.x25519.key"), orphan); err != nil {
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

// A keyring that points outside its key directory, or at a linked file, is
// refused.
func TestLoadEncryptionKeyRefusesAnEscapingOrLinkedFile(t *testing.T) {
	root, signing, identity := makeSigningHome(t)
	if _, err := AddEncryptionKey(root, signing, Bound{DIDKey: identity.DIDKey, DIDAW: identity.DIDAW}, keyTime); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, KeyringFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ring map[string]any
	if err := json.Unmarshal(data, &ring); err != nil {
		t.Fatal(err)
	}
	keys := ring["keys"].([]any)
	record := keys[0].(map[string]any)
	original := record["private_key"].(string)

	// A real copy of the key, outside the key directory: only the name check
	// refuses it.
	realKey, err := os.ReadFile(filepath.Join(root, EncryptionKeysDir, original))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "escaped.x25519.key"), realKey, 0o600); err != nil {
		t.Fatal(err)
	}
	record["private_key"] = "../escaped.x25519.key"
	escaped, err := json.Marshal(ring)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, string(escaped))
	if _, err := LoadActiveEncryptionKey(root); err == nil {
		t.Fatal("read a key from outside the key directory")
	}

	record["private_key"] = original
	restored, err := json.Marshal(ring)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, string(restored))
	keyPath := filepath.Join(root, EncryptionKeysDir, original)
	if err := os.Rename(keyPath, keyPath+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyPath+".real", keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadActiveEncryptionKey(root); err == nil {
		t.Fatal("read a linked key file")
	}
}

// Create writes the encryption key under the lock before registration, when
// only its bound key exists and identity.json does not yet. The bound DID the
// caller holds is what the assertion is signed for.
func TestAddEncryptionKeyWorksBeforeTheIdentityRecord(t *testing.T) {
	pub, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(canonicalTempDir(t), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	bound := Bound{DIDKey: awid.ComputeDIDKey(pub), DIDAW: "did:aw:machine"}
	assertion, err := AddEncryptionKey(root, signing, bound, keyTime)
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.VerifyEncryptionKeyAssertion(assertion, bound.DIDKey, bound.DIDAW, keyTime); err != nil {
		t.Fatal(err)
	}
	if _, err := AddEncryptionKey(root, signing, Bound{DIDKey: "did:key:z6MkanotherKey"}, keyTime); err == nil {
		t.Fatal("signed for a bound key that is not the signing key")
	}
}
