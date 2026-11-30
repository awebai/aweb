package standinghome

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/awebai/aw/awid"
)

func TestSaveX25519KeyExclusiveNeverOverwritesAndParsesBack(t *testing.T) {
	path := filepath.Join(canonicalTempDir(t), EncryptionKeysDir, "sha256-example.x25519.key")
	first, _, err := awid.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := awid.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := saveX25519KeyExclusive(path, first); err != nil {
		t.Fatal(err)
	}
	if err := saveX25519KeyExclusive(path, second); err == nil {
		t.Fatal("expected the exclusive write to refuse an existing key")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseX25519Key(data)
	if err != nil || !first.Equal(parsed) {
		t.Fatalf("parsed %v, %v; the exclusive write may have replaced the key", parsed, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%o", info.Mode().Perm())
	}
}

func TestParseX25519KeyRefusesAnotherKind(t *testing.T) {
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ed := pem.EncodeToMemory(&pem.Block{Type: "ED25519 PRIVATE KEY", Bytes: signing.Seed()})
	if _, err := parseX25519Key(ed); err == nil {
		t.Fatal("parsed an Ed25519 PEM as an X25519 key")
	}
	if _, err := parseX25519Key([]byte("not pem")); err == nil {
		t.Fatal("parsed a file with no PEM block")
	}
	short := pem.EncodeToMemory(&pem.Block{Type: x25519PEMType, Bytes: []byte{1, 2, 3}})
	if _, err := parseX25519Key(short); err == nil {
		t.Fatal("parsed a short key")
	}
}
