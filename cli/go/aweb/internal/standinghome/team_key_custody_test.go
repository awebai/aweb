package standinghome

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func freshTeamKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func emptyHome(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	return root
}

// A created team key is saved in aw's layout inside the home, is read back
// as the team key, and is never replaced by a second create.
func TestCreateTeamKeySavesExclusivelyInTheHome(t *testing.T) {
	root := emptyHome(t)
	if exists, err := TeamKeyExists(root, "acme.example", "crew"); err != nil || exists {
		t.Fatalf("exists before create: %v, %v", exists, err)
	}
	key := freshTeamKey(t)
	if err := CreateTeamKey(root, "Acme.Example", "Crew", key); err != nil {
		t.Fatal(err)
	}
	if exists, err := TeamKeyExists(root, "acme.example", "crew"); err != nil || !exists {
		t.Fatalf("exists after create: %v, %v", exists, err)
	}
	got, err := LoadTeamKey(root, "acme.example", "crew")
	if err != nil || !got.Equal(key) {
		t.Fatalf("read back %v", err)
	}
	if err := CreateTeamKey(root, "acme.example", "crew", freshTeamKey(t)); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second create: %v, want os.ErrExist", err)
	}
	if got, _ := LoadTeamKey(root, "acme.example", "crew"); !got.Equal(key) {
		t.Fatal("a second create replaced the key")
	}
}

// A key is removed or set aside only while it is the key the caller created.
func TestTeamKeyIsRemovedOrSetAsideOnlyWhenItIsTheExpectedKey(t *testing.T) {
	root := emptyHome(t)
	key := freshTeamKey(t)
	if err := CreateTeamKey(root, "acme.example", "crew", key); err != nil {
		t.Fatal(err)
	}
	other := freshTeamKey(t).Public().(ed25519.PublicKey)
	if err := RemoveTeamKey(root, "acme.example", "crew", other); !errors.Is(err, ErrTeamKeyNotExpected) {
		t.Fatalf("remove under another key: %v", err)
	}
	if _, err := SetAsideUnconfirmedTeamKey(root, "acme.example", "crew", other); !errors.Is(err, ErrTeamKeyNotExpected) {
		t.Fatalf("set aside under another key: %v", err)
	}
	if err := RemoveTeamKey(root, "acme.example", "crew", key.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if exists, err := TeamKeyExists(root, "acme.example", "crew"); err != nil || exists {
		t.Fatalf("exists after remove: %v, %v", exists, err)
	}
}

// A key set aside as unconfirmed is neither held nor absent until it is
// restored or removed.
func TestAnUnconfirmedKeyIsSetAsideRestoredOrRemoved(t *testing.T) {
	root := emptyHome(t)
	key := freshTeamKey(t)
	pub := key.Public().(ed25519.PublicKey)
	if err := CreateTeamKey(root, "acme.example", "crew", key); err != nil {
		t.Fatal(err)
	}
	aside, err := SetAsideUnconfirmedTeamKey(root, "acme.example", "crew", pub)
	if err != nil || filepath.Base(aside) != "crew.key.unconfirmed" {
		t.Fatalf("set aside %s, %v", aside, err)
	}
	if _, err := TeamKeyExists(root, "acme.example", "crew"); !errors.Is(err, ErrTeamKeyUnconfirmed) {
		t.Fatalf("exists while set aside: %v", err)
	}
	if _, err := LoadTeamKey(root, "acme.example", "crew"); !errors.Is(err, ErrTeamKeyUnconfirmed) {
		t.Fatalf("load while set aside: %v", err)
	}
	if got, path, err := LoadUnconfirmedTeamKey(root, "acme.example", "crew"); err != nil || path != aside || !got.Equal(key) {
		t.Fatalf("load unconfirmed %s, %v", path, err)
	}
	if err := RestoreUnconfirmedTeamKey(root, "acme.example", "crew", freshTeamKey(t).Public().(ed25519.PublicKey)); !errors.Is(err, ErrTeamKeyNotExpected) {
		t.Fatalf("restore as another key: %v", err)
	}
	if got, _, err := LoadUnconfirmedTeamKey(root, "acme.example", "crew"); err != nil || !got.Equal(key) {
		t.Fatalf("a refused restore moved the set-aside key: %v", err)
	}
	if err := RestoreUnconfirmedTeamKey(root, "acme.example", "crew", pub); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadTeamKey(root, "acme.example", "crew"); err != nil || !got.Equal(key) {
		t.Fatalf("load after restore: %v", err)
	}
	if got, _, err := LoadUnconfirmedTeamKey(root, "acme.example", "crew"); err != nil || got != nil {
		t.Fatalf("still set aside after restore: %v", err)
	}

	if _, err := SetAsideUnconfirmedTeamKey(root, "acme.example", "crew", pub); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUnconfirmedTeamKey(root, "acme.example", "crew", freshTeamKey(t).Public().(ed25519.PublicKey)); !errors.Is(err, ErrTeamKeyNotExpected) {
		t.Fatalf("remove unconfirmed under another key: %v", err)
	}
	if err := RemoveUnconfirmedTeamKey(root, "acme.example", "crew", pub); err != nil {
		t.Fatal(err)
	}
	if exists, err := TeamKeyExists(root, "acme.example", "crew"); err != nil || exists {
		t.Fatalf("exists after removing the set-aside key: %v, %v", exists, err)
	}
}

// The team-key directories must be the home's own: a linked domain directory
// is refused for a write.
func TestCreateTeamKeyRefusesALinkedDirectory(t *testing.T) {
	root := emptyHome(t)
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, TeamKeysDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, TeamKeysDir, "acme.example")); err != nil {
		t.Fatal(err)
	}
	if err := CreateTeamKey(root, "acme.example", "crew", freshTeamKey(t)); err == nil {
		t.Fatal("created a team key through a linked directory")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("wrote outside the home: %v", entries)
	}
}
