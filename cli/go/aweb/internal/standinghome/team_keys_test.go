package standinghome

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

func teamKeyHome(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := TeamKeyPath(root, "Acme.Example", "Crew")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(path, key); err != nil {
		t.Fatal(err)
	}
	return root, key
}

// The team key is read from team-keys/<domain>/<team>.key in aw's format, with
// aw's normalization of the domain and team.
func TestLoadTeamKeyReadsAwsFormatInTheHome(t *testing.T) {
	root, key := teamKeyHome(t)
	if filepath.ToSlash(TeamKeyPath(root, "Acme.Example", "Crew")) != filepath.ToSlash(filepath.Join(root, "team-keys", "acme.example", "crew.key")) {
		t.Fatalf("team key path %s is not aw's layout", TeamKeyPath(root, "Acme.Example", "Crew"))
	}
	got, err := LoadTeamKey(root, "acme.example", "crew")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(key) {
		t.Fatal("read another key than the one saved")
	}
	if _, err := Resolve(t.TempDir(), &root); err != nil {
		t.Fatalf("a home holding team-keys/ does not resolve: %v", err)
	}
}

func TestLoadTeamKeyReportsAnAbsentKey(t *testing.T) {
	root, _ := teamKeyHome(t)
	if _, err := LoadTeamKey(root, "acme.example", "other"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent key: %v, want os.ErrNotExist", err)
	}
}

// As in aw, a key set aside as unconfirmed is never read as the team key.
func TestLoadTeamKeyRefusesAnUnconfirmedKey(t *testing.T) {
	root, key := teamKeyHome(t)
	if err := awid.SaveSigningKey(TeamKeyPath(root, "acme.example", "crew")+".unconfirmed", key); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTeamKey(root, "acme.example", "crew"); !errors.Is(err, ErrTeamKeyUnconfirmed) {
		t.Fatalf("unconfirmed key: %v, want ErrTeamKeyUnconfirmed", err)
	}
}

// A linked key file, or a linked domain directory, is refused.
func TestLoadTeamKeyRefusesLinks(t *testing.T) {
	root, _ := teamKeyHome(t)
	outside := filepath.Join(t.TempDir(), "outside.key")
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if err := awid.SaveSigningKey(outside, other); err != nil {
		t.Fatal(err)
	}
	linked := TeamKeyPath(root, "acme.example", "linked")
	if err := os.Symlink(outside, linked); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTeamKey(root, "acme.example", "linked"); err == nil {
		t.Fatal("a linked team key file was read")
	}

	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.MkdirAll(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(filepath.Join(elsewhere, "crew.key"), other); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(root, TeamKeysDir, "linked.example")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTeamKey(root, "linked.example", "crew"); err == nil {
		t.Fatal("a team key under a linked domain directory was read")
	}
}

// A domain or team that is not one path component is refused before any file
// is opened, even when a key exists where the joined path would lead; the
// normalized names of a valid team still read.
func TestLoadTeamKeyRefusesNamesThatAreNotOnePathComponent(t *testing.T) {
	root, key := teamKeyHome(t)
	escaped := filepath.Join(root, "escaped.key")
	if err := awid.SaveSigningKey(escaped, key); err != nil {
		t.Fatal(err)
	}
	for _, name := range []struct{ domain, team string }{
		{"acme.example", "../../escaped"},
		{"..", "escaped"},
		{"acme.example/..", "crew"},
		{"acme.example", "sub/crew"},
		{"acme.example", `sub\crew`},
		{"", "crew"},
		{"acme.example", ""},
		{".", "crew"},
	} {
		if _, err := LoadTeamKey(root, name.domain, name.team); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("LoadTeamKey(%q, %q) = %v, want a refusal of the name", name.domain, name.team, err)
		}
	}
	if got, err := LoadTeamKey(root, " ACME.Example. ", " Crew "); err != nil || !got.Equal(key) {
		t.Fatalf("normalized valid names: %v", err)
	}
}
