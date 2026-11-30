package standinghome

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/awebai/aw/awconfig"
)

const seatKey = "did:key:z6MkexampleKey"

var seatIdentity = Identity{DIDKey: seatKey, Registry: "https://api.awdid.org"}

func makeIdentityHome(t *testing.T) string {
	t.Helper()
	root := filepath.Join(canonicalTempDir(t), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if err := SaveIdentity(root, seatIdentity); err != nil {
		t.Fatal(err)
	}
	return root
}

// A home is bound once to one exact API base, mount included, for its own
// identity and issuer. Binding the same base again answers from the record;
// any other base is refused and the record is left as it was.
func TestBindServiceRecordsOneExactBase(t *testing.T) {
	root := makeIdentityHome(t)

	bound, err := BindService(root, "https://pilot.example/api", seatIdentity)
	if err != nil {
		t.Fatal(err)
	}
	want := Service{Base: "https://pilot.example/api", Audience: "https://pilot.example"}
	if bound.Service != want || !bound.Created {
		t.Fatalf("first bind %+v", bound)
	}
	again, err := BindService(root, "https://pilot.example/api", seatIdentity)
	if err != nil || again.Service != want || again.Created {
		t.Fatalf("same-base rebind %+v, %v", again, err)
	}

	before, err := os.ReadFile(filepath.Join(root, ServiceFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{"https://pilot.example", "https://pilot.example/v2", "https://other.example/api"} {
		if _, err := BindService(root, other, seatIdentity); err == nil {
			t.Fatalf("rebound to %s", other)
		}
	}
	after, err := os.ReadFile(filepath.Join(root, ServiceFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("a refused rebind changed the record: %q -> %q", before, after)
	}

	service, err := LoadService(root)
	if err != nil || service != want {
		t.Fatalf("LoadService = %+v, %v", service, err)
	}
	home, err := Resolve(canonicalTempDir(t), ptr(root))
	if err != nil || home.State != StateStanding {
		t.Fatalf("a bound home resolves as %+v, %v", home, err)
	}
}

// The base must already be canonical: nothing is normalized into a different
// base than the one the caller verified.
func TestBindServiceRefusesWhatIsNotACanonicalBase(t *testing.T) {
	root := makeIdentityHome(t)
	for _, raw := range []string{
		"", "pilot.example", "ftp://pilot.example", "HTTPS://Pilot.Example", "https://pilot.example/",
		"https://pilot.example:443/api", "https://pilot.example/api/", "https://user@pilot.example",
		"https://pilot.example/?q=1", "http://pilot.example", "https://192.0.2.1",
	} {
		if _, err := BindService(root, raw, seatIdentity); err == nil {
			t.Fatalf("BindService(%q) accepted", raw)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, ServiceFile)); !os.IsNotExist(err) {
		t.Fatalf("a refused bind wrote the record: %v", err)
	}
	if _, err := BindService(root, "http://127.0.0.1:8123", seatIdentity); err != nil {
		t.Fatalf("a loopback http base is a local fixture's base: %v", err)
	}
}

// Binding needs a completed identity: a create still in progress has nothing
// to bind to.
func TestBindServiceNeedsACompletedIdentity(t *testing.T) {
	root := filepath.Join(canonicalTempDir(t), "home")
	if err := WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if _, err := BindService(root, "https://pilot.example", seatIdentity); err == nil {
		t.Fatal("bound a home with no identity")
	}
	if _, err := os.Lstat(filepath.Join(root, ServiceFile)); !os.IsNotExist(err) {
		t.Fatalf("wrote the record without an identity: %v", err)
	}
}

// Another writer holding the home lock makes the bind refuse at once rather
// than wait or write beside it.
func TestBindServiceRefusesWhileTheHomeIsLocked(t *testing.T) {
	root := makeIdentityHome(t)
	held, err := awconfig.TryLockExistingExclusive(filepath.Join(root, MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if _, err := BindService(root, "https://pilot.example", seatIdentity); err == nil {
		t.Fatal("bound while another writer held the home lock")
	}
	if _, err := os.Lstat(filepath.Join(root, ServiceFile)); !os.IsNotExist(err) {
		t.Fatalf("wrote the record under another writer's lock: %v", err)
	}
}

// A record is read only for the identity and issuer it was bound to, so a
// record copied into another home is refused.
func TestLoadServiceRefusesARecordOfAnotherIdentity(t *testing.T) {
	bound := makeIdentityHome(t)
	if _, err := BindService(bound, "https://pilot.example", seatIdentity); err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(filepath.Join(bound, ServiceFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []Identity{
		{DIDKey: "did:key:z6MkanotherKey", Registry: "https://api.awdid.org"},
		{DIDKey: seatKey, Registry: "https://other-registry.example"},
	} {
		root := filepath.Join(canonicalTempDir(t), "other")
		if err := WriteMarker(root); err != nil {
			t.Fatal(err)
		}
		if err := SaveIdentity(root, other); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(root, ServiceFile), string(record))
		if _, err := LoadService(root); err == nil {
			t.Fatalf("loaded a record bound to another identity into %+v", other)
		}
	}
}

func TestLoadServiceRefusesALinkedOrMissingRecord(t *testing.T) {
	root := makeIdentityHome(t)
	if _, err := LoadService(root); err == nil {
		t.Fatal("loaded a service from an unbound home")
	}
	target := filepath.Join(canonicalTempDir(t), "service.json")
	writeFile(t, target, `{"service":"https://pilot.example","did_key":"`+seatKey+`","registry":"https://api.awdid.org"}`)
	if err := os.Symlink(target, filepath.Join(root, ServiceFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadService(root); err == nil {
		t.Fatal("loaded a linked service record")
	}
}

// The caller checked an identity before its network work. If the home's
// identity or issuer changed meanwhile, the locked reread no longer matches
// and nothing is written.
func TestBindServiceRefusesWhenTheIdentityChangedSinceTheCheck(t *testing.T) {
	for _, checked := range []Identity{
		{DIDKey: "did:key:z6MkanotherKey", Registry: seatIdentity.Registry},
		{DIDKey: seatKey, Registry: "https://other-registry.example"},
	} {
		root := makeIdentityHome(t)
		if _, err := BindService(root, "https://pilot.example", checked); err == nil {
			t.Fatalf("bound for a checked identity %+v that the home no longer holds", checked)
		}
		if _, err := os.Lstat(filepath.Join(root, ServiceFile)); !os.IsNotExist(err) {
			t.Fatalf("wrote the record for a stale check: %v", err)
		}
	}
}
