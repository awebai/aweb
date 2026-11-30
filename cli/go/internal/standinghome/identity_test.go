package standinghome

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
)

func standingIdentity(t *testing.T, registry string) *awconfig.WorktreeIdentity {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &awconfig.WorktreeIdentity{
		DID: awid.ComputeDIDKey(pub), StableID: awid.ComputeStableID(pub), Custody: awid.CustodySelf,
		IdentityScope: awid.IdentityModeGlobal, RegistryURL: registry, RegistryStatus: "registered",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

// SaveIdentity writes aw's identity.yaml, readable by aw's own loader, and
// records the operator's registry only when it is the registry the operator
// named, never one inherited from the environment.
func TestSaveIdentityWritesAwsIdentityFile(t *testing.T) {
	isolate(t)
	t.Setenv("AWID_REGISTRY_URL", "https://registry.inherited.test")
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "home"))
	home, err := Resolve(canonicalTempDir(t), &root)
	if err != nil {
		t.Fatal(err)
	}

	named := standingIdentity(t, "https://registry.named.test")
	if err := SaveIdentity(home, named, "https://registry.named.test"); err != nil {
		t.Fatal(err)
	}
	loaded, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.DID != named.DID || loaded.StableID != named.StableID || loaded.RegistryOperatorOrigin != "https://registry.named.test" {
		t.Fatalf("loaded %+v", loaded)
	}

	inherited := standingIdentity(t, "https://registry.inherited.test")
	if err := SaveIdentity(home, inherited, ""); err != nil {
		t.Fatal(err)
	}
	loaded, err = awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.RegistryOperatorOrigin != "" {
		t.Fatalf("an inherited AWID_REGISTRY_URL must not become the operator's registry: %+v", loaded)
	}
}

// SaveIdentity writes only under the exclusive standing-home lock: a busy
// lock refuses and leaves the file as it was, and a home with no marker has
// no lock to take.
func TestSaveIdentityHoldsTheHomeLock(t *testing.T) {
	isolate(t)
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "home"))
	home, err := Resolve(canonicalTempDir(t), &root)
	if err != nil {
		t.Fatal(err)
	}
	held, err := awconfig.TryLockExistingExclusive(filepath.Join(root, MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveIdentity(home, standingIdentity(t, ""), ""); err == nil {
		t.Fatal("a busy home lock must refuse the write")
	}
	if _, err := os.Stat(filepath.Join(root, "identity.yaml")); !os.IsNotExist(err) {
		t.Fatalf("a refused write must leave no identity file: %v", err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}

	unmarked := Home{Root: filepath.Join(canonicalTempDir(t), "unmarked"), State: StateFresh}
	if err := os.MkdirAll(unmarked.Root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SaveIdentity(unmarked, standingIdentity(t, ""), ""); err == nil {
		t.Fatal("a home with no marker has no lock and must refuse")
	}
}
