package standinghome

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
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

// WriteIdentity writes aw's identity.yaml, readable by aw's own loader, and
// records the operator's registry only when it is the registry the operator
// named, never one inherited from the environment.
func TestWriteIdentityWritesAwsIdentityFile(t *testing.T) {
	isolate(t)
	t.Setenv("AWID_REGISTRY_URL", "https://registry.inherited.test")
	root := makeStandingHome(t, filepath.Join(canonicalTempDir(t), "home"))
	home, err := Resolve(canonicalTempDir(t), &root)
	if err != nil {
		t.Fatal(err)
	}

	named := standingIdentity(t, "https://registry.named.test")
	if err := WriteIdentity(home, named, "https://registry.named.test"); err != nil {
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
	if err := WriteIdentity(home, inherited, ""); err != nil {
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
