package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// createWorld is a real AWID whose namespace's _awid record names a
// controller, with a home that already holds that controller, as
// prepare-controller leaves it, pinned to the registry.
type createWorld struct {
	stack      realStack
	domain     string
	controller ed25519.PrivateKey
	home       string
}

func newCreateWorld(t *testing.T, ctx context.Context, env ...string) createWorld {
	t.Helper()
	domain := freshDomain(t)
	controller := newKey(t)
	stack := startRealStack(t, ctx, domain, didOf(controller), "", env...)
	home := filepath.Join(canonicalDir(t), "home")
	if err := standinghome.WriteMarker(home); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerKey(home, domain, controller); err != nil {
		t.Fatal(err)
	}
	pin, err := awid.CanonicalRegistryServerOrigin(stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerMeta(home, domain, &awconfig.ControllerMeta{
		Domain: domain, ControllerDID: didOf(controller), RegistryURL: pin, CreatedAt: "2026-11-30T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	return createWorld{stack: stack, domain: domain, controller: controller, home: home}
}

func (w createWorld) registry(t *testing.T) *awid.RegistryClient {
	t.Helper()
	registry := awid.NewAWIDRegistryClient(nil, w.stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(w.stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	return registry
}

func (w createWorld) create(t *testing.T, ctx context.Context, name string, resolver awid.TXTResolver) (idCreateOutput, error) {
	t.Helper()
	return executeIDCreate(ctx, resolvedHome(t, w.home), idCreateRequest{
		Name: name, Domain: w.domain, Resolver: resolver, PromptIn: strings.NewReader(""), PromptOut: &bytes.Buffer{},
	})
}

// The addressed create, in a home that holds the namespace's controller:
// the namespace is registered with that controller, the identity's did:aw
// and address are claimed atomically, the identity records the pin, and its
// encryption key is set up and published. The retained plan is removed.
func TestIDCreateRegistersTheNamespaceAndClaimsTheAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)

	out, err := world.create(t, ctx, "alice", world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("id create: %v", err)
	}
	pin, _ := awid.CanonicalRegistryServerOrigin(world.stack.RegistryURL)
	if out.Status != "created" || out.Address != world.domain+"/alice" || out.RegistryStatus != "registered" || out.RegistryURL != pin ||
		out.ControllerDID != didOf(world.controller) || out.EncryptionKeyID == "" || out.RegistryError != "" ||
		out.IdentityPath != filepath.Join(world.home, "identity.yaml") || out.SigningKeyPath != filepath.Join(world.home, "signing.key") {
		t.Fatalf("id create %+v", out)
	}
	registry := world.registry(t)
	namespace, _, err := registry.GetNamespaceAt(ctx, pin, world.domain)
	if err != nil || namespace.ControllerDID != didOf(world.controller) {
		t.Fatalf("namespace %+v, %v", namespace, err)
	}
	address, _, err := registry.GetNamespaceAddressAt(ctx, pin, world.domain, "alice")
	if err != nil || address.CurrentDIDKey != out.DIDKey || address.DIDAW != out.DIDAW {
		t.Fatalf("address %+v, %v", address, err)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(out.IdentityPath)
	if err != nil || identity.DID != out.DIDKey || identity.StableID != out.DIDAW || identity.Address != out.Address ||
		identity.RegistryURL != pin || identity.IdentityScope != awid.IdentityModeGlobal {
		t.Fatalf("identity.yaml %+v, %v", identity, err)
	}
	if _, err := os.Stat(filepath.Join(world.home, "id-create.json")); !os.IsNotExist(err) {
		t.Fatalf("the retained plan was kept after completion: %v", err)
	}
	resolvedHome(t, world.home)
}

// Create never makes a controller: a home without one is told to prepare it,
// and nothing is written or sent.
func TestIDCreateNeedsThePreparedController(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	if err := os.RemoveAll(filepath.Join(world.home, "controllers")); err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, world.home)
	if _, err := world.create(t, ctx, "alice", world.stack.TXTResolver()); err == nil || !strings.Contains(err.Error(), "prepare-controller") {
		t.Fatalf("create without a controller: %v, want it refused", err)
	}
	wantUnchanged(t, world.home, before)
}

// Before any registry request the namespace's record must name this
// controller and the pin. A record naming another registry is refused, with
// nothing written and the namespace left unregistered; without a terminal,
// the refusal gives the record to publish.
func TestIDCreateVerifiesTheRecordFirst(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	before := homeFiles(t, world.home)

	_, err := world.create(t, ctx, "alice", otherRegistryRecord{world.stack.TXTResolver(), world.domain})
	if err == nil || !strings.Contains(err.Error(), "awid=v1; controller="+didOf(world.controller)) {
		t.Fatalf("create under a record naming another registry: %v, want it refused with the record", err)
	}
	wantUnchanged(t, world.home, before)
	pin, _ := awid.CanonicalRegistryServerOrigin(world.stack.RegistryURL)
	if _, _, err := world.registry(t).GetNamespaceAt(ctx, pin, world.domain); err == nil {
		t.Fatal("the namespace was registered by a refused create")
	}
}

// A create interrupted after the address claim is completed by the same
// command, with the same identity: the retained plan and key are reused.
func TestIDCreateResumesFromItsRetainedPlan(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	afterIDCreateClaim = func() error { return os.ErrDeadlineExceeded }
	_, err := world.create(t, ctx, "alice", world.stack.TXTResolver())
	afterIDCreateClaim = nil
	if err == nil {
		t.Fatal("the interrupted create reported success")
	}
	if _, err := os.Stat(filepath.Join(world.home, "id-create.json")); err != nil {
		t.Fatalf("the retained plan: %v", err)
	}
	key, err := awid.LoadSigningKey(filepath.Join(world.home, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}

	out, err := world.create(t, ctx, "alice", world.stack.TXTResolver())
	if err != nil || out.Status != "created" || out.DIDKey != didOf(key) {
		t.Fatalf("the same create again: %+v, %v", out, err)
	}
}

// A home that already has an identity is not created over.
func TestIDCreateRefusesAHomeWithAnIdentity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	if _, err := world.create(t, ctx, "alice", world.stack.TXTResolver()); err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, world.home)
	if _, err := world.create(t, ctx, "bob", world.stack.TXTResolver()); err == nil {
		t.Fatal("a second identity was created over the first")
	}
	wantUnchanged(t, world.home, before)
}

// Create writes in the home: while another writer holds it, create is
// refused before writing a key or a plan or registering the namespace. Only
// aw's empty operation lock, id-create.lock, which every create leaves, may
// appear: it is taken before the first locked phase, never under it.
func TestIDCreateRefusesABusyHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	release := holdHomeLock(t, world.home)
	defer release()
	before := homeFiles(t, world.home)
	if _, err := world.create(t, ctx, "alice", world.stack.TXTResolver()); err == nil {
		t.Fatal("create wrote while another writer held the home")
	}
	after := homeFiles(t, world.home)
	if lock, ok := after["id-create.lock"]; ok && lock == "" {
		before["id-create.lock"] = ""
	}
	wantUnchanged(t, world.home, before)
	pin, _ := awid.CanonicalRegistryServerOrigin(world.stack.RegistryURL)
	if _, _, err := world.registry(t).GetNamespaceAt(ctx, pin, world.domain); err == nil {
		t.Fatal("the namespace was registered by a refused create")
	}
}

// After the registry accepted the claim, create rechecks under the home lock
// that the home's signing key is still the claimed one. A key replaced in
// the meantime is refused: no identity is recorded for a key the home no
// longer holds, and the retained plan is kept for recovery.
func TestIDCreateRechecksItsKeyAfterTheClaim(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCreateWorld(t, ctx)
	keyPath := filepath.Join(world.home, "signing.key")
	afterIDCreateClaim = func() error {
		release := holdHomeLock(t, world.home)
		defer release()
		if err := os.Remove(keyPath); err != nil {
			return err
		}
		return awid.SaveSigningKeyExclusive(keyPath, newKey(t))
	}
	defer func() { afterIDCreateClaim = nil }()
	if out, err := world.create(t, ctx, "alice", world.stack.TXTResolver()); err == nil {
		t.Fatalf("create with its key replaced after the claim: %+v, want it refused", out)
	}
	if _, err := os.Lstat(filepath.Join(world.home, "identity.yaml")); !os.IsNotExist(err) {
		t.Fatalf("identity.yaml was written for a key the home no longer holds: %v", err)
	}
	if _, err := os.Stat(filepath.Join(world.home, "id-create.json")); err != nil {
		t.Fatalf("the retained plan: %v", err)
	}
}
