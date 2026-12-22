package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// freshHome is an explicitly named home that does not exist yet.
func freshHome(t *testing.T) standinghome.Home {
	t.Helper()
	root := filepath.Join(canonicalDir(t), "new-home")
	home, err := standinghome.Resolve(canonicalDir(t), &root)
	if err != nil {
		t.Fatal(err)
	}
	if home.State != standinghome.StateFresh {
		t.Fatalf("want a fresh home, got %+v", home)
	}
	return home
}

// --local writes aw's key-only identity, registered nowhere, and a rerun
// returns the same identity.
func TestIDCreateLocalWritesAwsKeyOnlyIdentity(t *testing.T) {
	ctx := context.Background()
	home := freshHome(t)
	first, err := executeUnaddressedCreate(ctx, home, unaddressedCreate{})
	if err != nil {
		t.Fatalf("create --local: %v", err)
	}
	if first["status"] != "created" {
		t.Fatalf("first create %v", first)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != first["did_key"] || awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != identity.DID ||
		identity.IdentityScope != awid.IdentityModeLocal || identity.StableID != "" || identity.RegistryURL != "" {
		t.Fatalf("identity %+v for result %v", identity, first)
	}
	if _, err := os.Stat(filepath.Join(home.Root, standinghome.CreateAttemptFile)); !os.IsNotExist(err) {
		t.Fatalf("a finished create leaves no record: %v", err)
	}
	again, err := executeUnaddressedCreate(ctx, resolvedHome(t, home.Root), unaddressedCreate{})
	if err != nil || again["status"] != "already_exists" || again["did_key"] != first["did_key"] {
		t.Fatalf("rerun %v, %v", again, err)
	}
}

// --no-address registers a did:aw at the named registry, reads the binding
// back, and pins that registry in aw's identity.yaml.
func TestIDCreateNoAddressRegistersAndReadsBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack := startRealStack(t, ctx, freshDomain(t), didOf(newKey(t)), "")
	create := noAddressCreate(t, stack)

	home := freshHome(t)
	result, err := executeUnaddressedCreate(ctx, home, create)
	if err != nil {
		t.Fatalf("create --no-address: %v", err)
	}
	didAW, _ := result["did_aw"].(string)
	resolution, err := create.Registry.ResolveKeyAt(ctx, stack.RegistryURL, didAW)
	if err != nil {
		t.Fatal(err)
	}
	if result["status"] != "created" || resolution.CurrentDIDKey != result["did_key"] {
		t.Fatalf("result %v, registry key %s", result, resolution.CurrentDIDKey)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if identity.StableID != didAW || identity.RegistryURL != stack.RegistryURL || identity.RegistryOperatorOrigin != stack.RegistryURL ||
		identity.RegistryStatus != "registered" || identity.IdentityScope != awid.IdentityModeGlobal {
		t.Fatalf("identity %+v", identity)
	}
	if _, err := executeUnaddressedCreate(ctx, resolvedHome(t, home.Root), create); err == nil || !strings.Contains(err.Error(), "already holds an identity") {
		t.Fatalf("a home that holds an identity must refuse: %v", err)
	}
}

func noAddressCreate(t *testing.T, stack realStack) unaddressedCreate {
	t.Helper()
	pin, err := awid.CanonicalServerOrigin(stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	create, err := newUnaddressedCreate(stack.TXTResolver(), pin)
	if err != nil {
		t.Fatal(err)
	}
	return create
}

// A creation interrupted after its key was installed resumes with that key
// and registers it: the durable signing.key is the resume point, as in aw.
func TestIDCreateNoAddressResumesWithItsInstalledKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack := startRealStack(t, ctx, freshDomain(t), didOf(newKey(t)), "")
	create := noAddressCreate(t, stack)

	root := filepath.Join(canonicalDir(t), "interrupted")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	state, err := json.Marshal(map[string]any{"version": 1, "registry_url": create.RegistryURL})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, standinghome.CreateAttemptFile), state, 0o600); err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	if err := awid.SaveSigningKeyExclusive(filepath.Join(root, "signing.key"), key); err != nil {
		t.Fatal(err)
	}

	result, err := executeUnaddressedCreate(ctx, resolvedHome(t, root), create)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if result["status"] != "resumed" || result["did_key"] != didOf(key) {
		t.Fatalf("result %v, want the installed key %s resumed", result, didOf(key))
	}

	// A retry for another registry refuses, and leaves the record as it was.
	other := filepath.Join(canonicalDir(t), "other-registry")
	if err := standinghome.WriteMarker(other); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, standinghome.CreateAttemptFile), state, 0o600); err != nil {
		t.Fatal(err)
	}
	elsewhere, err := newUnaddressedCreate(stack.TXTResolver(), "https://registry.other.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeUnaddressedCreate(ctx, resolvedHome(t, other), elsewhere); err == nil || !strings.Contains(err.Error(), "creation for registry") {
		t.Fatalf("a creation for another registry must refuse: %v", err)
	}
}

// The frozen registry is refused before anything is written.
func TestIDCreateNoAddressRefusesTheFrozenRegistry(t *testing.T) {
	if _, err := newUnaddressedCreate(&awid.NetTXTResolver{}, registrysel.FrozenOrigin); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("want a frozen refusal, got %v", err)
	}
}

// The unaddressed modes take an explicit home, and refuse the addressed
// path's flags, as aw's refusals do; --no-address needs its registry.
func TestIDCreateUnaddressedFlagRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"local with a registry", []string{"--local", "--registry", server.URL}, "--registry does not apply"},
		{"local with a name", []string{"--local", "--name", "machine"}, "--name does not apply"},
		{"no-address with a domain", []string{"--no-address", "--registry", server.URL, "--domain", "example.test"}, "--domain does not apply"},
		{"no-address without a registry", []string{"--no-address"}, "requires --registry"},
		{"both modes", []string{"--local", "--no-address"}, "does not apply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := canonicalDir(t)
			home := filepath.Join(dir, "home")
			args := append([]string{"--identity-home", home, "--json", "id", "create"}, tc.args...)
			run := runAweb(t, ctx, bin, dir, server.URL, nil, args...)
			if run.exit != 2 || !strings.Contains(string(run.stdout), tc.want) {
				t.Fatalf("exit %d stdout %s: want exit 2 containing %q", run.exit, run.stdout, tc.want)
			}
			if _, err := os.Stat(home); !os.IsNotExist(err) {
				t.Fatalf("a refused create must write nothing: %v", err)
			}
		})
	}
	dir := canonicalDir(t)
	run := runAweb(t, ctx, bin, dir, server.URL, nil, "--json", "id", "create", "--local")
	if run.exit != 2 || !strings.Contains(string(run.stdout), "explicit --identity-home") {
		t.Fatalf("an implicit home: exit %d stdout %s", run.exit, run.stdout)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}

// The registration is a network step, so no lock on the home's records is
// held across it. Before identity.yaml is written, the creation takes the
// standing-home lock and rechecks that no identity appeared and that the key
// is still the one it registered; otherwise it writes nothing.
func TestIDCreateNoAddressRechecksTheHomeAfterRegistering(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack := startRealStack(t, ctx, freshDomain(t), didOf(newKey(t)), "")
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, root string)
		want   string
	}{
		{"an identity appeared", func(t *testing.T, root string) {
			writeIdentity(t, root, awconfig.WorktreeIdentity{DID: didOf(newKey(t))})
		}, "already holds an identity"},
		{"the key changed", func(t *testing.T, root string) {
			if err := os.Remove(filepath.Join(root, "signing.key")); err != nil {
				t.Fatal(err)
			}
			if err := awid.SaveSigningKeyExclusive(filepath.Join(root, "signing.key"), newKey(t)); err != nil {
				t.Fatal(err)
			}
		}, "no longer the key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			create := noAddressCreate(t, stack)
			home := freshHome(t)
			var foreign []byte
			afterUnaddressedRegistration = func() error {
				tc.change(t, home.Root)
				foreign, _ = os.ReadFile(filepath.Join(home.Root, "identity.yaml"))
				return nil
			}
			t.Cleanup(func() { afterUnaddressedRegistration = nil })
			_, err := executeUnaddressedCreate(ctx, home, create)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want a refusal containing %q, got %v", tc.want, err)
			}
			after, _ := os.ReadFile(filepath.Join(home.Root, "identity.yaml"))
			if string(after) != string(foreign) {
				t.Fatal("a refused creation must not write identity.yaml")
			}
		})
	}
}

// A home that holds an identity, a file this creation did not write, or a
// creation for another registry refuses with aw's identity_exists code
// (cmd/aw/id_create_unaddressed.go:46-48) and aw's exit status, 1.
func TestIDCreateOccupiedHomeRefusesWithIdentityExists(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack := startRealStack(t, ctx, freshDomain(t), didOf(newKey(t)), "")
	bin := buildAweb(t, ctx)
	dir := canonicalDir(t)
	home := filepath.Join(dir, "machine")
	args := []string{"--identity-home", home, "--json", "id", "create", "--no-address", "--registry", stack.RegistryURL}

	first := runAweb(t, ctx, bin, dir, stack.RegistryURL, nil, args...)
	if first.exit != 0 {
		t.Fatalf("first create exit %d stdout %s stderr %s", first.exit, first.stdout, first.stderr)
	}
	again := runAweb(t, ctx, bin, dir, stack.RegistryURL, nil, args...)
	var envelope struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(again.stdout, &envelope); err != nil {
		t.Fatalf("rerun stdout %q: %v", again.stdout, err)
	}
	if again.exit != 1 || envelope.Error.Code != "identity_exists" {
		t.Fatalf("rerun exit %d code %q, want exit 1 with identity_exists", again.exit, envelope.Error.Code)
	}

	foreign := filepath.Join(canonicalDir(t), "foreign")
	if err := standinghome.WriteMarker(foreign); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(foreign, "workspace.yaml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := executeUnaddressedCreate(ctx, resolvedHome(t, foreign), unaddressedCreate{}); errorCode(err) != "identity_exists" {
		t.Fatalf("a home holding another file: want identity_exists, got %v", err)
	}
}

// errorCode is the code of a typed refusal, or "".
func errorCode(err error) string {
	var typed *refusal
	if errors.As(err, &typed) {
		return typed.code
	}
	return ""
}

// Every local read-modify-write phase of a creation runs under the exclusive
// standing-home lock (B9 §3.1). While another writer holds it, a creation
// refuses before installing its record or its key.
func TestIDCreateWritesNothingWhileAnotherWriterHoldsTheHome(t *testing.T) {
	root := filepath.Join(canonicalDir(t), "busy")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	held, err := awconfig.TryLockExistingExclusive(filepath.Join(root, standinghome.MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if _, err := executeUnaddressedCreate(context.Background(), resolvedHome(t, root), unaddressedCreate{}); err == nil {
		t.Fatal("a creation must refuse while another writer holds the home")
	}
	for _, name := range []string{"signing.key", standinghome.CreateAttemptFile, "identity.yaml"} {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Fatalf("a refused creation wrote %s: %v", name, err)
		}
	}
}
