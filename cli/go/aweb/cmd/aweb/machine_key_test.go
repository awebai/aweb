package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// publishedKey is the encryption key the registry gives for the identity of
// home, which must be the home's active key, recorded there as published.
func publishedKey(t *testing.T, ctx context.Context, home standinghome.Home, resolver awid.TXTResolver) (standinghome.EncryptionKey, []byte) {
	t.Helper()
	active, public, err := readPublishedKey(ctx, home, resolver)
	if err != nil {
		t.Fatal(err)
	}
	return active, public
}

func readPublishedKey(ctx context.Context, home standinghome.Home, resolver awid.TXTResolver) (standinghome.EncryptionKey, []byte, error) {
	active, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if err != nil {
		return active, nil, fmt.Errorf("the home's active encryption key: %w", err)
	}
	if !encryptionKeyPublished(home.Root, active.Assertion) {
		return active, nil, fmt.Errorf("the home does not record its key %s as published", active.Assertion.EncryptionKeyID)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, standinghome.IdentityFile))
	if err != nil {
		return active, nil, err
	}
	registry, err := registrysel.Client(resolver, identity.RegistryURL)
	if err != nil {
		return active, nil, err
	}
	resolved, err := registry.ResolveKeyAtOnce(ctx, identity.RegistryURL, identity.StableID)
	if err != nil {
		return active, nil, err
	}
	if err := validatePublishedEncryptionKey(resolved.EncryptionKey, identity.DID, identity.StableID, active.Assertion.EncryptionKeyID); err != nil {
		return active, nil, fmt.Errorf("the registry's key for %s: %w", identity.StableID, err)
	}
	public, err := base64.RawStdEncoding.DecodeString(resolved.EncryptionKey.EncryptionPublicKey)
	return active, public, err
}

func homeKeyring(t *testing.T, home standinghome.Home) *awconfig.EncryptionKeyState {
	t.Helper()
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(home.Root, standinghome.KeyringFile))
	if err != nil {
		t.Fatalf("the home's keyring: %v", err)
	}
	return state
}

// withoutEncryptionKey makes home a machine's made before a machine was
// given an encryption key: its keyring and its keys are gone. The registry
// still holds the key this machine was made with, and gives an identity's
// newest key, by the second: so, as a rotation does, this returns once the
// clock has passed that key's second.
func withoutEncryptionKey(t *testing.T, ctx context.Context, home standinghome.Home) {
	t.Helper()
	active, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	made, err := time.Parse(time.RFC3339, active.Assertion.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(time.Until(made.Truncate(time.Second).Add(time.Second))):
	}
	for _, name := range []string{standinghome.KeyringFile, standinghome.EncryptionKeysDir} {
		if err := os.RemoveAll(filepath.Join(home.Root, name)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestANewMachineHasAPublishedEncryptionKey: the identity a machine is made
// with has its own X25519 key from its creation, as every self-custodial
// identity has (docs/identity.md), published at its registry under its own
// signature. What is sealed to the published key opens in that home and
// nowhere else.
func TestANewMachineHasAPublishedEncryptionKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	person := newPersonWorld(t, ctx)
	machine, machineID := person.registeredMachine(t, ctx)
	active, public := publishedKey(t, ctx, machine, person.Resolver)

	binding := awid.MachineActSeal{Machine: machineID, Owner: person.Person.StableID, Act: "harness.login.input",
		RequestID: "6f9619ff-8b86-4011-b42d-00c04fc964ff", LoginID: "AAAAAAAAAAAAAAAAAAAAAA"}
	sealed, err := awid.SealMachineAct(public, binding, []byte("a typed line"))
	if err != nil {
		t.Fatal(err)
	}
	if line, err := awid.OpenMachineAct(active.Private, binding, sealed); err != nil || string(line) != "a typed line" {
		t.Fatalf("what is sealed to the published key opens in the machine's home as %q, %v", line, err)
	}
	other, otherID := person.registeredMachine(t, ctx)
	elsewhere, _ := publishedKey(t, ctx, other, person.Resolver)
	if otherID == machineID || elsewhere.Assertion.EncryptionKeyID == active.Assertion.EncryptionKeyID {
		t.Fatal("two machines have one key")
	}
	if _, err := awid.OpenMachineAct(elsewhere.Private, binding, sealed); strictjson.Code(err) != awid.MachineActSealInvalid {
		t.Fatalf("another machine opens it: %v", err)
	}
}

// TestAMachineWithNoEncryptionKeyIsGivenOneOnce: a machine made before
// machines had encryption keys is given its key by its act loop, published
// before the loop first asks its service, and never a second one.
func TestAMachineWithNoEncryptionKeyIsGivenOneOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	withoutEncryptionKey(t, ctx, w.machine)
	relay := newActRelay(t, w.machineKeyDID)
	if _, err := writeActService(w.machine.Root, relay.server.URL, w.acts.directory, false); err != nil {
		t.Fatal(err)
	}
	// The service is asked only once the key is published.
	asked, unpublished := 0, error(nil)
	serve := relay.server.Config.Handler
	relay.server.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if req.URL.Path != machineActsPath {
			serve.ServeHTTP(rw, req)
			return
		}
		asked++
		if _, _, err := readPublishedKey(ctx, w.machine, w.person.Resolver); err != nil {
			unpublished = err
		}
		serve.ServeHTTP(rw, req)
	})
	loop, state := w.loop(w.machine.Root)
	if wait := loop.round(ctx); wait != 7*time.Second || asked != 1 || state.LastError != "" {
		t.Fatalf("the first round asked %d times and waits %s: %+v", asked, wait, state)
	}
	first, _ := publishedKey(t, ctx, w.machine, w.person.Resolver)

	// Neither the next round, nor a loop started afresh, nor a later day's
	// round makes another.
	loop.round(ctx)
	again, _ := w.loop(w.machine.Root)
	again.round(ctx)
	again.now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	again.round(ctx)
	if kept := homeKeyring(t, w.machine); len(kept.Keys) != 1 || kept.ActiveKeyID != first.Assertion.EncryptionKeyID {
		t.Fatalf("the machine has keys %+v, want only %s", kept.Keys, first.Assertion.EncryptionKeyID)
	}
	if asked != 4 || unpublished != nil {
		t.Fatalf("the service was asked %d times, want 4, and once before the key was published: %v", asked, unpublished)
	}
}

// TestAMachineKeepsAnEncryptionKeyItCouldNotPublish: a machine whose
// requests end before its registry has answered makes its key, keeps it,
// says in its status why it takes no typed line, and still asks its service.
// It publishes that same key later, after waiting as it does for a service
// that fails.
func TestAMachineKeepsAnEncryptionKeyItCouldNotPublish(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	withoutEncryptionKey(t, ctx, w.machine)
	relay := newActRelay(t, w.machineKeyDID)
	record, err := writeActService(w.machine.Root, relay.server.URL, w.acts.directory, false)
	if err != nil {
		t.Fatal(err)
	}
	loop, state := w.loop(w.machine.Root)
	clock := time.Now()
	loop.now = func() time.Time { return clock }

	// Nothing the machine asks is answered: its requests are cancelled
	// before they are made.
	gone, end := context.WithCancel(ctx)
	end()
	if loop.round(gone); state.LastError == "" || state.KeyError == "" {
		t.Fatalf("with nothing in reach the machine says %+v", state)
	}
	kept, err := standinghome.LoadActiveEncryptionKey(w.machine.Root)
	if err != nil || encryptionKeyPublished(w.machine.Root, kept.Assertion) {
		t.Fatalf("the machine's key after a publication that failed: %v, recorded published %t", err, err == nil)
	}
	// Its service is in reach again: it asks, and does not yet publish.
	if wait := loop.round(ctx); wait != 7*time.Second || state.LastError != "" || state.KeyError == "" {
		t.Fatalf("before it publishes again the machine waits %s: %+v", wait, state)
	}
	want := "It takes this machine's owner's requests from " + record.ServiceURL + ", for the organization in " + w.acts.directory + ".\n" +
		"This machine cannot take a typed line yet: its encryption key is not published: " + state.KeyError + "\n"
	if said := machineActsLines(state); said != want {
		t.Fatalf("the status says %q", said)
	}
	// A second later it publishes the key it kept.
	clock = clock.Add(time.Second)
	if loop.round(ctx); state.KeyError != "" {
		t.Fatalf("the machine's key is still not published: %s", state.KeyError)
	}
	published, _ := publishedKey(t, ctx, w.machine, w.person.Resolver)
	if all := homeKeyring(t, w.machine); len(all.Keys) != 1 || published.Assertion.EncryptionKeyID != kept.Assertion.EncryptionKeyID {
		t.Fatalf("the machine published %s, and has keys %+v, want only the key it kept, %s", published.Assertion.EncryptionKeyID, all.Keys, kept.Assertion.EncryptionKeyID)
	}
}
