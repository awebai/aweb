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
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// heldPerson is a person prepared on this machine for a holder-signed
// domain, with the passphrase prompts they answered counted.
type heldPerson struct {
	World    *holderWorld
	Prepared idHumanInitOutput
	Keychain *memoryKeychain
	Prompts  int
	Shown    *strings.Builder
}

func prepareHeldPerson(t *testing.T, ctx context.Context, w *holderWorld) *heldPerson {
	t.Helper()
	p := &heldPerson{World: w, Keychain: &memoryKeychain{}, Shown: &strings.Builder{}}
	answers := []string{personPassphrase, personPassphrase}
	var err error
	if p.Prepared, err = executeIDHumanInit(ctx, idHumanInitOptions{
		Domain: w.Domain, HumanAtTerminal: func() error { return nil }, Keychain: p.Keychain,
		Prompt: func(string) ([]byte, error) { a := answers[0]; answers = answers[1:]; return []byte(a), nil },
	}); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	return p
}

// selection is the person's --human selection, at a terminal.
func (p *heldPerson) selection() *personSelection {
	return &personSelection{ID: p.Prepared.ID, Domain: p.World.Domain, Keychain: p.Keychain,
		Prompt:   func(string) ([]byte, error) { p.Prompts++; return []byte(personPassphrase), nil },
		Terminal: func() error { return nil }, Show: p.Shown,
		Confirm: func(string) (bool, error) { return true, nil }}
}

func (p *heldPerson) register(ctx context.Context, issued []byte) (idHumanInitOutput, error) {
	return executeIDHumanRegister(ctx, issued, idHumanRegisterInput{Person: p.selection(), Registry: p.World.Stack.RegistryURL, Resolver: p.World.Stack.TXTResolver()})
}

// registeredKey is the person's current key at the stack's registry, or ""
// when the person is not registered there.
func registeredKeyAt(t *testing.T, ctx context.Context, w *holderWorld, id string) string {
	t.Helper()
	client, err := registrysel.Client(w.Stack.TXTResolver(), w.Stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := client.ResolveKeyAt(ctx, w.Stack.RegistryURL, id)
	if err != nil {
		return ""
	}
	return resolution.CurrentDIDKey
}

// A holder's first person registers the file its operator's issue-person
// wrote with their own key, at the selected registry; running it again
// changes nothing.
func TestHumanRegisterCompletesAHolderIssuedPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newHolderWorld(t, ctx)
	alice := prepareHeldPerson(t, ctx, w)
	issued := w.Holder.issuePerson(t, alice.Prepared.ID, alice.Prepared.DIDKey)

	out, err := alice.register(ctx, issued)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if out.Status != "registered" || out.ID != alice.Prepared.ID || out.RegisteredAt == "" {
		t.Fatalf("register answered %+v", out)
	}
	if got := registeredKeyAt(t, ctx, w, alice.Prepared.ID); got != alice.Prepared.DIDKey {
		t.Fatalf("the registry names key %q for Alice, want %q", got, alice.Prepared.DIDKey)
	}
	record, err := awconfig.LoadHumanRecord(w.Domain, alice.Prepared.ID)
	if err != nil {
		t.Fatal(err)
	}
	if record.State != awconfig.HumanRegistered || record.RegistryURL != w.Stack.RegistryURL || record.RegisteredAt != out.RegisteredAt {
		t.Fatalf("Alice's record is %+v", record)
	}
	if _, err := loadHumanParent(w.Domain, alice.Prepared.ID); err != nil {
		t.Fatalf("Alice is not a registered person with an installed chain: %v", err)
	}

	prompts := alice.Prompts
	again, err := alice.register(ctx, issued)
	if err != nil || again.Status != "registered" || again.RegisteredAt != out.RegisteredAt {
		t.Fatalf("register again: %+v, %v", again, err)
	}
	if alice.Prompts != prompts {
		t.Fatalf("registering the installed file again asked for the passphrase")
	}
}

// A file issued for another person is refused before the
// person is asked to sign anything, and nothing is registered.
func TestHumanRegisterRefusesAnotherPersonsFileBeforeSigning(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newHolderWorld(t, ctx)
	alice := prepareHeldPerson(t, ctx, w)
	carol := newKey(t)
	issued := w.Holder.issuePerson(t, awid.ComputeStableID(carol.Public().(ed25519.PublicKey)), didOf(carol))

	_, err := alice.register(ctx, issued)
	if err == nil || !strings.Contains(err.Error(), "names another person or identity key") {
		t.Fatalf("Alice registering Carol's file: %v", err)
	}
	if alice.Prompts != 0 {
		t.Fatalf("Alice was asked for her passphrase %d times", alice.Prompts)
	}
	if got := registeredKeyAt(t, ctx, w, alice.Prepared.ID); got != "" {
		t.Fatalf("Alice is registered with %q", got)
	}
	record, err := awconfig.LoadHumanRecord(w.Domain, alice.Prepared.ID)
	if err != nil {
		t.Fatal(err)
	}
	if record.State != awconfig.HumanPrepared {
		t.Fatalf("Alice's record moved to %q", record.State)
	}
}

// A file that could be read two ways is refused: a repeated member, or more
// than one document.
func TestHumanRegisterRefusesAnAmbiguousFile(t *testing.T) {
	for _, raw := range []string{`{"state":"issued","state":"enrollment_pending"}`, `{"state":"issued"}{}`, `[]`} {
		if _, err := parseIssuedHumanChain([]byte(raw), &awconfig.HumanRecord{}); err == nil || strings.Contains(err.Error(), "names another person") {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

// A register that stops after the registry accepted the certificate, before
// the person's record and chain were written, finishes when run again.
func TestHumanRegisterFinishesAfterAStopPastTheRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newHolderWorld(t, ctx)
	alice := prepareHeldPerson(t, ctx, w)
	issued := w.Holder.issuePerson(t, alice.Prepared.ID, alice.Prepared.DIDKey)
	first, err := alice.register(ctx, issued)
	if err != nil {
		t.Fatal(err)
	}
	// The local state as a stop before its writes leaves it: the registry
	// pinned, nothing installed, the record not finished.
	record, err := awconfig.LoadHumanRecord(w.Domain, alice.Prepared.ID)
	if err != nil {
		t.Fatal(err)
	}
	record.State, record.RegisteredAt = awconfig.HumanPrepared, ""
	if err := awconfig.SaveHumanRecord(record); err != nil {
		t.Fatal(err)
	}
	dir, err := awconfig.HumanRecordDir(w.Domain, alice.Prepared.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "id-chain.json")); err != nil {
		t.Fatal(err)
	}

	out, err := alice.register(ctx, issued)
	if err != nil || out.Status != "registered" || out.RegisteredAt != first.RegisteredAt {
		t.Fatalf("register after the stop: %+v, %v (first %+v)", out, err, first)
	}
	if _, err := loadHumanParent(w.Domain, alice.Prepared.ID); err != nil {
		t.Fatalf("Alice is not a registered person with an installed chain: %v", err)
	}
}

// revokeOwnID revokes the person's current ID certificate with the person's
// own key, as a subject may, at the world's registry.
func revokeOwnID(t *testing.T, ctx context.Context, w *holderWorld, id string, keychain *memoryKeychain) {
	t.Helper()
	dir, err := awconfig.HumanRecordDir(w.Domain, id)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil || installed == nil {
		t.Fatalf("the person's chain: %v", err)
	}
	head := leafIDOfChain(t, installed.Bundle)
	blob, err := keychain.LoadHumanKey(id)
	if err != nil {
		t.Fatal(err)
	}
	key, err := awid.ImportHumanKeyBackup(blob, []byte(personPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registrysel.Client(w.Stack.TXTResolver(), w.Stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RevokeIDCertificateAt(ctx, w.Stack.RegistryURL, w.Domain, id, awid.KeySigner(key), &head, nil); err != nil {
		t.Fatalf("revoke the person: %v", err)
	}
}

// Running register again for the installed certificate answers registered
// only after a current read at the person's pinned registry finds the exact
// ID, key and certificate current: not from the local record alone.
func TestHumanRegisterAgainReportsRegisteredOnlyWhileTheIDIsCurrent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newHolderWorld(t, ctx)
	alice := prepareHeldPerson(t, ctx, w)
	issued := w.Holder.issuePerson(t, alice.Prepared.ID, alice.Prepared.DIDKey)
	first, err := alice.register(ctx, issued)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	recordBytes := func() []byte {
		dir, err := awconfig.HumanRecordDir(w.Domain, alice.Prepared.ID)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "identity.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	kept := recordBytes()
	again := func(registry string, resolver awid.TXTResolver) (idHumanInitOutput, error) {
		return executeIDHumanRegister(ctx, issued, idHumanRegisterInput{Person: alice.selection(), Registry: registry, Resolver: resolver})
	}

	out, err := again(w.Stack.RegistryURL, w.Stack.TXTResolver())
	if err != nil || out.Status != "registered" || out.RegisteredAt != first.RegisteredAt {
		t.Fatalf("an unchanged completed retry: %+v, %v", out, err)
	}
	if _, err := again(w.Stack.RegistryURL, failingTXTResolver{}); err == nil {
		t.Fatal("answered registered without current evidence")
	}
	if _, err := again("https://registry.other.example", w.Stack.TXTResolver()); err == nil || !strings.Contains(err.Error(), "is not") {
		t.Fatalf("answered for another registry than the pin: %v", err)
	}
	revokeOwnID(t, ctx, w, alice.Prepared.ID, alice.Keychain)
	if out, err := again(w.Stack.RegistryURL, w.Stack.TXTResolver()); err == nil {
		t.Fatalf("answered %+v for a revoked ID", out)
	}
	if !bytes.Equal(recordBytes(), kept) {
		t.Fatal("a refused retry changed the person's record")
	}
}
