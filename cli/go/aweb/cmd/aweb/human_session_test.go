package main

// aw's signer-lifetime tests (cmd/aw/human_command_unlock_test.go), on the
// session this client carries for the person issuer.

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// sessionFixture is a person record and their key in a test keychain,
// encrypted under personPassphrase, and a session whose prompt answers with
// passphrase and records each prompt and the bytes it supplied.
func sessionFixture(t *testing.T, passphrase string) (*humanSigningSession, *awconfig.HumanRecord, *memoryKeychain, *[]string, *[]byte) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	t.Cleanup(func() { clear(key) })
	rec := &awconfig.HumanRecord{StableID: awid.ComputeStableID(key.Public().(ed25519.PublicKey)), DIDKey: awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)), Domain: "example.test", State: awconfig.HumanRegistered}
	keychain := &memoryKeychain{}
	if err := awid.InstallHumanKey(keychain, rec.StableID, key, []byte(personPassphrase)); err != nil {
		t.Fatal(err)
	}
	prompts := []string{}
	var supplied []byte
	h := newHumanSigningSession(rec, keychain, func(text string) ([]byte, error) {
		prompts = append(prompts, text)
		supplied = []byte(passphrase)
		return supplied, nil
	}, &bytes.Buffer{})
	t.Cleanup(h.close)
	return h, rec, keychain, &prompts, &supplied
}

func TestPersonSessionUnlocksOnceForItsSignatures(t *testing.T) {
	h, rec, _, prompts, supplied := sessionFixture(t, personPassphrase)
	h.operation = "issue a child as human"
	var descriptions bytes.Buffer
	h.output = &descriptions
	for _, description := range []string{"first", "second", "third"} {
		payload := []byte(description)
		did, signature, err := h.sign(payload, description)
		if err != nil {
			t.Fatal(err)
		}
		public, err := awid.ExtractPublicKey(did)
		if err != nil || did != rec.DIDKey || !ed25519.Verify(public, payload, signature) {
			t.Fatalf("signature by %s does not verify (%v)", did, err)
		}
	}
	if len(*prompts) != 1 || !strings.Contains((*prompts)[0], rec.StableID) || !strings.Contains((*prompts)[0], h.operation) {
		t.Fatalf("prompts %q, want one naming the person and the operation", *prompts)
	}
	if !bytes.Equal(*supplied, make([]byte, len(*supplied))) {
		t.Fatal("the passphrase bytes were kept")
	}
	for _, text := range []string{"signature 1:", "signature 3:", "first", "third"} {
		if !strings.Contains(descriptions.String(), text) {
			t.Fatalf("signature descriptions %q lack %q", descriptions.String(), text)
		}
	}
}

func TestPersonSessionWipesItsKeyOnCloseAndTheNextUnlocksAgain(t *testing.T) {
	h, rec, keychain, prompts, _ := sessionFixture(t, personPassphrase)
	if _, _, err := h.sign([]byte("act"), "act"); err != nil {
		t.Fatal(err)
	}
	key := h.unlockedKey
	h.close()
	if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key, make([]byte, len(key))) || h.unlockedKey != nil {
		t.Fatal("close kept the private key bytes")
	}
	if _, signature, err := h.sign([]byte("later"), "after close"); err == nil || len(signature) != 0 {
		t.Fatal("a closed session signed")
	}
	count := 0
	next := newHumanSigningSession(rec, keychain, func(string) ([]byte, error) { count++; return []byte(personPassphrase), nil }, &bytes.Buffer{})
	defer next.close()
	if _, _, err := next.sign([]byte("second command"), "second command"); err != nil {
		t.Fatal(err)
	}
	if len(*prompts) != 1 || count != 1 {
		t.Fatal("the next command reused the first command's unlock")
	}
}

func TestPersonSessionWrongPassphraseNeitherRetriesNorSigns(t *testing.T) {
	h, _, _, prompts, supplied := sessionFixture(t, "a wrong passphrase")
	for i := 0; i < 2; i++ {
		did, signature, err := h.sign([]byte("act"), "attempt")
		if err == nil || did != "" || len(signature) != 0 {
			t.Fatal("a wrong passphrase signed")
		}
	}
	if len(*prompts) != 1 {
		t.Fatalf("the failed command asked %d times", len(*prompts))
	}
	if !bytes.Equal(*supplied, make([]byte, len(*supplied))) {
		t.Fatal("the failed passphrase was kept")
	}
}

// The keychain key must be the selected person's: a record that names
// another key signs nothing.
func TestPersonSessionRefusesAKeyThatIsNotTheSelectedPersons(t *testing.T) {
	_, rec, keychain, _, _ := sessionFixture(t, personPassphrase)
	other := *rec
	other.DIDKey = didOf(newKey(t))
	h := newHumanSigningSession(&other, keychain, func(string) ([]byte, error) { return []byte(personPassphrase), nil }, &bytes.Buffer{})
	defer h.close()
	if _, signature, err := h.sign([]byte("act"), "act"); err == nil || !strings.Contains(err.Error(), "does not match the selected human") || len(signature) != 0 {
		t.Fatalf("signing with another person's key: %v", err)
	}
}

func TestPersonSessionClosedDuringItsPromptNeitherSignsNorHangs(t *testing.T) {
	_, rec, keychain, _, _ := sessionFixture(t, personPassphrase)
	entered, resume := make(chan struct{}), make(chan struct{})
	var supplied []byte
	h := newHumanSigningSession(rec, keychain, func(string) ([]byte, error) {
		close(entered)
		<-resume
		supplied = []byte(personPassphrase)
		return supplied, nil
	}, &bytes.Buffer{})
	defer h.close()
	finished := make(chan error, 1)
	go func() {
		_, signature, err := h.sign([]byte("act"), "blocked prompt")
		if len(signature) != 0 {
			err = fmt.Errorf("a closed prompt signed")
		}
		finished <- err
	}()
	<-entered
	h.close()
	close(resume)
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("a closed command resumed signing")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("close blocked on the terminal prompt")
	}
	if !bytes.Equal(supplied, make([]byte, len(supplied))) {
		t.Fatal("the cancelled prompt's passphrase was kept")
	}
}
