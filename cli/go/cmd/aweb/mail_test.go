package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
)

// mailShowAnswer is what channel-core reads from `mail show --message-id
// --json` (packages/channel-core/src/local_aw.ts:72): messages[] with the
// message's id, subject and body.
type mailShowAnswer struct {
	Messages []struct {
		MessageID          string `json:"message_id"`
		Subject            string `json:"subject"`
		Body               string `json:"body"`
		VerificationStatus string `json:"verification_status"`
	} `json:"messages"`
}

// A team message on the real service is read by the built binary with
// channel-core's exact argv. An inherited AWEB_URL names a counting server,
// which no request reaches: the read goes to the home's checked binding.
func TestMailShowReadsAMessageFromTheRealService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	decoy, decoyRequests := countingServer(t)

	aliceKey, bobKey := newKey(t), newKey(t)
	aliceCert, bobCert := w.admit(t, ctx, "alice", aliceKey), w.admit(t, ctx, "bob", bobKey)
	connectMember(t, ctx, w.stack.ServerURL, aliceKey, aliceCert)
	connectMember(t, ctx, w.stack.ServerURL, bobKey, bobCert)
	alice := boundMember(t, w, "alice", aliceKey, aliceCert, w.stack.ServerURL)

	bob, err := awid.NewWithCertificate(w.stack.ServerURL, bobKey, bobCert)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "standing-mail", Body: "from bob, read by aweb"})
	if err != nil {
		t.Fatalf("bob sends: %v", err)
	}

	show := runAweb(t, ctx, bin, canonicalDir(t), decoy.URL, nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", sent.MessageID, "--json")
	if show.exit != 0 {
		t.Fatalf("mail show exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
	var answer mailShowAnswer
	if err := json.Unmarshal(show.stdout, &answer); err != nil {
		t.Fatalf("mail show stdout %q: %v", show.stdout, err)
	}
	if len(answer.Messages) != 1 || answer.Messages[0].MessageID != sent.MessageID ||
		answer.Messages[0].Subject != "standing-mail" || answer.Messages[0].Body != "from bob, read by aweb" {
		t.Fatalf("answer %+v", answer)
	}
	if got := decoyRequests.Load(); got != 0 {
		t.Fatalf("%d requests went to the inherited AWEB_URL", got)
	}
}

// Without --message-id there is nothing to show: a usage refusal with one
// error envelope and no request.
func TestMailShowNeedsAMessageID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	server, requests := countingServer(t)
	show := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, "mail", "show", "--json")
	if show.exit != 2 || !strings.Contains(string(show.stdout), "--message-id") {
		t.Fatalf("exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}

// sentTo sets up a recipient and a sender on the real stack, has the sender
// send the recipient one plaintext team message, and returns the recipient's
// bound home, key and the message id.
func sentTo(t *testing.T, ctx context.Context, w *teamWorld, recipient, sender string) (standinghome.Home, ed25519.PrivateKey, string) {
	t.Helper()
	aliceKey, bobKey := newKey(t), newKey(t)
	aliceCert, bobCert := w.admit(t, ctx, recipient, aliceKey), w.admit(t, ctx, sender, bobKey)
	connectMember(t, ctx, w.stack.ServerURL, aliceKey, aliceCert)
	connectMember(t, ctx, w.stack.ServerURL, bobKey, bobCert)
	alice := boundMember(t, w, recipient, aliceKey, aliceCert, w.stack.ServerURL)
	bob, err := awid.NewWithCertificate(w.stack.ServerURL, bobKey, bobCert)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: recipient, Subject: "keyed", Body: "to a home with keys"})
	if err != nil {
		t.Fatalf("bob sends: %v", err)
	}
	return alice, aliceKey, sent.MessageID
}

// A home with its own keyring reads with its keys configured; a keyring
// signed for another identity is refused before the read.
func TestMailShowUsesTheHomesOwnKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)

	alice, aliceKey, messageID := sentTo(t, ctx, w, "alice", "bob")
	if _, err := standinghome.AddEncryptionKey(ctx, alice.Root, aliceKey, standinghome.Bound{DIDKey: didOf(aliceKey)}, time.Now); err != nil {
		t.Fatal(err)
	}
	show := runAweb(t, ctx, bin, canonicalDir(t), w.stack.ServerURL, nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", messageID, "--json")
	if show.exit != 0 {
		t.Fatalf("mail show with the home's keys: exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}

	other, _, otherMessage := sentTo(t, ctx, w, "carol", "dave")
	stranger := newKey(t)
	if _, err := standinghome.AddEncryptionKey(ctx, other.Root, stranger, standinghome.Bound{DIDKey: didOf(stranger)}, time.Now); err != nil {
		t.Fatal(err)
	}
	refused := runAweb(t, ctx, bin, canonicalDir(t), w.stack.ServerURL, nil,
		"--identity-home", other.Root, "--team", w.teamID, "mail", "show", "--message-id", otherMessage, "--json")
	if refused.exit != 2 || !strings.Contains(string(refused.stdout), "encryption key") {
		t.Fatalf("a keyring for another identity: exit %d; stdout=%s stderr=%s", refused.exit, refused.stdout, refused.stderr)
	}
}

// keyedMember is a connected member whose home has a keyring, with its active
// key published to the service as aw publishes it, and an SDK client that
// holds that key.
func keyedMember(t *testing.T, ctx context.Context, w *teamWorld, alias string) (standinghome.Home, ed25519.PrivateKey, *awid.Client) {
	t.Helper()
	key := newKey(t)
	cert := w.admit(t, ctx, alias, key)
	connectMember(t, ctx, w.stack.ServerURL, key, cert)
	home := boundMember(t, w, alias, key, cert, w.stack.ServerURL)
	client, err := awid.NewWithCertificate(w.stack.ServerURL, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	publishKey(t, ctx, home, key, client, time.Now)
	return home, key, client
}

// publishKey adds a key to the home's keyring at clock's time, publishes it
// and sets it on client.
func publishKey(t *testing.T, ctx context.Context, home standinghome.Home, key ed25519.PrivateKey, client *awid.Client, clock func() time.Time) {
	t.Helper()
	if _, err := standinghome.AddEncryptionKey(ctx, home.Root, key, standinghome.Bound{DIDKey: didOf(key)}, clock); err != nil {
		t.Fatal(err)
	}
	active, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.PublishMyEncryptionKey(ctx, active.Assertion); err != nil {
		t.Fatalf("publish the encryption key: %v", err)
	}
	client.SetE2EEKey(active.Assertion, active.Private)
}

func showBody(t *testing.T, ctx context.Context, bin string, home standinghome.Home, team, messageID string) string {
	t.Helper()
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", team, "mail", "show", "--message-id", messageID, "--json")
	if show.exit != 0 {
		t.Fatalf("mail show %s: exit %d; stdout=%s stderr=%s", messageID, show.exit, show.stdout, show.stderr)
	}
	var answer mailShowAnswer
	if err := json.Unmarshal(show.stdout, &answer); err != nil || len(answer.Messages) != 1 {
		t.Fatalf("mail show %s stdout %q: %v", messageID, show.stdout, err)
	}
	return answer.Messages[0].Body
}

// Encrypted mail opens with the active key, and mail sealed before a rotation
// opens with the archived key its wrap names.
func TestMailShowOpensEncryptedMailWithActiveAndArchivedKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, aliceKey, aliceClient := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")

	before, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "for the first key", EncryptE2EE: true})
	if err != nil {
		t.Fatalf("bob sends encrypted: %v", err)
	}
	// The rotation waits for the clock to pass the first key's second, as aw's does.
	publishKey(t, ctx, alice, aliceKey, aliceClient, time.Now)
	_, _, carol := keyedMember(t, ctx, w, "carol")
	after, err := carol.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "for the second key", EncryptE2EE: true})
	if err != nil {
		t.Fatalf("carol sends encrypted: %v", err)
	}

	if body := showBody(t, ctx, bin, alice, w.teamID, after.MessageID); body != "for the second key" {
		t.Fatalf("the active key opened %q", body)
	}
	if body := showBody(t, ctx, bin, alice, w.teamID, before.MessageID); body != "for the first key" {
		t.Fatalf("the archived key opened %q", body)
	}
}

// A keyring whose active private key file is missing is refused, not read as
// a home with no keys.
func TestMailShowRefusesAKeyringMissingItsKeyFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, aliceKey, messageID := sentTo(t, ctx, w, "alice", "bob")
	if _, err := standinghome.AddEncryptionKey(ctx, alice.Root, aliceKey, standinghome.Bound{DIDKey: didOf(aliceKey)}, time.Now); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(activeKeyPath(t, alice)); err != nil {
		t.Fatal(err)
	}
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", messageID, "--json")
	if show.exit != 2 || strings.Contains(string(show.stderr), "no encryption keys") {
		t.Fatalf("a keyring missing its key file: exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
}

// activeKeyPath is the home's active private key file, as its keyring names it.
func activeKeyPath(t *testing.T, home standinghome.Home) string {
	t.Helper()
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(home.Root, standinghome.KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(home.Root, state.ActiveRecord().PrivateKeyPath)
}

// With an unconfirmed team key, which would send the reconfirmation to the
// registry, a linked active key is refused before any request.
func TestMailShowRefusesALinkedKeyBeforeReconfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, key, requests := unconfirmedHome(t, ctx, w)
	if _, err := standinghome.AddEncryptionKey(ctx, home.Root, key, standinghome.Bound{DIDKey: didOf(key)}, time.Now); err != nil {
		t.Fatal(err)
	}
	keyPath := activeKeyPath(t, home)
	if err := os.Rename(keyPath, keyPath+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyPath+".real", keyPath); err != nil {
		t.Fatal(err)
	}
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "show", "--message-id", "m-1", "--json")
	if show.exit != 2 {
		t.Fatalf("a linked key: exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
	if got := requests(); got != 0 {
		t.Fatalf("%d requests were sent before the linked key was refused", got)
	}
}

// unconfirmedHome is a member home whose team key is unconfirmed, so the team
// client would reconfirm it at the registry, with a counting registry and
// service; requests counts what reached either.
func unconfirmedHome(t *testing.T, ctx context.Context, w *teamWorld) (standinghome.Home, ed25519.PrivateKey, func() int32) {
	t.Helper()
	registry, registryRequests := countingServer(t)
	service, serviceRequests := countingServer(t)
	key := newKey(t)
	cert := w.admit(t, ctx, "alice", key)
	home := boundMember(t, w, "alice", key, cert, service.URL)
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	state.Memberships[0].RegistryURL = registry.URL
	state.Memberships[0].TeamKey = &awid.TeamKeyEvidence{DIDKey: cert.TeamDIDKey, State: awid.TeamKeyUnconfirmed}
	if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
		t.Fatal(err)
	}
	return home, key, func() int32 { return registryRequests.Load() + serviceRequests.Load() }
}

// A keyring whose assertion is for another identity, or carries a bad
// signature, is refused before any request, with an unconfirmed team key that
// would otherwise send the reconfirmation first.
func TestMailShowRefusesAWrongAssertionBeforeReconfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)

	home, _, requests := unconfirmedHome(t, ctx, w)
	stranger := newKey(t)
	if _, err := standinghome.AddEncryptionKey(ctx, home.Root, stranger, standinghome.Bound{DIDKey: didOf(stranger)}, time.Now); err != nil {
		t.Fatal(err)
	}
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "show", "--message-id", "m-1", "--json")
	if show.exit != 2 || requests() != 0 {
		t.Fatalf("another identity's assertion: exit %d, %d requests; stdout=%s", show.exit, requests(), show.stdout)
	}
}

// The same, for an assertion with the right identity and key whose signature
// does not verify.
func TestMailShowRefusesABadAssertionSignatureBeforeReconfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)

	home, key, requests := unconfirmedHome(t, ctx, w)
	if _, err := standinghome.AddEncryptionKey(ctx, home.Root, key, standinghome.Bound{DIDKey: didOf(key)}, time.Now); err != nil {
		t.Fatal(err)
	}
	state, err := awconfig.LoadEncryptionKeyStateFrom(filepath.Join(home.Root, standinghome.KeyringFile))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home.Root, state.ActiveRecord().AssertionPath)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var assertion awid.EncryptionKeyAssertion
	if err := json.Unmarshal(data, &assertion); err != nil {
		t.Fatal(err)
	}
	assertion.Signature = strings.Repeat("A", len(assertion.Signature))
	tampered, err := json.Marshal(assertion)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "show", "--message-id", "m-1", "--json")
	if show.exit != 2 || requests() != 0 {
		t.Fatalf("a bad assertion signature: exit %d, %d requests; stdout=%s", show.exit, requests(), show.stdout)
	}
}
