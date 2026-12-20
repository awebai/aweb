package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func runKeyCommand(t *testing.T, ctx context.Context, bin string, home standinghome.Home, team string, args ...string) (keyOutput, awebRun) {
	t.Helper()
	full := append([]string{"--identity-home", home.Root, "--team", team, "id", "encryption-key"}, args...)
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append(full, "--json")...)
	var out keyOutput
	if r.exit == 0 {
		if err := json.Unmarshal(r.stdout, &out); err != nil {
			t.Fatalf("%v stdout %q: %v", args, r.stdout, err)
		}
	}
	return out, r
}

// setup, show and rotate are aw's: show refuses a home with no keyring;
// setup creates the key and publishes it, then publishes it again; show reads
// it; rotate makes a new key active and publishes it, keeping the old one, so
// mail sealed to either key still opens.
func TestEncryptionKeyCommandsSetUpShowAndRotate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, aliceKey, _ := member(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")

	if _, r := runKeyCommand(t, ctx, bin, alice, w.teamID, "show"); r.exit != 2 || !strings.Contains(string(r.stdout), "no local E2E encryption key state") {
		t.Fatalf("show with no keyring: exit %d; stdout=%s", r.exit, r.stdout)
	}
	if _, r := runKeyCommand(t, ctx, bin, alice, w.teamID, "rotate"); r.exit != 2 || !strings.Contains(string(r.stdout), "setup") {
		t.Fatalf("rotate with no keyring: exit %d; stdout=%s", r.exit, r.stdout)
	}

	created, r := runKeyCommand(t, ctx, bin, alice, w.teamID, "setup")
	if r.exit != 0 || created.Status != "created" || !slices.Contains(created.Published, "aweb-service") ||
		!slices.Contains(created.PublishSkipped, "awid: local identity has no did:aw") || created.Warning == "" {
		t.Fatalf("setup: exit %d %+v; stderr=%s", r.exit, created, r.stderr)
	}
	if publishedKeyID(t, ctx, bob, didOf(aliceKey)) != created.KeyID {
		t.Fatal("setup did not publish the key to the roster")
	}
	if state, err := awconfig.LoadEncryptionKeyStateFrom(created.StatePath); err != nil || state.ActiveRecord().PublishedAt == "" {
		t.Fatalf("setup did not record the publication: %v", err)
	}
	if again, r := runKeyCommand(t, ctx, bin, alice, w.teamID, "setup"); r.exit != 0 || again.Status != "published" || again.KeyID != created.KeyID {
		t.Fatalf("setup again: exit %d %+v", r.exit, again)
	}
	shown, r := runKeyCommand(t, ctx, bin, alice, w.teamID, "show")
	if r.exit != 0 || shown.Status != "present" || shown.KeyID != created.KeyID || shown.PrivateKey != created.PrivateKey {
		t.Fatalf("show: exit %d %+v", r.exit, shown)
	}
	if _, err := os.Stat(shown.PrivateKey); err != nil {
		t.Fatalf("show names a private key file that is not there: %v", err)
	}

	before, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "s", Body: "for the first key", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	rotated, r := runKeyCommand(t, ctx, bin, alice, w.teamID, "rotate")
	if r.exit != 0 || rotated.Status != "rotated" || rotated.KeyID == created.KeyID || !slices.Contains(rotated.Published, "aweb-service") {
		t.Fatalf("rotate: exit %d %+v", r.exit, rotated)
	}
	if publishedKeyID(t, ctx, bob, didOf(aliceKey)) != rotated.KeyID {
		t.Fatal("rotate did not publish the new key to the roster")
	}
	// A new sender encrypts to the key the roster now publishes.
	_, _, carol := keyedMember(t, ctx, w, "carol")
	after, err := carol.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "s", Body: "for the second key", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	if body := showBody(t, ctx, bin, alice, w.teamID, before.MessageID); body != "for the first key" {
		t.Fatalf("mail to the rotated-out key opened as %q", body)
	}
	if body := showBody(t, ctx, bin, alice, w.teamID, after.MessageID); body != "for the second key" {
		t.Fatalf("mail to the new key opened as %q", body)
	}
}

// setup for a registered identity publishes at its pinned registry too.
func TestEncryptionKeySetupPublishesARegisteredIdentityAtItsRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	rae, raeKey, _ := registeredMember(t, ctx, w, "rae", "agent")

	out, r := runKeyCommand(t, ctx, bin, rae, w.teamID, "setup")
	if r.exit != 0 || out.Status != "created" || !slices.Contains(out.Published, "awid:"+w.stack.RegistryURL) || !slices.Contains(out.Published, "aweb-service") {
		t.Fatalf("setup: exit %d %+v; stdout=%s stderr=%s", r.exit, out, r.stdout, r.stderr)
	}
	resolved, err := w.registry.ResolveKeyAtOnce(ctx, w.stack.RegistryURL, awid.ComputeStableID(raeKey.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	if resolved.EncryptionKey == nil || resolved.EncryptionKey.EncryptionKeyID != out.KeyID {
		t.Fatalf("the registry publishes %+v, not %s", resolved.EncryptionKey, out.KeyID)
	}
}

// A valid keyring with no active key is aw's "no active key" state, not a
// damaged keyring: setup creates and publishes the key, as aw's does, and a
// read before that reads without decryption with aw's warning. A home with no
// keyring was never given keys, and reads plain mail with no warning.
func TestEncryptionKeySetupInitializesAKeyringWithNoActiveKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, aliceKey, _ := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "s", Body: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	read := func() awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", source.MessageID, "--json")
	}
	if show := read(); show.exit != 0 || len(show.stderr) != 0 {
		t.Fatalf("a read with no keyring: exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}
	if err := awconfig.SaveEncryptionKeyStateTo(filepath.Join(alice.Root, standinghome.KeyringFile), &awconfig.EncryptionKeyState{}); err != nil {
		t.Fatal(err)
	}
	show := read()
	if show.exit != 0 || !strings.Contains(string(show.stderr), "E2E decryption unavailable") {
		t.Fatalf("a read with no active key: exit %d; stdout=%s stderr=%s", show.exit, show.stdout, show.stderr)
	}

	created, r := runKeyCommand(t, ctx, bin, alice, w.teamID, "setup")
	if r.exit != 0 || created.Status != "created" {
		t.Fatalf("setup with no active key: exit %d %+v; stdout=%s", r.exit, created, r.stdout)
	}
	if publishedKeyID(t, ctx, bob, didOf(aliceKey)) != created.KeyID {
		t.Fatal("setup did not publish the created key")
	}
}

// A keyring that keeps its keys but selects none still opens stored mail by
// the key the wrap names, as aw's archive loader does whatever the active
// selection (cli/go/cmd/aw/mail.go:631-640).
func TestAKeyringWithNoActiveKeyStillOpensMailByTheWrapsKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")
	sealed, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "s", Body: "kept key", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	if body := showBody(t, ctx, bin, alice, w.teamID, sealed.MessageID); body != "kept key" {
		t.Fatalf("with the active key the mail opened as %q", body)
	}

	statePath := filepath.Join(alice.Root, standinghome.KeyringFile)
	state, err := awconfig.LoadEncryptionKeyStateFrom(statePath)
	if err != nil {
		t.Fatal(err)
	}
	state.ActiveKeyID = ""
	if err := awconfig.SaveEncryptionKeyStateTo(statePath, state); err != nil {
		t.Fatal(err)
	}
	if body := showBody(t, ctx, bin, alice, w.teamID, sealed.MessageID); body != "kept key" {
		t.Fatalf("with no active selection the mail opened as %q", body)
	}
}
