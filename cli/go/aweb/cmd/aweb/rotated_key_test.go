package main

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// rotateIdentityKey rotates a registered member's did:aw to a new key at the
// registry, and gives its home the new key and identity record while it keeps
// the team certificate issued to the old key, as a global identity's home is
// after a key rotation and before its certificate is reissued.
func rotateIdentityKey(t *testing.T, ctx context.Context, w *teamWorld, home standinghome.Home, old ed25519.PrivateKey, alias string) ed25519.PrivateKey {
	t.Helper()
	stableID := awid.ComputeStableID(old.Public().(ed25519.PublicKey))
	next := newKey(t)
	if _, err := w.registry.RotateDIDKey(ctx, w.stack.RegistryURL, stableID, old, next); err != nil {
		t.Fatalf("rotate %s's key at the registry: %v", alias, err)
	}
	if err := awid.SaveSigningKey(filepath.Join(home.Root, "signing.key"), next); err != nil {
		t.Fatal(err)
	}
	writeIdentity(t, home.Root, awconfig.WorktreeIdentity{DID: didOf(next), StableID: stableID, Address: w.domain + "/" + alias, RegistryURL: w.stack.RegistryURL})
	return next
}

// A global identity whose key rotated keeps its own conversation, as aw's
// continuation does (cli/go/cmd/aw/mail_sender_selection.go:60-87): its team
// certificate still names the old key, so the reply is signed by the
// identity's current key alone, and the other participant receives it in the
// same conversation, verified.
func TestMailReplyContinuesAfterTheIdentityKeyRotates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx, shortEvidenceSetting)
	bobHome, _, bob := member(t, ctx, w, "bob")
	pat, patKey, _ := registeredMember(t, ctx, w, "pat", "agent")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "pat", Subject: "before", Body: "to pat's old key"})
	if err != nil {
		t.Fatal(err)
	}
	rotateIdentityKey(t, ctx, w, pat, patKey, "pat")
	rotated := time.Now()
	// The service verified pat's ID chain when pat connected, under the old
	// key, and keeps that registry status fresh for shortEvidence from when it
	// was read (_STATUS_FRESH_SECONDS, awid/src/awid/id_certificates.py).
	// Within that window it refuses the rotated key with subject_mismatch,
	// for aw as for aweb, so the reply waits it out from the rotation.
	time.Sleep(time.Until(rotated.Add(shortEvidence + time.Second)))

	reply := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", pat.Root, "mail", "reply", source.MessageID, "--body-file", bodyFile(t, "from pat's new key"), "--json"))
	if reply.ConversationID != source.ConversationID {
		t.Fatalf("the reply went to conversation %s, not %s", reply.ConversationID, source.ConversationID)
	}
	if got := shownMessage(t, ctx, bin, bobHome, w.teamID, reply.MessageID); got.Body != "from pat's new key" || got.VerificationStatus != "verified" {
		t.Fatalf("bob received %+v", got)
	}
}

// The fallback is aw's and no wider: with an explicit --team the stale
// certificate is refused with aw's recovery, and a new thread, which is not a
// continuation, is refused for the certificate itself.
func TestARotatedIdentityKeyIsRefusedOutsideAContinuation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	_, _, bob := member(t, ctx, w, "bob")
	pat, patKey, _ := registeredMember(t, ctx, w, "pat", "agent")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "pat", Subject: "before", Body: "to pat's old key"})
	if err != nil {
		t.Fatal(err)
	}
	rotateIdentityKey(t, ctx, w, pat, patKey, "pat")

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--team", w.teamID, "mail", "reply", source.MessageID}, "reissue a certificate for the current signing key"},
		{[]string{"mail", "send", "--to", "bob", "--subject", "new"}, "is for another key than this home's"},
	} {
		full := append([]string{"--identity-home", pat.Root}, c.args...)
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append(full, "--body-file", bodyFile(t, "x"), "--json")...)
		if r.exit != 2 || !strings.Contains(string(r.stdout), c.want) {
			t.Fatalf("%v: exit %d; stdout=%s", c.args, r.exit, r.stdout)
		}
	}
}
