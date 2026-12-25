package main

import (
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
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
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	stableID := identity.StableID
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

// reissueMembership ends the member's certificate, which names the key before
// the rotation, and gives its home one for key, connected to the service.
func reissueMembership(t *testing.T, ctx context.Context, w *teamWorld, home standinghome.Home, key ed25519.PrivateKey) {
	t.Helper()
	old, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(home.Root, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registry.RevokeCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, old.CertificateID, w.teamKey); err != nil {
		t.Fatal(err)
	}
	cert, err := awid.SignTeamCertificate(w.teamKey, awid.TeamCertificateFields{
		Team: w.teamID, MemberDIDKey: didOf(key), MemberDIDAW: old.MemberDIDAW, MemberAddress: old.MemberAddress, Alias: old.Alias, IdentityScope: old.IdentityScope,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registry.RegisterCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, cert, w.teamKey); err != nil {
		t.Fatal(err)
	}
	if _, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(home.Root, w.teamID, cert); err != nil {
		t.Fatal(err)
	}
	chain, err := awconfig.LoadInstalledIDChain(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	client, err := awid.NewWithCertificate(w.stack.ServerURL, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetIDChain(chain.Bundle); err != nil {
		t.Fatal(err)
	}
	resp, err := client.DoRaw(ctx, http.MethodPost, "/v1/connect", "application/json", map[string]string{"hostname": "test-host", "workspace_path": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if answer, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK {
		t.Fatalf("connect %s with its new certificate: %d %s", old.Alias, resp.StatusCode, answer)
	}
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
