package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A chat with one participant whose identity and address are at another
// registry than the writer's is continued for that identity: a plain message
// is signed for its permanent ID, and an encrypted one is locked to its current
// key, which only its own domain's registry can say. The writer's registry
// does not know the identity.
func TestAChatIsContinuedForAnIdentityOfAnotherRegistry(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	t.Setenv("APP_ENV", "development")
	t.Setenv("AWEB_FEDERATION_TEST", "1")
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx, "AW_COMMAND_SERVER_HOST=localhost",
		"AWEB_FEDERATION_TEST=1", "SSL_CERT_FILE="+filepath.Join(testRegistryTLSDirectory(t), "ca.pem"))
	resolver := world.stack.TXTResolver()
	previous := identityPinResolver
	identityPinResolver = resolver
	t.Cleanup(func() { identityPinResolver = previous })

	bob := world.admitToTeam(t, ctx, "bob")
	teamID := world.servedTeam(t, ctx, bob)

	// Rae has replaced the key that the identity was made with.
	first, current := newKey(t), newKey(t)
	identity, chain := world.registeredMember(t, ctx, first)
	if _, err := world.identityRegistry.RotateDIDKey(ctx, world.idRegistry, identity.StableID, first, current); err != nil {
		t.Fatalf("replace rae's key: %v", err)
	}
	identity.DID = didOf(current)
	if _, err := world.identityRegistry.RegisterAddressAt(ctx, world.idRegistry, world.idDomain, "rae", identity.StableID, identity.DID, world.idNamespaceKey); err != nil {
		t.Fatalf("register rae's address: %v", err)
	}
	rae := world.admit(t, ctx, "rae", crossIssuerMember{key: current, identity: identity, chain: chain, teamKey: bob.teamKey})
	raeAddress := world.idDomain + "/rae"

	homes := map[string]standinghome.Home{}
	for name, member := range map[string]crossIssuerMember{"bob": bob, "rae": rae} {
		home := recordedHome(t, member, teamID, world.idRegistry, world.teamRegistry)
		if name == "rae" {
			writeIdentity(t, home.Root, awconfig.WorktreeIdentity{DID: identity.DID, StableID: identity.StableID, Address: raeAddress, RegistryURL: world.idRegistry})
		}
		if _, err := executeWorkspaceConnect(ctx, home, world.stack.ServerURL, teamID, resolver); err != nil {
			t.Fatalf("connect %s: %v", name, err)
		}
		homes[name] = home
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// As a process of its own, which finds the registries' hosts in the zone.
	run := func(name string, args ...string) awebRun {
		t.Helper()
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", []string{clientZoneEnv + "=" + world.stack.zoneAddress()},
			append([]string{"--identity-home", homes[name].Root, "--team", teamID, "--json"}, args...)...)
		if r.exit != 0 {
			t.Fatalf("%s %q: exit %d %s%s", name, args, r.exit, r.stdout, r.stderr)
		}
		return r
	}
	for name := range homes {
		run(name, "id", "encryption-key", "setup")
	}

	for _, mode := range []string{"--plaintext", "--e2ee"} {
		t.Run(mode, func(t *testing.T) {
			var started struct {
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal(run("bob", "chat", "send-and-leave", raeAddress, "started", mode, "--start-conversation").stdout, &started); err != nil || started.SessionID == "" {
				t.Fatalf("start: %+v %v", started, err)
			}
			before := len(readStandingReceipts(t, world.receipts))
			run("bob", "chat", "send", "--session-id", started.SessionID, "--body", "continued", mode)
			asked := map[string]int{}
			for _, r := range readStandingReceipts(t, world.receipts)[before:] {
				if r.Method == http.MethodGet && r.Service != "server" && strings.Contains(r.Path, identity.StableID) {
					asked[r.Service]++
				}
			}

			var history awid.ChatHistoryResponse
			if err := json.Unmarshal(run("rae", "chat", "history", "--session-id", started.SessionID).stdout, &history); err != nil {
				t.Fatal(err)
			}
			var continued *awid.ChatMessage
			for i := range history.Messages {
				if history.Messages[i].Body == "continued" {
					continued = &history.Messages[i]
				}
			}
			// Bob is of rae's team, with a permanent ID at rae's registry and
			// no address.
			if continued == nil || continued.VerificationStatus != awid.Verified {
				t.Fatalf("rae does not read bob's message as verified: %+v", history.Messages)
			}
			if mode == "--plaintext" {
				var signed awid.MessageEnvelope
				if err := json.Unmarshal([]byte(continued.SignedPayload), &signed); err != nil {
					t.Fatal(err)
				}
				if signed.To != identity.StableID || signed.ToStableID != identity.StableID {
					t.Fatalf("signed for %q (ID %q), want %s", signed.To, signed.ToStableID, identity.StableID)
				}
				return
			}
			if continued.Encrypted == nil || len(continued.Encrypted.Recipients) != 1 {
				t.Fatalf("not encrypted to one reader: %+v", continued.Encrypted)
			}
			if to := continued.Encrypted.Recipients[0]; to.DID != identity.DID || to.StableID != identity.StableID {
				t.Fatalf("locked to %s (%s), want the current key %s", to.DID, to.StableID, identity.DID)
			}
			if asked[idRegistryService] == 0 || len(asked) != 1 {
				t.Fatalf("asked for rae: %v, want rae's own registry only", asked)
			}
		})
	}

	// Rae's ID is ended at its own registry, which is not the team's: that one
	// says who answered for what rae wrote before, and after.
	run("rae", "mail", "send", "--to", "bob", "--subject", "before", "--body", "before", "--plaintext")
	awaitSecondAfter(t, ctx, time.Now()) // The service gives a message's time in whole seconds.
	cutoff := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	run("rae", "mail", "send", "--to", "bob", "--subject", "after", "--body", "after", "--plaintext")
	read := func() map[string]answeredMessage {
		t.Helper()
		var inbox struct {
			Messages []answeredMessage `json:"messages"`
		}
		if err := json.Unmarshal(run("bob", "mail", "inbox", "--show-all").stdout, &inbox); err != nil {
			t.Fatal(err)
		}
		mails := map[string]answeredMessage{}
		for _, m := range inbox.Messages {
			mails[m.Body] = m
		}
		return mails
	}
	for when, m := range read() {
		if m.VerificationStatus != awid.Verified || m.Responsibility == nil || m.Responsibility.Reason != "verified" {
			t.Errorf("%s, while the ID stands: %s, %+v", when, m.VerificationStatus, m.Responsibility)
		}
	}
	head, err := idRevokeHead(ctx, idStatusAt(world.identityRegistry, resolver, world.idRegistry), world.idDomain, identity.StableID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.identityRegistry.RevokeIDCertificateAt(ctx, world.idRegistry, world.idDomain, identity.StableID, awid.KeySigner(world.idNamespaceKey), &head, &cutoff); err != nil {
		t.Fatal(err)
	}
	mails := read()
	if m := mails["before"]; m.VerificationStatus != awid.Verified || m.Responsibility == nil || m.Responsibility.EndedAt == "" {
		t.Errorf("before the ID ended: %s, %+v", m.VerificationStatus, m.Responsibility)
	}
	if m := mails["after"]; m.VerificationStatus != awid.Failed || m.Responsibility == nil || !m.Responsibility.Ended() {
		t.Errorf("after the ID ended: %s, %+v", m.VerificationStatus, m.Responsibility)
	}
}
