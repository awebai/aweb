package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The service judges a recipient whose namespace names no delivery origin: it
// delivers to an identity that lives there, and refuses another one with
// nothing stored, for mail and for chat. The signed binding of the recipient
// is the one that a published origin gives.
func TestMailToARecipientWithoutADeliveryOrigin(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("AWEB_FEDERATION_TEST", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	elsewhere := &teamWorld{domain: freshDomain(t), namespaceKey: newKey(t)}
	w := newTeamWorld(t, ctx, "AW_COMMAND_SERVER_HOST=localhost",
		"SSL_CERT_FILE="+filepath.Join(testRegistryTLSDirectory(t), "ca.pem"),
		"AW_COMMAND_PEER_DOMAIN="+elsewhere.domain, "AW_COMMAND_PEER_CONTROLLER="+didOf(elsewhere.namespaceKey))
	elsewhere.stack, elsewhere.registry = w.stack, w.registry
	if _, err := w.registry.RegisterNamespaceAt(ctx, w.stack.RegistryURL, elsewhere.domain, didOf(elsewhere.namespaceKey), elsewhere.namespaceKey); err != nil {
		t.Fatal(err)
	}
	sender, senderKey, _ := registeredMember(t, ctx, w, "pat", "agent")
	resident, residentKey, _ := registeredMember(t, ctx, w, "rae", "agent")
	client := func(home standinghome.Home, key ed25519.PrivateKey) *awid.Client {
		cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(home.Root, w.teamID)
		if err != nil {
			t.Fatal(err)
		}
		c, err := awid.NewWithCertificate(w.stack.ServerURL, key, cert)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	reader := client(resident, residentKey)
	publishAtRegistry(t, ctx, w, resident, residentKey)
	address, stable := w.domain+"/rae", awid.ComputeStableID(residentKey.Public().(ed25519.PublicKey))

	run := func(home standinghome.Home, args ...string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", []string{clientZoneEnv + "=" + w.stack.zoneAddress()},
			append([]string{"--identity-home", home.Root, "--team", w.teamID}, args...)...)
	}
	send := func(to string, args ...string) awebRun {
		return run(sender, append([]string{"mail", "send", "--to-address", to, "--subject", "No origin",
			"--body-file", bodyFile(t, "to "+to), "--json"}, args...)...)
	}
	chatTo := func(to string, args ...string) awebRun {
		return run(sender, append([]string{"chat", "send-and-leave", to, "--start-conversation",
			"--body-file", bodyFile(t, "to "+to), "--json"}, args...)...)
	}
	want := map[string]any{"to": address, "to_did": didOf(residentKey), "to_stable_id": stable}
	// reads has the resident read a message sent to the address to, the last one
	// that args show.
	reads := func(t *testing.T, to, mode string, args ...string) {
		t.Helper()
		var read struct {
			Messages []struct {
				Body               string `json:"body"`
				ContentMode        string `json:"content_mode"`
				VerificationStatus string `json:"verification_status"`
			} `json:"messages"`
		}
		shown := run(resident, append(args, "--json")...)
		if shown.exit != 0 || json.Unmarshal(shown.stdout, &read) != nil || len(read.Messages) == 0 {
			t.Fatalf("the resident's read: exit %d; stdout=%s stderr=%s", shown.exit, shown.stdout, shown.stderr)
		}
		if got := read.Messages[len(read.Messages)-1]; got.Body != "to "+to || got.ContentMode != mode || got.VerificationStatus != string(awid.Verified) {
			t.Fatalf("the resident read %+v", got)
		}
	}
	deliver := func(t *testing.T, origin string) {
		t.Helper()
		for mode, args := range map[string][]string{awid.ContentModeEncryptedV2: {"--e2ee"}, awid.ContentModeLegacyPlaintextV1: nil} {
			sent := decodeSend(t, send(address, args...))
			reads(t, address, mode, "mail", "show", "--message-id", sent.MessageID)

			// What the sender signed, as the service gives it to the resident.
			resp, err := reader.DoRaw(ctx, http.MethodGet, "/v1/messages/inbox?message_id="+sent.MessageID, "application/json", nil)
			if err != nil {
				t.Fatal(err)
			}
			var stored struct {
				Messages []struct {
					SignedPayload string `json:"signed_payload"`
					Envelope      struct {
						Routing map[string]any `json:"routing"`
					} `json:"encrypted_envelope"`
				} `json:"messages"`
			}
			err = json.NewDecoder(resp.Body).Decode(&stored)
			resp.Body.Close()
			if err != nil || len(stored.Messages) != 1 {
				t.Fatalf("the stored mail: %+v, %v", stored, err)
			}
			signed := stored.Messages[0].Envelope.Routing
			if mode == awid.ContentModeEncryptedV2 {
				if got, named := signed["delivery_origin"]; named != (origin != "") || named && got != origin {
					t.Fatalf("the encrypted mail names the origin %v, not %q: %v", got, origin, signed)
				}
			} else if err := json.Unmarshal([]byte(stored.Messages[0].SignedPayload), &signed); err != nil {
				t.Fatal(err)
			}
			for field, value := range want {
				if signed[field] != value {
					t.Fatalf("%s: signed %s is %v, not %v", mode, field, signed[field], value)
				}
			}
		}
	}
	t.Run("a resident", func(t *testing.T) { deliver(t, "") })
	t.Run("a resident, by chat", func(t *testing.T) {
		for mode, args := range map[string][]string{awid.ContentModeEncryptedV2: {"--e2ee"}, awid.ContentModeLegacyPlaintextV1: nil} {
			reads(t, address, mode, "chat", "history", "--session-id", decodeChatSend(t, chatTo(address, args...)).SessionID)
		}
	})
	t.Run("a resident, at an address in a namespace of another", func(t *testing.T) {
		if _, err := w.registry.RegisterAddressAt(ctx, w.stack.RegistryURL, elsewhere.domain, "rae", stable, didOf(residentKey), elsewhere.namespaceKey); err != nil {
			t.Fatal(err)
		}
		to := elsewhere.domain + "/rae"
		reads(t, to, awid.ContentModeLegacyPlaintextV1, "mail", "show", "--message-id", decodeSend(t, send(to)).MessageID)
		reads(t, to, awid.ContentModeLegacyPlaintextV1, "chat", "history", "--session-id", decodeChatSend(t, chatTo(to, "--plaintext")).SessionID)
	})

	stored := func() string {
		t.Helper()
		if host := os.Getenv("PGHOST"); !isLoopbackHost(host) || !strings.HasPrefix(w.stack.Database, "aw_command_") {
			t.Fatalf("the count of stored messages needs the disposable loopback database, PGHOST=%q", host)
		}
		out, err := exec.CommandContext(ctx, "psql", "-X", "-qAt", "-d", w.stack.Database, "-c",
			`SELECT (SELECT count(*) FROM aweb.messages), (SELECT count(*) FROM aweb.conversations),
				(SELECT count(*) FROM aweb.chat_messages), (SELECT count(*) FROM aweb.chat_sessions)`).CombinedOutput()
		if err != nil {
			t.Fatalf("count the stored messages: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	// The service names the reason, whether or not it serves the address's namespace.
	for _, away := range []struct {
		name, reason string
		world        *teamWorld
	}{
		{"not resident, in a namespace of this service", "recipient_route_missing", w},
		{"not resident, in a namespace of another", "recipient_route_missing", elsewhere},
	} {
		t.Run(away.name, func(t *testing.T) {
			key := newKey(t)
			id := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
			if _, err := w.registry.RegisterIdentity(ctx, w.stack.RegistryURL, didOf(key), id, key); err != nil {
				t.Fatal(err)
			}
			if _, err := w.registry.RegisterAddressAt(ctx, w.stack.RegistryURL, away.world.domain, "away", id, didOf(key), away.world.namespaceKey); err != nil {
				t.Fatal(err)
			}
			before := stored()
			for act, r := range map[string]awebRun{"mail": send(away.world.domain + "/away"), "chat": chatTo(away.world.domain + "/away")} {
				var refusal struct {
					Error struct {
						HTTPStatus int    `json:"http_status"`
						Reason     string `json:"reason"`
					} `json:"error"`
				}
				if r.exit == 0 || json.Unmarshal(r.stdout, &refusal) != nil ||
					refusal.Error.HTTPStatus != http.StatusFailedDependency || refusal.Error.Reason != away.reason {
					t.Errorf("%s: exit %d, want the service's refusal %q; stdout=%s stderr=%s", act, r.exit, away.reason, r.stdout, r.stderr)
				}
			}
			if after := stored(); after != before {
				t.Fatalf("a refused message changed the stored messages, conversations and chats from %s to %s", before, after)
			}
		})
	}
	t.Run("a wrong key", func(t *testing.T) {
		before := stored()
		_, err := client(sender, senderKey).SendMessage(ctx, &awid.SendMessageRequest{
			ToAddress: address, ToDID: didOf(newKey(t)), ToStableID: stable, Subject: "No origin", Body: "Signed for another key",
		})
		if status, _ := awid.HTTPStatusCode(err); status != http.StatusUnprocessableEntity {
			t.Fatalf("a mail signed for another key: %v", err)
		}
		if after := stored(); after != before {
			t.Fatalf("a refused mail changed the stored messages, conversations and chats from %s to %s", before, after)
		}
	})

	if _, err := w.registry.UpdateNamespaceDeliveryOriginAt(ctx, w.stack.RegistryURL, w.domain, w.namespaceKey, w.stack.ServerURL); err != nil {
		t.Fatal(err)
	}
	t.Run("a resident with an origin", func(t *testing.T) { deliver(t, w.stack.ServerURL) })
}
