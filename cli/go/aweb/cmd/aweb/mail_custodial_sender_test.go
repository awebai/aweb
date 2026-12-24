package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// registerAddressWithCustody registers domain/name, as the namespace
// controller, stating who holds the identity's key: the registry's address
// registration with identity_custody, which only a hosted issuer writes (the
// client never does), under the covering controller envelope.
func registerAddressWithCustody(t *testing.T, ctx context.Context, w *teamWorld, name, didAW, didKey, custody string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"name": name, "did_aw": didAW, "current_did_key": didKey, "identity_custody": custody})
	if err != nil {
		t.Fatal(err)
	}
	aud, err := awid.CanonicalRegistryServerOrigin(w.stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/namespaces/" + w.domain + "/addresses"
	timestamp := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	payload, err := awid.ControllerRequestPayload(aud, http.MethodPost, path, body, timestamp, w.domain, "register_address", map[string]any{"name": name})
	if err != nil {
		t.Fatal(err)
	}
	controller, signature, err := awid.KeySigner(w.namespaceKey)(payload)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, aud+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(awid.HeaderRequestTimestamp, timestamp)
	request.Header.Set(awid.HeaderSignedPayload, base64.RawURLEncoding.EncodeToString(payload))
	request.Header.Set("Authorization", "DIDKey "+controller+" "+base64.RawStdEncoding.EncodeToString(signature))
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var answer struct {
		IdentityCustody string `json:"identity_custody"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&answer) != nil || answer.IdentityCustody != custody {
		t.Fatalf("register %s/%s with custody %s: status %d, custody %q", w.domain, name, custody, response.StatusCode, answer.IdentityCustody)
	}
}

// A mail from an identity whose key a service holds reads verified_custodial,
// never plain verified: the receiver's client reads who holds the sender's
// key from the address its namespace controller registered
// (docs/trust-model.md, "Hosted authority and custodial identity"). A sender
// registered as holding their own key reads verified.
func TestMailFromAHeldKeyReadsVerifiedCustodial(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	pat, _, _ := registeredMember(t, ctx, w, "pat", "agent")
	rae, _, _ := registeredMember(t, ctx, w, "rae", "agent")
	hal, _, _ := registeredMemberAt(t, ctx, w, "hal", "agent", nil, string(awid.AddressClaimCustodyHostedCustodial))
	run := func(root string, args ...string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", root, "--team", w.teamID}, args...)...)
	}
	received := func(sender standinghome.Home, subject string) awid.VerificationStatus {
		t.Helper()
		if r := run(sender.Root, "mail", "send", "--to", "pat", "--subject", subject, "--body-file", bodyFile(t, subject), "--json"); r.exit != 0 {
			t.Fatalf("the mail %q: exit %d; stdout=%s stderr=%s", subject, r.exit, r.stdout, r.stderr)
		}
		r := run(pat.Root, "mail", "inbox", "--json")
		var inbox awid.InboxResponse
		if r.exit != 0 || json.Unmarshal(r.stdout, &inbox) != nil {
			t.Fatalf("pat's inbox: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
		}
		for _, m := range inbox.Messages {
			if m.Subject == subject {
				return m.VerificationStatus
			}
		}
		t.Fatalf("pat's inbox has no %q: %s", subject, r.stdout)
		return ""
	}
	// Reached by address, the registry's answer for the address says the same.
	custody := func(name string) string {
		t.Helper()
		resolver := awid.NewRegistryResolver(nil, w.stack.TXTResolver())
		if err := resolver.TrustRegistryOrigin(w.stack.RegistryURL); err != nil {
			t.Fatal(err)
		}
		if err := resolver.SetFallbackRegistryURL(w.stack.RegistryURL); err != nil {
			t.Fatal(err)
		}
		identity, err := resolver.Resolve(ctx, w.domain+"/"+name)
		if err != nil {
			t.Fatalf("resolve %s's address: %v", name, err)
		}
		return identity.Custody
	}
	if got := custody("rae"); got != awid.CustodySelf {
		t.Fatalf("rae's address resolves with custody %q, want self", got)
	}
	if got := received(rae, "own key"); got != awid.Verified {
		t.Fatalf("mail from a sender who holds their key reads %q, want verified", got)
	}
	if got := custody("hal"); got != awid.CustodyCustodial {
		t.Fatalf("hal's address, registered as held, resolves with custody %q, want custodial", got)
	}
	if got := received(hal, "held key"); got != awid.VerifiedCustodial {
		t.Fatalf("mail from a sender whose key a service holds reads %q, want verified_custodial", got)
	}
}

// A teammate with a registered ID and no registered address has no custody
// statement at the registry (it answers 404 for their name): the roster
// answers them, they hold their own key, their mail reads verified, and a
// teammate still reaches them by name.
func TestMailFromATeammateWithNoRegisteredAddressReadsVerified(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	pat, _, _ := registeredMember(t, ctx, w, "pat", "agent")
	sam, _, _ := registeredMemberAt(t, ctx, w, "sam", "agent", nil, "")
	run := func(root string, args ...string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", root, "--team", w.teamID}, args...)...)
	}
	if r := run(sam.Root, "mail", "send", "--to", "pat", "--subject", "no address", "--body-file", bodyFile(t, "no address"), "--json"); r.exit != 0 {
		t.Fatalf("sam's mail: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	r := run(pat.Root, "mail", "inbox", "--json")
	var inbox awid.InboxResponse
	if r.exit != 0 || json.Unmarshal(r.stdout, &inbox) != nil || len(inbox.Messages) != 1 {
		t.Fatalf("pat's inbox: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	if m := inbox.Messages[0]; m.Subject != "no address" || m.VerificationStatus != awid.Verified {
		t.Fatalf("mail from a teammate with no registered address reads %q (%q), want verified", m.VerificationStatus, m.Subject)
	}
	if r := run(pat.Root, "mail", "send", "--to", "sam", "--subject", "by name", "--body-file", bodyFile(t, "by name"), "--json"); r.exit != 0 {
		t.Fatalf("pat's mail to sam: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	r = run(sam.Root, "mail", "inbox", "--json")
	if r.exit != 0 || json.Unmarshal(r.stdout, &inbox) != nil || len(inbox.Messages) != 1 || inbox.Messages[0].Subject != "by name" {
		t.Fatalf("sam's inbox: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
}
