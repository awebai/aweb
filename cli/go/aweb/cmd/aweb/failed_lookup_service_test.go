package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// failingRecord is a DNS that cannot look up the _awid record of one domain.
type failingRecord struct {
	awid.TXTResolver
	domain string
}

func (r failingRecord) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if strings.TrimSuffix(name, ".") == awid.AWIDTXTName(r.domain) {
		return nil, &net.DNSError{Name: name, Err: "i/o timeout", IsTimeout: true}
	}
	return r.TXTResolver.LookupTXT(ctx, name)
}

// Over two real registries: a domain lives at one, and the reader's still holds
// an address of it, of somebody who has it no longer. While the domain's record
// cannot be looked up, that holder is not confirmed and no send goes to them.
func TestAHolderFromBeforeIsNobodyWhileTheLookupFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newCrossIssuerWorld(t, ctx)
	ids := map[string]string{}
	keys := map[string]ed25519.PrivateKey{}
	for _, at := range []string{w.teamRegistry, w.idRegistry} {
		registry := w.registryClient(t, at)
		if at == w.teamRegistry {
			if _, err := registry.RegisterNamespaceAt(ctx, at, w.idDomain, didOf(w.idNamespaceKey), w.idNamespaceKey); err != nil {
				t.Fatalf("the domain at the reader's registry: %v", err)
			}
		}
		key := newKey(t)
		id := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
		if _, err := registry.RegisterIdentity(ctx, at, didOf(key), id, key); err != nil {
			t.Fatal(err)
		}
		if _, err := registry.RegisterAddressAt(ctx, at, w.idDomain, "yara", id, didOf(key), w.idNamespaceKey); err != nil {
			t.Fatal(err)
		}
		ids[at], keys[at] = id, key
	}
	address := w.idDomain + "/yara"
	before, now := w.teamRegistry, w.idRegistry
	reader := func(dns awid.TXTResolver) (*awid.Client, *awid.RegistryResolver, *awid.PinStore) {
		t.Helper()
		resolver := awid.NewRegistryResolver(w.stack.RegistryHTTPClient(t), dns)
		for _, origin := range []string{before, now} {
			if err := resolver.TrustRegistryOrigin(origin); err != nil {
				t.Fatal(err)
			}
		}
		if err := resolver.SetIdentityRegistryURL(before, w.teamDomain); err != nil {
			t.Fatal(err)
		}
		client, err := awid.New(w.stack.ServerURL)
		if err != nil {
			t.Fatal(err)
		}
		pins := awid.NewPinStore()
		client.SetPinStore(pins, "")
		client.SetResolver(resolver)
		return client, resolver, pins
	}
	for _, c := range []struct {
		dns    string
		holder string
		want   awid.VerificationStatus
	}{
		{"works", now, awid.Verified}, {"works", before, awid.IdentityMismatch},
		{"fails", now, awid.VerificationStale}, {"fails", before, awid.VerificationStale},
	} {
		dns := w.stack.TXTResolver()
		if c.dns == "fails" {
			dns = failingRecord{dns, w.idDomain}
		}
		client, resolver, pins := reader(dns)
		who := map[string]string{now: "the holder", before: "the holder from before"}[c.holder]
		status, _ := client.NormalizeSenderTrust(ctx, awid.Verified, address, didOf(keys[c.holder]), ids[c.holder], nil, nil, nil)
		if status != c.want || (len(pins.Pins) != 0) != (c.want == awid.Verified) {
			t.Errorf("the lookup %s, %s: %s, stored %v; want %s", c.dns, who, status, pins.Pins, c.want)
		}
		to, err := resolver.Resolve(ctx, address)
		if c.dns == "fails" && err == nil || c.dns == "works" && (err != nil || to.StableID != ids[now]) {
			t.Errorf("the lookup %s: a send goes to %+v, %v", c.dns, to, err)
		}
	}
}

// The client as it configures itself, over the same two registries: a reader
// with an address and one without decide alike. The registry that a domain's
// record names answers for it, though the reader's holds the holder from
// before; and an organisation that inherits its parent's record, whose
// controller is not its own, is read there too. With no DNS, nobody new is
// confirmed, no send leaves, and the words name the domain and the cause.
func TestTheRecordSaysWhichRegistryAnswersWhoeverReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	t.Setenv("APP_ENV", "development")
	t.Setenv("AWEB_FEDERATION_TEST", "1")
	w := newCrossIssuerWorld(t, ctx)
	previous := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = previous })
	child, childKey := "acme."+w.idDomain, newKey(t)
	holder := func(at, domain, name string, controller ed25519.PrivateKey) (string, ed25519.PrivateKey) {
		t.Helper()
		registry, key := w.registryClient(t, at), newKey(t)
		id := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
		if _, err := registry.RegisterIdentity(ctx, at, didOf(key), id, key); err != nil {
			t.Fatal(err)
		}
		if _, err := registry.RegisterAddressAt(ctx, at, domain, name, id, didOf(key), controller); err != nil {
			t.Fatal(err)
		}
		return id, key
	}
	before := w.registryClient(t, w.teamRegistry)
	if _, err := before.RegisterNamespaceAt(ctx, w.teamRegistry, w.idDomain, didOf(w.idNamespaceKey), w.idNamespaceKey); err != nil {
		t.Fatal(err)
	}
	registerUnder(t, ctx, w, child, childKey)
	oldID, oldKey := holder(w.teamRegistry, w.idDomain, "yara", w.idNamespaceKey)
	nowID, nowKey := holder(w.idRegistry, w.idDomain, "yara", w.idNamespaceKey)
	childID, childHolder := holder(w.idRegistry, child, "theo", childKey)
	for id, held := range map[string]struct {
		at  string
		key ed25519.PrivateKey
	}{oldID: {w.teamRegistry, oldKey}, nowID: {w.idRegistry, nowKey}} {
		assertion, _ := encryptionKeyOf(t, held.key)
		if err := w.registryClient(t, held.at).PublishEncryptionKey(ctx, held.at, id, assertion); err != nil {
			t.Fatal(err)
		}
	}

	service := standinghome.Service{Base: w.stack.ServerURL, Registry: w.teamRegistry, IdentityRegistry: w.teamRegistry, Team: awid.BuildTeamID(w.teamDomain, "crew")}
	for reader, address := range map[string]string{"with an address": w.teamDomain + "/reader", "without an address": ""} {
		client := func() *aweb.Client {
			t.Helper()
			c, err := aweb.New(w.stack.ServerURL)
			if err != nil {
				t.Fatal(err)
			}
			if err := configureSenderResolution(c, awid.NewPinStore(), "", service, address); err != nil {
				t.Fatal(err)
			}
			return c
		}
		for _, lookup := range []string{"works", "fails"} {
			net.DefaultResolver = zoneResolver(w.stack.zoneAddress())
			if lookup == "fails" {
				net.DefaultResolver = zoneResolver("127.0.0.1:1")
			}
			for _, sender := range []struct {
				who, address, id string
				key              ed25519.PrivateKey
				works, fails     awid.VerificationStatus
			}{
				{"the holder", w.idDomain + "/yara", nowID, nowKey, awid.Verified, awid.VerificationStale},
				{"the holder from before", w.idDomain + "/yara", oldID, oldKey, awid.IdentityMismatch, awid.VerificationStale},
				{"a member of an organisation under it", child + "/theo", childID, childHolder, awid.Verified, awid.VerificationStale},
			} {
				want := map[string]awid.VerificationStatus{"works": sender.works, "fails": sender.fails}[lookup]
				if got, _ := client().NormalizeSenderTrust(ctx, awid.Verified, sender.address, didOf(sender.key), sender.id, nil, nil, nil); got != want {
					t.Errorf("a reader %s, the lookup %s, %s: %s; want %s", reader, lookup, sender.who, got, want)
				}
			}

			// What leaves a sender with a permanent ID, for the same address.
			var posted []awid.SendMessageRequest
			service.Base = recordedSends(t, awid.ConversationItem{ConversationType: "mail",
				ParticipantDIDs: []string{nowID}, ParticipantAddresses: []string{w.idDomain + "/yara"}}, &posted)
			key := newKey(t)
			c, err := awid.NewWithIdentity(service.Base, key, didOf(key))
			if err != nil {
				t.Fatal(err)
			}
			c.SetStableID(awid.ComputeStableID(key.Public().(ed25519.PublicKey)))
			c.SetRequireRecipientBindingForDirectAddresses(true)
			c.SetE2EEKey(encryptionKeyOf(t, key))
			if err := configureSenderResolution(&aweb.Client{Client: c}, awid.NewPinStore(), "", service, address); err != nil {
				t.Fatal(err)
			}
			_, sealed := c.SendMessage(ctx, &awid.SendMessageRequest{ToAddress: w.idDomain + "/yara", Body: "hello", EncryptE2EE: true})
			_, answer := c.SendMessage(ctx, &awid.SendMessageRequest{ConversationID: "33333333-3333-4333-8333-333333333333", Body: "hello", EncryptE2EE: true})
			if lookup == "works" {
				if sealed != nil || answer != nil || len(posted) != 2 {
					t.Fatalf("a sender %s: %d sealed mails left; %v; %v", reader, len(posted), sealed, answer)
				}
				for i, mail := range posted {
					to := mail.Encrypted.Recipients
					if len(to) != 1 || to[0].DID != didOf(nowKey) {
						t.Errorf("a sender %s, sealed mail %d (0 is new, 1 an answer): for %+v; want the holder, %s", reader, i, to, didOf(nowKey))
					}
				}
				continue
			}
			_, mail := c.SendMessage(ctx, &awid.SendMessageRequest{ToAddress: w.idDomain + "/yara", Body: "hello"})
			_, sealedChat := c.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAddresses: []string{w.idDomain + "/yara"}, Message: "hello", EncryptE2EE: true})
			_, chat := c.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAddresses: []string{w.idDomain + "/yara"}, Message: "hello"})
			if len(posted) != 0 {
				t.Errorf("a sender %s with no DNS: %d mails left", reader, len(posted))
			}
			for what, err := range map[string]error{"a sealed mail": sealed, "a sealed answer": answer, "mail": mail, "a sealed chat": sealedChat, "chat": chat} {
				if err == nil || !strings.Contains(err.Error(), "the registry of "+w.idDomain+" could not be looked up in DNS (") || !strings.Contains(err.Error(), "Nothing was sent") {
					t.Errorf("a sender %s, %s with no DNS: %v", reader, what, err)
				}
			}
		}
	}
}

// registerUnder registers child, whose controller is key, at the identity
// registry, authorised by the controller of the domain above it. No _awid record
// names child: it inherits.
func registerUnder(t *testing.T, ctx context.Context, w *crossIssuerWorld, child string, key ed25519.PrivateKey) {
	t.Helper()
	const path = "/v1/namespaces"
	body := []byte(`{"controller_did":"` + didOf(key) + `","domain":"` + child + `"}`)
	at := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, w.idRegistry+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	for _, signer := range []struct {
		key                           ed25519.PrivateKey
		operation                     string
		claims                        map[string]any
		authorization, stamp, payload string
	}{
		{key, "register", nil, "Authorization", awid.HeaderRequestTimestamp, awid.HeaderSignedPayload},
		{w.idNamespaceKey, "authorize_subdomain_registration", map[string]any{"child_domain": child, "controller_did": didOf(key)},
			"X-AWEB-Parent-Authorization", "X-AWEB-Parent-Timestamp", "X-AWEB-Parent-Signed-Payload"},
	} {
		payload, err := awid.ControllerRequestPayload(w.idRegistry, http.MethodPost, path, body, at, child, signer.operation, signer.claims)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set(signer.authorization, "DIDKey "+didOf(signer.key)+" "+base64.RawStdEncoding.EncodeToString(ed25519.Sign(signer.key, payload)))
		request.Header.Set(signer.stamp, at)
		request.Header.Set(signer.payload, base64.RawURLEncoding.EncodeToString(payload))
	}
	answer, err := w.stack.RegistryHTTPClient(t).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	if said, _ := io.ReadAll(answer.Body); answer.StatusCode != http.StatusOK {
		t.Fatalf("register %s under its parent: %d %s", child, answer.StatusCode, said)
	}
}

// encryptionKeyOf is a new encryption key of a registered identity, signed by
// its key.
func encryptionKeyOf(t *testing.T, key ed25519.PrivateKey) (*awid.EncryptionKeyAssertion, *ecdh.PrivateKey) {
	t.Helper()
	private, public, err := awid.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := awid.BuildEncryptionKeyAssertion(key, didOf(key), awid.ComputeStableID(key.Public().(ed25519.PublicKey)), public, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return assertion, private
}

// recordedSends is a service that takes every mail, keeps it in posted, and has
// one conversation. What leaves the client is the question here, before any
// service judges it.
func recordedSends(t *testing.T, conversation awid.ConversationItem, posted *[]awid.SendMessageRequest) string {
	t.Helper()
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var mail awid.SendMessageRequest
			if err := json.NewDecoder(r.Body).Decode(&mail); err != nil {
				t.Error(err)
			}
			*posted = append(*posted, mail)
			_ = json.NewEncoder(w).Encode(awid.SendMessageResponse{MessageID: mail.MessageID})
			return
		}
		_ = json.NewEncoder(w).Encode(conversation)
	}))
	t.Cleanup(service.Close)
	return service.URL
}

// Two lookups of a domain that fail side by side say it in different words, and
// are one piece of news until the domain answers.
func TestMailSyncNamesADomainThatFailsOnce(t *testing.T) {
	s := &mailSync{held: map[string]syncArrival{}, seen: map[string]struct{}{}}
	failed := func(domain, words string, unusable bool) *awid.DomainLookupError {
		return &awid.DomainLookupError{Domain: domain, Failure: words, Unusable: unusable}
	}
	for _, step := range []struct {
		what   string
		failed *awid.DomainLookupError
		says   bool
	}{
		{"the first", failed("acme.com", "port 1", false), true},
		{"beside it", failed("acme.com", "port 2", false), false},
		{"another domain", failed("other.org", "port 3", false), true},
		{"a record that cannot be used", failed("acme.com", "two records", true), true},
		{"no failure", nil, false},
	} {
		if got := s.saysLookup(step.failed); got != step.says {
			t.Errorf("%s: %v", step.what, got)
		}
	}
	s.held["m-1"] = syncArrival{messageID: "m-1", lookup: "acme.com"}
	s.remember(awid.InboxMessage{MessageID: "m-1"})
	if !s.saysLookup(failed("acme.com", "port 4", false)) || s.saysLookup(failed("other.org", "port 5", false)) {
		t.Error("after a mail of acme.com came, only acme.com is news again")
	}

	// A look at which the lookup worked, and the registry did not answer, leaves it named.
	s.errOut, s.heldMore = io.Discard, make(chan struct{}, 1)
	s.held["m-2"] = syncArrival{messageID: "m-2", lookup: "other.org"}
	s.hold(awid.InboxMessage{MessageID: "m-2", VerificationStatus: awid.VerificationStale})
	s.remember(awid.InboxMessage{MessageID: "m-2"})
	if !s.saysLookup(failed("other.org", "port 6", false)) {
		t.Error("a later failure of other.org is not said, though its mail came")
	}
}

// A mail that waited for a domain, and that the service no longer gives, ends the
// wait too: a later failure of the domain is news.
func TestMailSyncNamesADomainAgainWhenItsMailIsGone(t *testing.T) {
	s, _, _ := testSync()
	failed := &awid.DomainLookupError{Domain: "other.org", Failure: "i/o timeout"}
	if !s.saysLookup(failed) {
		t.Fatal("the first failure is not said")
	}
	s.held["m-1"] = syncArrival{messageID: "m-1", conversationID: "c-1", lookup: "other.org"}
	if _, err := s.retryHeld(t.Context(), &syncReaderFake{}); err != nil || s.holding() {
		t.Fatalf("the mail that the service no longer gives: %v, held %v", err, s.holding())
	}
	if !s.saysLookup(failed) {
		t.Error("no mail waits for other.org, and its next failure is not said")
	}
}

// On the real service, a first mail from another domain waits while its record
// cannot be looked up, and the person is told for what: by the inbox under the
// mail, and by mail sync once, however many mails wait. When DNS answers, the
// mail's line comes.
func TestAMailThatWaitsForALookupSaysSo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, team, run := w.mailing(t, ctx)
	asFounder := []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain}
	stack := w.stack
	stack.RegistryURL = w.pin
	registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	other := &teamWorld{stack: stack, registry: registry, domain: w.person.Domain, team: "ops", teamID: awid.BuildTeamID(w.person.Domain, "ops"), teamKey: newKey(t), namespaceKey: w.person.NamespaceKey}
	if _, err := standingregistry.CreateTeam(ctx, stack.TXTResolver(), stack.RegistryURL, other.domain, other.team, "Ops", didOf(other.teamKey), other.namespaceKey); err != nil {
		t.Fatal(err)
	}
	if opened := run(append([]string{"inbound-mode", "open"}, asFounder...)...); opened.exit != 0 {
		t.Fatalf("open the founder's inbound mode: %s %s", opened.stdout, opened.stderr)
	}
	una, _, _ := registeredMember(t, ctx, other, "una", "agent")
	var ids []string
	for _, body := range []string{"one", "two"} {
		ids = append(ids, run("--identity-home", una.Root, "mail", "send", "--to-address", w.domain+"/founder", "--subject", "S", "--plaintext", "--body", body).thread(t).MessageID)
	}

	previousDNS, previousTeam := net.DefaultResolver, teamServiceResolver
	t.Cleanup(func() { net.DefaultResolver, teamServiceResolver = previousDNS, previousTeam })
	net.DefaultResolver, teamServiceResolver = zoneResolver("127.0.0.1:1"), stack.TXTResolver()
	why := "the registry of " + other.domain + " could not be looked up in DNS ("
	sync := startMailSync(t, asFounder...)
	waitFor(t, "mail sync's word on stderr", func() bool { return strings.Contains(sync.stderr.String(), why) })
	var stdout, stderr bytes.Buffer
	if exit := runCLI(append([]string{"mail", "inbox", "--show-all"}, asFounder...), &stdout, &stderr); exit != 0 || strings.Count(stdout.String(), "Its sender cannot be checked now: "+why) != 2 {
		t.Errorf("the inbox: exit %d\n%s%s", exit, stdout.String(), stderr.String())
	}
	net.DefaultResolver = zoneResolver(stack.zoneAddress())
	for range ids {
		sync.until("the line of a mail that waited", func(line map[string]any) bool {
			mail, _ := line["mail"].(map[string]any)
			id, _ := mail["message_id"].(string)
			return line["type"] == "mail" && (id == ids[0] || id == ids[1])
		})
	}
	if said := strings.Count(sync.stderr.String(), why); said != 1 {
		t.Errorf("mail sync said it %d times:\n%s", said, sync.stderr.String())
	}
	sync.ends()
}
