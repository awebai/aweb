package awid

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// What settles that a sender's address does not exist is the answer of the
// domain's own registry, or of the one that this client verified the sender at
// before, with that registry's code. Until then their mail waits. And nothing
// stands in for a lookup that failed: not to refuse a sender, and not to
// confirm one that the reader's registry still holds from before.
func TestOnlyTheSendersOwnRegistrySaysThatTheirAddressIsGone(t *testing.T) {
	id := newCheckpointIdentity(t)
	holds := identityRegistry(t, id, id.oldDID, id.create)
	// A registry that gives body, a 404, for an address, and still has the ID.
	answers := func(body string) *httptest.Server {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(r.URL.Path, "/addresses/") {
				holds.Config.Handler.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(server.Close)
		return server
	}
	gone := answers(`{"detail":{"code":"address_not_found","message":"Address not found"}}`)
	noAPI := answers(`{"detail":"Not Found"}`)
	domainGone := answers(`{"detail":"Namespace not found"}`)

	env := &MessageEnvelope{Type: "mail", From: "acme.com/alice", FromDID: id.oldDID, FromStableID: id.stableID, To: "reader.example/bob", Body: "text",
		Timestamp: "2026-12-24T00:00:00Z", MessageID: "22222222-2222-4222-8222-222222222222", ConversationID: "33333333-3333-4333-8333-333333333333"}
	signature, err := SignMessage(seededKey(11), env)
	if err != nil {
		t.Fatal(err)
	}
	row := InboxMessage{MessageID: env.MessageID, ConversationID: env.ConversationID, Body: env.Body, FromDID: id.oldDID, FromStableID: id.stableID, FromAddress: env.From,
		CreatedAt: env.Timestamp, SignedPayload: CanonicalJSON(env), Signature: signature, SigningKeyID: id.oldDID}
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(InboxResponse{Messages: []InboxMessage{row}})
	}))
	defer service.Close()

	// The domain's registry and the reader's, by name, and what answers there.
	const domains, readers = "https://registry.acme.com", "https://registry.reader.example"
	var atDomains, atReaders atomic.Pointer[httptest.Server]
	registries := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			to := atReaders.Load()
			if address == "registry.acme.com:443" {
				to = atDomains.Load()
			}
			return (&net.Dialer{}).DialContext(ctx, network, to.Listener.Addr().String())
		},
	}}
	client := func(pins *PinStore, lookup registryTXTLookup, own string) (*Client, *RegistryResolver) {
		resolver := NewRegistryResolver(registries, &registryTXTResolver{lookups: map[string]registryTXTLookup{"_awid.acme.com": lookup}})
		routeUntrustedResolverRegistriesToInjectedClient(resolver)
		var err error
		if own == "" {
			err = resolver.SetAddresslessReaderRegistryURL(readers, readers, "team.example")
		} else {
			err = resolver.SetIdentityRegistryURL(readers, own)
		}
		if err != nil {
			t.Fatal(err)
		}
		c, err := New(service.URL)
		if err != nil {
			t.Fatal(err)
		}
		c.SetPinStore(pins, "")
		c.SetResolver(&ChainResolver{Registry: resolver, Pin: &PinResolver{Store: pins}})
		return c, resolver
	}
	read := func(pins *PinStore, lookup registryTXTLookup, own string) InboxMessage {
		t.Helper()
		c, _ := client(pins, lookup, own)
		got, err := c.Inbox(context.Background(), InboxParams{})
		if err != nil || len(got.Messages) != 1 {
			t.Fatal(err)
		}
		return got.Messages[0]
	}
	named := registryTXTLookup{records: []string{"awid=v1; controller=" + id.newDID + "; registry=" + domains + ";"}}
	none := registryTXTLookup{records: []string{"another record"}}
	failures := map[string]registryTXTLookup{
		"a timeout": {err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}},
		"SERVFAIL":  {err: &net.DNSError{Err: "server misbehaving", IsTemporary: true}},
	}
	// confirmed is a store that verified the sender under lookup.
	confirmed := func(lookup registryTXTLookup, own string) *PinStore {
		t.Helper()
		atDomains.Store(holds)
		atReaders.Store(holds)
		pins := NewPinStore()
		if m := read(pins, lookup, own); m.VerificationStatus != Verified {
			t.Fatalf("the sender while they have their address: %s", m.VerificationStatus)
		}
		return pins
	}

	const reader = "reader.example"
	for name, c := range map[string]struct {
		before, now registryTXTLookup
		own         string
		answer      *httptest.Server
		awaits      bool
	}{
		"the registry that the record names":                                  {named, named, reader, gone, false},
		"the reader's, where a domain without a record lives":                 {none, none, reader, gone, false},
		"a reader with no address, and a domain without a record":             {none, none, "", gone, false},
		"the reader's, while the record that names another one is away":       {named, none, reader, gone, true},
		"a reader with no address, the record that names another one away":    {named, none, "", gone, true},
		"the registry holds the domain no more":                               {named, named, reader, domainGone, false},
		"a 404 without the registry's code, at the one that the record names": {named, named, reader, noAPI, true},
	} {
		pins := confirmed(c.before, c.own)
		atDomains.Store(c.answer)
		atReaders.Store(c.answer)
		if m := read(pins, c.now, c.own); m.VerificationStatus != VerificationStale || m.AwaitsEvidence() != c.awaits {
			t.Errorf("%s: %s, awaits evidence %v; want stale, %v", name, m.VerificationStatus, m.AwaitsEvidence(), c.awaits)
		}
	}

	// Never verified at any registry: a first mail, and a sender known only by an
	// entry from before checkpoints. The domain has no record, and the reader's
	// registry says that the address is gone.
	atDomains.Store(gone)
	atReaders.Store(gone)
	if m := read(NewPinStore(), none, reader); m.VerificationStatus != IdentityMismatch {
		t.Errorf("a first mail: %s, want identity_mismatch", m.VerificationStatus)
	}
	for body, want := range map[*httptest.Server]VerificationStatus{domainGone: IdentityMismatch, noAPI: VerificationStale} {
		atDomains.Store(body)
		if m := read(NewPinStore(), named, reader); m.VerificationStatus != want || m.AwaitsEvidence() != (want == VerificationStale) {
			t.Errorf("a first mail, 404 of the registry itself %v: %s, awaits evidence %v", body == domainGone, m.VerificationStatus, m.AwaitsEvidence())
		}
	}
	old := NewPinStore()
	pinFor(old, id, id.oldDID)
	if m := read(old, none, reader); m.VerificationStatus != VerificationStale || m.AwaitsEvidence() {
		t.Errorf("an entry without a checkpoint: %s, awaits evidence %v", m.VerificationStatus, m.AwaitsEvidence())
	}

	// A sender whom this reader marked for a fork at their home, the domain's
	// registry: that counts whatever is said of the address.
	marked := func() *PinStore {
		t.Helper()
		joined, err := JoinPinStores(confirmed(named, reader), withCheckpoint(t, NewPinStore(), domains, id.stableID, head(1, "b", id.oldDID)))
		if err != nil || !joined.IdentityForked(id.stableID) {
			t.Fatalf("no mark: %v", err)
		}
		return joined
	}
	another := newCheckpointIdentity(t)
	another.stableID = "did:aw:somebodyelse"
	taken := identityRegistry(t, another, id.newDID, id.create)
	for name, c := range map[string]struct {
		now    registryTXTLookup
		answer *httptest.Server
		want   VerificationStatus
		awaits bool
		forked bool
	}{
		"the registry of the fork answers":        {named, holds, IdentityMismatch, false, true},
		"their address is gone":                   {named, gone, IdentityMismatch, false, true},
		"their address is somebody else's":        {named, taken, IdentityMismatch, false, false},
		"the domain's record cannot be looked up": {failures["a timeout"], gone, IdentityMismatch, false, true},
	} {
		pins := marked()
		atDomains.Store(c.answer)
		atReaders.Store(c.answer)
		if m := read(pins, c.now, reader); m.VerificationStatus != c.want || m.AwaitsEvidence() != c.awaits || m.RegistryForked() != c.forked {
			t.Errorf("a marked sender, %s: %s, awaits evidence %v, by the fork %v; want %s, %v, %v", name, m.VerificationStatus, m.AwaitsEvidence(), m.RegistryForked(), c.want, c.awaits, c.forked)
		}
	}

	for failure, lookup := range failures {
		// The reader's registry has no such address: no answer.
		atDomains.Store(holds)
		atReaders.Store(gone)
		first := NewPinStore()
		if m := read(first, lookup, reader); m.VerificationStatus != VerificationStale || !m.AwaitsEvidence() {
			t.Errorf("%s, first contact: %s, awaits evidence %v", failure, m.VerificationStatus, m.AwaitsEvidence())
		}
		if m := read(first, named, reader); m.VerificationStatus != Verified {
			t.Errorf("%s, then the lookup works: %s", failure, m.VerificationStatus)
		}
		if m := read(first, lookup, reader); m.VerificationStatus != Verified {
			t.Errorf("%s, a confirmed sender: %s; their entry vouches while nobody can be asked", failure, m.VerificationStatus)
		}
		// The reader's registry still holds the address from before, and the
		// domain's no longer does.
		atDomains.Store(gone)
		atReaders.Store(holds)
		pins := NewPinStore()
		if m := read(pins, lookup, reader); m.VerificationStatus != VerificationStale || len(pins.Pins) != 0 {
			t.Errorf("%s, a holder from before: %s, stored %v", failure, m.VerificationStatus, pins.Pins)
		}
		if _, resolver := client(NewPinStore(), lookup, reader); resolver != nil {
			if to, err := resolver.Resolve(context.Background(), env.From); err == nil {
				t.Errorf("%s: a send goes to %s", failure, to.DID)
			}
			if own, err := resolver.discoverAuthority(context.Background(), reader); err != nil || own.RegistryURL != readers {
				t.Errorf("%s, the reader's own domain: %+v, %v", failure, own, err)
			}
		}
	}
}

// Before a client says for good that an address is gone, it looks the domain's
// record up again: the one that it remembers may be from before the domain
// moved. A hundred mails of one domain are one look.
func TestTheRecordIsLookedUpAgainBeforeAnAddressIsGone(t *testing.T) {
	id := newCheckpointIdentity(t)
	gone := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"detail":{"code":"address_not_found","message":"Address not found"}}`)
	}))
	defer gone.Close()
	holds := identityRegistry(t, id, id.oldDID, id.create)
	names := func(registry string) registryTXTLookup {
		return registryTXTLookup{records: []string{"awid=v1; controller=" + id.newDID + "; registry=" + registry + ";"}}
	}
	const before, now = "https://registry.acme.com", "https://moved.acme.com"
	for name, c := range map[string]struct {
		record      registryTXTLookup
		known       bool // this client has confirmed the sender before
		elsewhere   bool // at another registry only
		first, then VerificationStatus
	}{
		"the record is the same":                                  {names(before), false, false, IdentityMismatch, IdentityMismatch},
		"the domain moved":                                        {names(now), false, false, VerificationStale, Verified},
		"the record cannot be found":                              {registryTXTLookup{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}, false, false, VerificationStale, VerificationStale},
		"a confirmed sender, the record is the same":              {names(before), true, false, VerificationStale, VerificationStale},
		"the record named the reader's own registry, and is away": {registryTXTLookup{records: []string{"another record"}}, true, true, VerificationStale, VerificationStale},
		"a confirmed sender whose domain moved":                   {names(now), true, false, VerificationStale, Verified},
	} {
		const readers = "https://registry.reader.example"
		remembered := names(before)
		if c.elsewhere {
			remembered = names(readers)
		}
		dns := &registryTXTResolver{lookups: map[string]registryTXTLookup{"_awid.acme.com": remembered}}
		resolver := NewRegistryResolver(&http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				to := gone
				if address == "moved.acme.com:443" {
					to = holds
				}
				return (&net.Dialer{}).DialContext(ctx, network, to.Listener.Addr().String())
			},
		}}, dns)
		routeUntrustedResolverRegistriesToInjectedClient(resolver)
		resolver.setRegistryPolicy(readers, "reader.example")
		if _, err := resolver.discoverAuthority(context.Background(), "acme.com"); err != nil {
			t.Fatal(err)
		}
		dns.mu.Lock()
		dns.lookups["_awid.acme.com"] = c.record
		dns.mu.Unlock()
		if gone := resolverAnswer(t, resolver); c.elsewhere {
			// The last word is not said while the domain may live elsewhere.
			client := &Client{pinStore: NewPinStore(), resolver: resolver}
			saveKnown(t, client.pinStore, id, knownState{now, id.create, id.oldDID})
			if client.addressIsGone(context.Background(), gone, id.stableID) {
				t.Errorf("%s: the address is gone for good", name)
			}
		}
		client, err := New("http://example")
		if err != nil {
			t.Fatal(err)
		}
		pins := NewPinStore()
		if c.known {
			pinFor(pins, id, id.oldDID)
		}
		if c.elsewhere {
			saveKnown(t, pins, id, knownState{now, id.create, id.oldDID})
		}
		client.SetPinStore(pins, "")
		client.SetResolver(&ChainResolver{Registry: resolver, Pin: &PinResolver{Store: pins}})
		for mail := range 100 {
			want := c.then
			if mail == 0 {
				want = c.first
			}
			if status, _ := client.NormalizeSenderTrust(context.Background(), Verified, "acme.com/alice", id.oldDID, id.stableID, nil, nil, nil); status != want {
				t.Fatalf("%s, mail %d: %s, want %s", name, mail+1, status, want)
			}
		}
		if calls := dns.callCount(); calls != 2 && c.record.err == nil {
			t.Errorf("%s: %d lookups for a hundred mails, want the first and one more", name, calls)
		}
	}
}

func resolverAnswer(t *testing.T, resolver *RegistryResolver) *addressGoneError {
	t.Helper()
	return &addressGoneError{error: &RegistryError{StatusCode: http.StatusNotFound}, domain: "acme.com", resolver: resolver,
		authority: DomainAuthority{RegistryURL: "https://registry.reader.example", own: true}}
}
