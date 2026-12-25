package awid

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// While the record of a sender's domain cannot be looked up, the reader's own
// registry stands in, and that it has no such address is no answer: nobody
// asked the domain's registry. Once the lookup works, the mail reads right.
func TestAStandInWithoutTheAddressIsNoAnswer(t *testing.T) {
	id := newCheckpointIdentity(t)
	key := seededKey(11)
	own := identityRegistry(t, id, id.oldDID, id.create)
	standIn := httptest.NewTLSServer(http.NotFoundHandler())
	defer standIn.Close()
	env := &MessageEnvelope{Type: "mail", From: "acme.com/alice", FromDID: id.oldDID, FromStableID: id.stableID, To: "reader.example/bob", Body: "text",
		Timestamp: "2026-12-24T00:00:00Z", MessageID: "22222222-2222-4222-8222-222222222222", ConversationID: "33333333-3333-4333-8333-333333333333"}
	signature, err := SignMessage(key, env)
	if err != nil {
		t.Fatal(err)
	}
	row := InboxMessage{MessageID: env.MessageID, ConversationID: env.ConversationID, Body: env.Body, FromDID: id.oldDID, FromStableID: id.stableID, FromAddress: env.From,
		CreatedAt: env.Timestamp, SignedPayload: CanonicalJSON(env), Signature: signature, SigningKeyID: id.oldDID}
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(InboxResponse{Messages: []InboxMessage{row}})
	}))
	defer service.Close()
	// The two registries by their names, which a record must give.
	const ownURL, standInURL = "https://registry.acme.com", "https://registry.reader.example"
	registries := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			to := standIn
			if address == "registry.acme.com:443" {
				to = own
			}
			return (&net.Dialer{}).DialContext(ctx, network, to.Listener.Addr().String())
		},
	}}
	defer registries.CloseIdleConnections()
	read := func(pins *PinStore, lookup registryTXTLookup) InboxMessage {
		t.Helper()
		resolver := NewRegistryResolver(registries, &registryTXTResolver{lookups: map[string]registryTXTLookup{"_awid.acme.com": lookup}})
		routeUntrustedResolverRegistriesToInjectedClient(resolver)
		resolver.setRegistryPolicy(standInURL, "reader.example")
		client, err := New(service.URL)
		if err != nil {
			t.Fatal(err)
		}
		client.SetPinStore(pins, "")
		client.SetResolver(resolver)
		got, err := client.Inbox(context.Background(), InboxParams{})
		if err != nil || len(got.Messages) != 1 {
			t.Fatal(err)
		}
		return got.Messages[0]
	}
	works := registryTXTLookup{records: []string{"awid=v1; controller=" + id.newDID + "; registry=" + ownURL + ";"}}
	for failure, dnsError := range map[string]*net.DNSError{
		"timeout":  {Err: "i/o timeout", IsTimeout: true},
		"SERVFAIL": {Err: "server misbehaving", IsTemporary: true},
	} {
		fails := registryTXTLookup{err: dnsError}
		first := NewPinStore()
		if m := read(first, fails); m.VerificationStatus != VerificationStale || !m.AwaitsEvidence() {
			t.Errorf("%s, first contact: %s, awaits evidence %v; want stale, and read again", failure, m.VerificationStatus, m.AwaitsEvidence())
		}
		if m := read(first, works); m.VerificationStatus != Verified {
			t.Errorf("%s, first contact, then the lookup works: %s", failure, m.VerificationStatus)
		}
		// This client has confirmed the sender now: their entry vouches, as
		// while a registry cannot be reached.
		if m := read(first, fails); m.VerificationStatus != Verified {
			t.Errorf("%s, a confirmed sender: %s; want verified", failure, m.VerificationStatus)
		}
	}
	if m := read(NewPinStore(), registryTXTLookup{records: []string{"awid=v1; controller=" + id.newDID + "; registry=" + standInURL + ";"}}); m.VerificationStatus != IdentityMismatch {
		t.Errorf("the domain's own registry has no such address: %s, want identity_mismatch", m.VerificationStatus)
	}
}
