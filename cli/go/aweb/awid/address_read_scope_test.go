package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// Within one response's rows an address is asked for once: the registry's
// answer, the address or a 404, serves every row. A read that failed is no
// answer, and the next row asks again. The next response asks anew.
func TestAddressReadsSharesAnswersAndNotFailures(t *testing.T) {
	const domain = "acme.com"
	status, asked := http.StatusOK, 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/namespaces/"+domain+"/addresses/alice" {
			t.Errorf("path=%q", r.URL.Path)
		}
		asked++
		if status != http.StatusOK {
			http.Error(w, "refused", status)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"address_id": "addr-1", "domain": domain, "name": "alice", "did_aw": "did:aw:alice"})
	}))
	t.Cleanup(server.Close)
	resolver := NewRegistryResolver(server.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache[domain] = cachedValue[DomainAuthority]{
		value:     DomainAuthority{RegistryURL: server.URL},
		expiresAt: time.Now().Add(time.Minute),
	}
	// read is what a row gets: the HTTP status of its answer.
	read := func(ctx context.Context) int {
		t.Helper()
		address, err := resolver.resolveAddressForRead(ctx, domain, "alice", true)
		if err == nil {
			if address.response.DIDAW != "did:aw:alice" {
				t.Fatalf("the address: %+v", address.response)
			}
			return http.StatusOK
		}
		code, ok := HTTPStatusCode(err)
		if !ok {
			t.Fatal(err)
		}
		return code
	}

	for _, tc := range []struct{ status, requests int }{
		{http.StatusOK, 1}, {http.StatusNotFound, 1}, {http.StatusInternalServerError, 3},
	} {
		status, asked = tc.status, 0
		scope := withAddressReads(t.Context())
		for range 3 {
			if got := read(scope); got != tc.status {
				t.Fatalf("a row got %d, want %d", got, tc.status)
			}
		}
		if asked != tc.requests {
			t.Errorf("three rows answered %d asked the registry %d times, want %d", tc.status, asked, tc.requests)
		}
	}

	// A scope recovers from a failed read, and a new scope asks again.
	scope := withAddressReads(t.Context())
	status = http.StatusInternalServerError
	read(scope)
	status, asked = http.StatusOK, 0
	if read(scope) != http.StatusOK || read(scope) != http.StatusOK || read(withAddressReads(t.Context())) != http.StatusOK || asked != 2 {
		t.Errorf("after a failed read: %d requests, want one for its scope and one for the next", asked)
	}
}

// A command reads mail more than once under one sender-roster scope
// (main.go), as one that waits does. Each response asks once who holds its
// sender's key, so a later one sees a change, and nothing of a response
// stays in the command's scope, which mail sync keeps for days.
func TestALaterInboxReadOfACommandAsksWhoHoldsTheKeyAgain(t *testing.T) {
	newKey := func() (ed25519.PrivateKey, string) {
		_, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return key, ComputeDIDKey(key.Public().(ed25519.PublicKey))
	}
	readerKey, reader := newKey()
	senderKey, sender := newKey()
	senderID := ComputeStableID(senderKey.Public().(ed25519.PublicKey))
	genesis := signedDidKeyResolution(t, senderKey, &DidKeyResolution{DIDAW: senderID, CurrentDIDKey: sender,
		LogHead: &DidKeyEvidence{Seq: 1, Operation: "create", NewDIDKey: sender, AuthorizedBy: sender, Timestamp: "2026-11-01T00:00:00Z"}}).LogHead
	custody, asked := AddressClaimCustodySelf, 0
	registry := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/did/" + senderID + "/key":
			_ = json.NewEncoder(w).Encode(map[string]any{"did_aw": senderID, "current_did_key": sender, "id_tree": map[string]any{"enrolled": false}, "log_head": genesis})
			return
		case "/v1/did/" + senderID + "/log":
			_ = json.NewEncoder(w).Encode([]DidKeyEvidence{*genesis})
			return
		case "/v1/namespaces/acme.com/addresses/alice":
		default:
			http.NotFound(w, r)
			return
		}
		asked++
		_ = json.NewEncoder(w).Encode(map[string]any{"address_id": "addr-1", "domain": "acme.com", "name": "alice", "did_aw": senderID, "current_did_key": sender, "identity_custody": custody})
	}))
	t.Cleanup(registry.Close)
	var inbox InboxResponse
	for _, id := range []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "cccccccc-cccc-4ccc-8ccc-cccccccccccc"} {
		env := &MessageEnvelope{From: "acme.com/alice", FromDID: sender, FromStableID: senderID, To: "bob", ToDID: reader, Type: "mail", Body: "hello", Timestamp: "2026-12-24T00:00:00Z", MessageID: id}
		signature, err := SignMessage(senderKey, env)
		if err != nil {
			t.Fatal(err)
		}
		inbox.Messages = append(inbox.Messages, InboxMessage{MessageID: id, ConversationID: "conversation", FromAlias: "alice", FromAddress: env.From, ToAlias: "bob", Body: env.Body, CreatedAt: env.Timestamp,
			FromDID: sender, FromStableID: senderID, ToDID: reader, Signature: signature, SigningKeyID: sender, SignedPayload: CanonicalJSON(env)})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if olderServerWithoutMemberLookup(w, r) {
			return
		}
		if r.URL.Path == "/v1/messages/inbox" {
			_ = json.NewEncoder(w).Encode(inbox)
			return
		}
		_ = json.NewEncoder(w).Encode(ListAgentsResponse{TeamID: "backend:acme.com", Agents: []AgentView{
			{Alias: "alice", DIDKey: sender, DIDAW: senderID, Address: "acme.com/alice", IdentityScope: IdentityModeGlobal}}})
	}))
	t.Cleanup(server.Close)
	client, err := NewWithCertificate(server.URL, readerKey, testTeamCertificate(t, readerKey, "bob"))
	if err != nil {
		t.Fatal(err)
	}
	client.SetAddress("backend:acme.com/bob")
	client.SetPinStore(NewPinStore(), "")
	resolver := NewRegistryResolver(registry.Client(), staticTXTResolver{})
	routeUntrustedResolverRegistriesToInjectedClient(resolver)
	resolver.registryCache["acme.com"] = cachedValue[DomainAuthority]{value: DomainAuthority{RegistryURL: registry.URL}, expiresAt: time.Now().Add(time.Minute)}
	client.SetResolver(&ChainResolver{Registry: resolver, Team: &TeamRosterResolver{Client: client, TeamID: "backend:acme.com"}})

	command := WithSenderRosterRead(t.Context())
	for _, tc := range []struct {
		custody AddressClaimCustody
		want    VerificationStatus
	}{{AddressClaimCustodySelf, VerifiedLegacy}, {AddressClaimCustodyHostedCustodial, VerifiedCustodial}} {
		custody, asked = tc.custody, 0
		read, err := client.Inbox(command, InboxParams{})
		if err != nil || len(read.Messages) != len(inbox.Messages) {
			t.Fatalf("the inbox: %+v, %v", read, err)
		}
		for _, m := range read.Messages {
			if m.VerificationStatus != tc.want {
				t.Errorf("the registry says %s; a mail reads %s, want %s", tc.custody, m.VerificationStatus, tc.want)
			}
		}
		if asked != 1 {
			t.Errorf("a response of %d mails from one sender asked the registry %d times", len(read.Messages), asked)
		}
	}
	command.Value(senderRosterScopeKey{}).(*sync.Map).Range(func(key, _ any) bool {
		if _, ok := key.(*TeamRosterResolver); !ok {
			t.Errorf("the command's scope keeps %T", key)
		}
		return true
	})
}
