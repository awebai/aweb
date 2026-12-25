package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A stale mail is worth reading again only when something could not be read.
func TestAMailAwaitsEvidenceOnlyWhenSomethingWasNotRead(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	did, id := ComputeDIDKey(key.Public().(ed25519.PublicKey)), ComputeStableID(key.Public().(ed25519.PublicKey))
	const address = "other.example/yara"
	noRow := &SenderMembership{State: "unknown"}
	unread := &SenderMembership{TeamID: "ops:other.example", State: "unknown"}
	elsewhere := &SenderMembership{TeamID: "ops:other.example", State: "active", MemberDIDAW: id, MemberDIDKey: did, MemberAlias: "yara"}
	for name, c := range map[string]struct {
		id, from string
		member   *SenderMembership
		entry    bool
		registry error
		awaits   bool
	}{
		"the registry has no such address":         {id: id, from: address, member: noRow, entry: true, registry: settledGone()},
		"an ID, and the service holds no row":      {id: id, member: noRow},
		"a label, and the service holds no row":    {from: address, member: noRow},
		"an ID, a member of another team":          {id: id, member: elsewhere},
		"another registry has no such address":     {id: id, from: address, member: noRow, entry: true, registry: &RegistryError{StatusCode: http.StatusNotFound}, awaits: true},
		"the registry cannot be reached":           {id: id, from: address, member: noRow, registry: errors.New("away"), awaits: true},
		"an ID, and the standing cannot be read":   {id: id, member: unread, awaits: true},
		"a label, and the standing cannot be read": {from: address, member: unread, awaits: true},
		"an ID, and the service says nothing":      {id: id, awaits: true},
		"a label, and the service says nothing":    {from: address, awaits: true},
	} {
		env := &MessageEnvelope{Type: "mail", From: c.from, FromDID: did, FromStableID: c.id, To: "acme.com/bob", Body: "text",
			Timestamp: "2026-12-24T00:00:00Z", MessageID: "22222222-2222-4222-8222-222222222222", ConversationID: "33333333-3333-4333-8333-333333333333"}
		signature, err := SignMessage(key, env)
		if err != nil {
			t.Fatal(err)
		}
		row := InboxMessage{MessageID: env.MessageID, ConversationID: env.ConversationID, Body: env.Body, FromDID: did, FromStableID: c.id, FromAddress: c.from,
			CreatedAt: env.Timestamp, SignedPayload: CanonicalJSON(env), Signature: signature, SigningKeyID: did, SenderMembership: c.member}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(InboxResponse{Messages: []InboxMessage{row}})
		}))
		client, err := New(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		pins := NewPinStore()
		if c.entry {
			pins.StorePin(id, address, "", "")
			pins.Pins[id].StableID, pins.Pins[id].DIDKey, pins.Pins[id].ConfirmedBy = id, did, "registry"
		}
		client.SetPinStore(pins, "")
		client.SetResolver(stubIdentityResolver{resolve: func(context.Context, string) (*ResolvedIdentity, error) { return nil, c.registry }})
		if c.from == "" {
			client.SetResolver(&ChainResolver{DeliveryTeamRegistry: &RegistryResolver{Now: time.Now}, Team: &TeamRosterResolver{Client: client, TeamID: "crew:acme.com"}})
		}
		got, err := client.Inbox(context.Background(), InboxParams{})
		server.Close()
		if err != nil || len(got.Messages) != 1 {
			t.Fatalf("%s: %v", name, err)
		}
		if m := got.Messages[0]; m.VerificationStatus != VerificationStale || m.AwaitsEvidence() != c.awaits {
			t.Errorf("%s: %s, awaits evidence %v; want %v", name, m.VerificationStatus, m.AwaitsEvidence(), c.awaits)
		}
	}
}

// settledGone is the answer of a registry that is pinned for the domain.
func settledGone() error {
	resolver := NewRegistryResolver(nil, staticTXTResolver{})
	resolver.setRegistryPolicy("https://registry.example", "other.example")
	return &addressGoneError{error: &RegistryError{StatusCode: http.StatusNotFound}, domain: "other.example", resolver: resolver,
		authority: DomainAuthority{RegistryURL: "https://registry.example", own: true}}
}
