package main

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/chat"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A message says the sender's address; without one, their name beside their
// permanent ID; and for a sender without a permanent ID, their name alone.
func TestMessagesSayWhoTheyAreFrom(t *testing.T) {
	for _, test := range []struct{ alias, address, id, did, want string }{
		{"alice", "", "did:aw:alice", "did:key:a", "alice (did:aw:alice)"},
		{"alice", "", "", "did:key:a", "alice"},
		{"alice", "acme.example/alice", "did:aw:alice", "did:key:a", "acme.example/alice"},
		{"", "", "did:aw:alice", "did:key:a", "did:aw:alice"},
		{"alice", "", "", "", "alice"},
	} {
		message := awid.InboxMessage{MessageID: "m1", FromAlias: test.alias, FromAddress: test.address, FromStableID: test.id, FromDID: test.did, Body: "hello"}
		inbox := formatMailInbox(&awid.InboxResponse{Messages: []awid.InboxMessage{message}}, inboxContinuation{})
		event := formatChatEventLine(chat.Event{FromAgent: test.alias, FromAddress: test.address, FromStableID: test.id, FromDID: test.did, Body: "hello"})
		if !strings.Contains(inbox, "- "+test.want) || !strings.HasPrefix(event, test.want) || test.id == "" && strings.Contains(inbox+event, "did:") {
			t.Errorf("want %q:\n%s%s", test.want, inbox, event)
		}
	}
}

// An answer in a chat says the team of a sender from another one.
func TestAChatAnswerSaysItsSendersTeam(t *testing.T) {
	answer := chat.Event{Type: "message", FromAgent: "yara", SenderName: "ops~yara", FromDID: "did:key:a", Body: "hello"}
	for _, status := range []string{"replied", ""} {
		text := formatChatSend(&chat.SendResult{Status: status, TargetAgent: "yara", Reply: "hello", Events: []chat.Event{answer}})
		if !strings.Contains(text, "Chat from: ops~yara ") {
			t.Errorf("status %q: %s", status, text)
		}
	}
}

type noTrust struct{}

func (noTrust) load() (*awid.PinStore, string, error) { return awid.NewPinStore(), "", nil }
func (noTrust) persist(string, []byte, []byte) error  { return nil }

// A grant's subject without a permanent ID has no address, whatever its grant
// says.
func TestASeatSignsNoAddressWithoutAPermanentID(t *testing.T) {
	_, session, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"": "", "did:aw:yara": "acme.com/yara"} {
		seat := standinghome.GrantSeat{SessionKey: session, Service: standinghome.Service{Base: "https://aweb.example", Team: "crew:acme.com", Registry: "https://awid.example", IdentityRegistry: "https://awid.example"},
			Grant: &awconfig.GrantHome{GrantID: "11111111-1111-4111-8111-111111111111", ExpiresAt: "2100-01-01T00:00:00Z",
				Subject: awconfig.GrantSubject{DIDAW: id, DIDKey: didOf(session), Address: "acme.com/yara", Alias: "yara"}}}
		c, err := seatClientOf(context.Background(), seat, noTrust{})
		if err != nil {
			t.Fatal(err)
		}
		if c.Address() != want {
			t.Errorf("subject %q: address %q, want %q", id, c.Address(), want)
		}
	}
}
