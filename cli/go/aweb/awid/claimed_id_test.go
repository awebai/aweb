package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// In plain text too, a claim that the row or the registry does not confirm is
// refused, and the row's word is what a reader is shown
// (packages/channel-core/test/signed_sender_id.test.ts has the same cases).
func TestASignedSenderFieldIsConfirmedOrNotShown(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did, own := ComputeDIDKey(key.Public().(ed25519.PublicKey)), ComputeStableID(key.Public().(ed25519.PublicKey))
	const address, session = "acme.com/yara", "33333333-3333-4333-8333-333333333333"
	for _, kind := range []string{"mail", "chat"} {
		for name, c := range map[string]struct {
			signedID, rowID, signedFrom, rowAddress string
			want                                    VerificationStatus
			shownID, shownAddress                   string
		}{
			"the row's ID":                       {own, own, address, address, Verified, own, address},
			"no ID claimed":                      {"", own, address, address, Verified, own, address},
			"an ID that the row leaves out":      {own, "", address, address, Verified, own, address},
			"another ID than the row's":          {"did:aw:another", own, address, address, IdentityMismatch, own, address},
			"no permanent ID against the row's":  {"123456789", own, address, address, IdentityMismatch, own, address},
			"another ID, and an address":         {"did:aw:another", own, "victim.com/alice", "", IdentityMismatch, own, ""},
			"an address that nobody confirms":    {own, own, "victim.com/alice", "", VerificationStale, own, ""},
			"an ID and address nobody confirms":  {own, "", "victim.com/alice", "", VerificationStale, "", ""},
			"another member's name, without IDs": {"", "", "acme.com/alice", address, IdentityMismatch, "", ""},
		} {
			env := &MessageEnvelope{Type: kind, From: c.signedFrom, FromDID: did, FromStableID: c.signedID, To: "acme.com/bob", Body: "text",
				Timestamp: "2026-12-24T00:00:00Z", MessageID: "22222222-2222-4222-8222-222222222222", ConversationID: session}
			signature, err := SignMessage(key, env)
			if err != nil {
				t.Fatal(err)
			}
			row := map[string]any{"message_id": env.MessageID, "conversation_id": session, "body": env.Body, "subject": "", "from_did": did,
				"from_stable_id": c.rowID, "from_address": c.rowAddress, "from_alias": "yara", "from_agent": "yara", "created_at": env.Timestamp, "timestamp": env.Timestamp,
				"signed_payload": CanonicalJSON(env), "signature": signature, "signing_key_id": did, "sender_membership": memberRow("crew:acme.com", "yara", did)}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"messages": []any{row}})
			}))
			client, err := New(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			client.SetPinStore(NewPinStore(), "")
			client.SetResolver(stubIdentityResolver{resolve: func(_ context.Context, identifier string) (*ResolvedIdentity, error) {
				if identifier != address {
					return nil, context.DeadlineExceeded
				}
				return &ResolvedIdentity{DID: did, StableID: own, Address: address, Custody: CustodySelf, IdentityScope: IdentityModeGlobal, ResolvedVia: "registry"}, nil
			}})
			var status VerificationStatus
			var id, shown string
			if kind == "mail" {
				got, err := client.Inbox(context.Background(), InboxParams{})
				if err != nil {
					t.Fatal(err)
				}
				status, id, shown = got.Messages[0].VerificationStatus, got.Messages[0].FromStableID, got.Messages[0].FromAddress
			} else {
				got, err := client.ChatHistory(context.Background(), ChatHistoryParams{SessionID: session})
				if err != nil {
					t.Fatal(err)
				}
				status, id, shown = got.Messages[0].VerificationStatus, got.Messages[0].FromStableID, got.Messages[0].FromAddress
			}
			server.Close()
			if status != c.want || id != c.shownID || shown != c.shownAddress {
				t.Errorf("%s, %s: %s from %q at %q; want %s from %q at %q", kind, name, status, id, shown, c.want, c.shownID, c.shownAddress)
			}
		}
	}
}

// A conversation read by its ID gives no address for a participant without a
// permanent ID.
func TestAConversationGivesNoAddressForAMemberWithoutOne(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"conversation_type":"mail","conversation_id":"c","participants":["sam","yara"],"participant_dids":["did:aw:sam","did:key:yara"],
			"participant_addresses":["acme.com/sam","acme.com/yara"],"participant_details":[
			{"participant_ref":{"kind":"native","did":"did:aw:sam"},"alias":"sam","address":"acme.com/sam"},
			{"participant_ref":{"kind":"native","did":"did:key:yara"},"alias":"yara","address":"acme.com/yara"}]}`))
	}))
	defer server.Close()
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	item, err := client.GetConversation(context.Background(), "c", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(item.ParticipantAddresses) != 1 || item.ParticipantAddresses[0] != "acme.com/sam" ||
		item.ParticipantDetails[0].Address == nil || item.ParticipantDetails[1].Address != nil {
		t.Errorf("addresses %v, details %+v", item.ParticipantAddresses, item.ParticipantDetails)
	}
}
