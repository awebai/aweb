package awid

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

// An envelope signs its own address, which may be somebody else's. An answer in
// a conversation goes only to a key of a participant that the conversation
// names by ID, whatever address led to it.
func TestAnEncryptedAnswerGoesOnlyToAParticipantsKey(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := key.Public().(ed25519.PublicKey)
	did, stableID := ComputeDIDKey(public), ComputeStableID(public)
	assertion, err := BuildEncryptionKeyAssertion(key, did, stableID, encryption.PublicKey().Bytes(), "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	client, err := New("https://aweb.example")
	if err != nil {
		t.Fatal(err)
	}
	client.SetResolver(stubIdentityResolver{resolve: func(_ context.Context, address string) (*ResolvedIdentity, error) {
		return &ResolvedIdentity{DID: did, StableID: stableID, Address: address, EncryptionKey: assertion}, nil
	}})
	for name, c := range map[string]struct {
		participant string
		refused     bool
	}{
		"the participant's own address":                    {participant: stableID},
		"another's address, signed by the participant":     {participant: "did:aw:sam", refused: true},
		"another's address, by one without a permanent ID": {participant: "did:key:ola", refused: true},
	} {
		got, err := client.e2eeMailRecipient(context.Background(), &SendMessageRequest{ToAddress: "acme.com/alice", conversationParticipants: []string{c.participant}})
		var unconfirmed *SenderNotConfirmedError
		if c.refused != errors.As(err, &unconfirmed) || c.refused != (got.EncryptionKey == nil) || !c.refused && err != nil {
			t.Errorf("%s: key of %q, %v; want refused %v", name, got.StableID, err, c.refused)
		}
	}
}

// Nobody of this team can confirm a member of another who has a permanent ID
// and no address, now or later: nothing is encrypted to the key in their mail,
// and the refusal is final. What only could not be read now may be tried again.
func TestTheKeyOfAnotherTeamsMemberIsRefusedForGood(t *testing.T) {
	const did, stableID = "did:key:z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs", "did:aw:2CiZ88hVpMFhHrXFhRrpsxVwYqMg"
	client, err := New("https://aweb.example")
	if err != nil {
		t.Fatal(err)
	}
	client.SetResolver(&ChainResolver{DeliveryTeamRegistry: &RegistryResolver{}, Team: &TeamRosterResolver{Client: client, TeamID: "crew:acme.com"}})
	for name, c := range map[string]struct {
		member *SenderMembership
		final  bool
	}{
		"a member of another team":     {&SenderMembership{TeamID: "ops:acme.com", State: "active", MemberDIDAW: stableID, MemberDIDKey: did}, true},
		"a standing that is not known": {&SenderMembership{TeamID: "crew:acme.com", State: "unknown"}, false},
	} {
		var marks senderMarks
		status, _ := client.NormalizeReceivedSender(context.Background(), Verified, ReceivedSender{Alias: "carol", DID: did, StableID: stableID, Membership: c.member, marks: &marks})
		if status != VerificationStale || marks.keyRefused != c.final {
			t.Errorf("%s: %s, final %v; want %v", name, status, marks.keyRefused, c.final)
		}
	}
}
