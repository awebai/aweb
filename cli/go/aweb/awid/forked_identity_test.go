package awid

import (
	"context"
	"strings"
	"testing"
)

const forkRegistry, otherRegistry = "https://registry", "https://elsewhere"

// markedAt is a store that marks did:aw:a at registry, with the identity's
// pin, whose key would vouch for it.
func markedAt(t *testing.T, key, registry string) *PinStore {
	t.Helper()
	store := pinned(t, "did:aw:a", "a.test/a", key, "2026-01-01T00:00:00Z")
	joined, err := JoinPinStores(
		withCheckpoint(t, store, registry, "did:aw:a", head(2, "a", key)),
		withCheckpoint(t, NewPinStore(), registry, "did:aw:a", head(2, "b", key)))
	if err != nil || !joined.identityForkedAt(registry, "did:aw:a") {
		t.Fatalf("no mark: %v", err)
	}
	return joined
}

// Whatever the registry read comes to, a marked sender is verified only by the
// answer of a registry that told no fork: what the reader remembers does not
// vouch for them. A mismatch for a cause of its own stays one, and is not held
// back as something to read again.
func TestAMarkedSenderIsVerifiedOnlyByAnotherRegistrysAnswer(t *testing.T) {
	key := didOfTestKey(t)
	verified := &VerifiedLogHead{Seq: 3, EntryHash: hash("c"), CurrentDIDKey: key}
	for name, c := range map[string]struct {
		result           *StableIdentityVerification
		marked, unmarked VerificationStatus
	}{
		"verified by the registry of the fork":      {&StableIdentityVerification{Outcome: StableIdentityVerified, RegistryURL: forkRegistry, CurrentDIDKey: key, VerifiedHead: verified}, IdentityMismatch, Verified},
		"the registry of the fork gives no key":     {&StableIdentityVerification{Outcome: StableIdentityDegraded, RegistryURL: forkRegistry}, IdentityMismatch, VerificationStale},
		"a stale read of the registry of the fork":  {&StableIdentityVerification{Outcome: StableIdentityStaleCache, RegistryURL: forkRegistry}, IdentityMismatch, VerificationStale},
		"verified by another registry":              {&StableIdentityVerification{Outcome: StableIdentityVerified, RegistryURL: otherRegistry, CurrentDIDKey: key, VerifiedHead: verified}, Verified, Verified},
		"another registry gives no key now":         {&StableIdentityVerification{Outcome: StableIdentityDegraded, RegistryURL: otherRegistry}, VerificationStale, VerificationStale},
		"a stale read of another registry":          {&StableIdentityVerification{Outcome: StableIdentityStaleCache, RegistryURL: otherRegistry}, VerificationStale, VerificationStale},
		"another registry contradicts itself":       {&StableIdentityVerification{Outcome: StableIdentityHardError, RegistryURL: otherRegistry}, IdentityMismatch, IdentityMismatch},
		"the address belongs to another identity":   {&StableIdentityVerification{Outcome: StableIdentityHardError}, IdentityMismatch, IdentityMismatch},
		"the address could not be read":             {&StableIdentityVerification{Outcome: StableIdentityDegraded}, VerificationStale, VerificationStale},
		"the address could not be read again":       {&StableIdentityVerification{Outcome: StableIdentityStaleCache}, VerificationStale, VerificationStale},
		"verified by a registry that is not named":  {&StableIdentityVerification{Outcome: StableIdentityVerified, CurrentDIDKey: key, VerifiedHead: verified}, VerificationStale, Verified},
		"an outcome that this client does not know": {&StableIdentityVerification{Outcome: "OK_SOMEHOW", RegistryURL: otherRegistry}, VerificationStale, VerificationStale},
		"no answer": {nil, VerificationStale, VerificationStale},
	} {
		t.Run(name, func(t *testing.T) {
			for store, want := range map[*PinStore]VerificationStatus{
				markedAt(t, key, forkRegistry):                                 c.marked,
				pinned(t, "did:aw:a", "a.test/a", key, "2026-01-01T00:00:00Z"): c.unmarked,
			} {
				client := &Client{pinStore: store, resolver: &stubStableIdentityResolver{result: c.result}}
				if got := client.checkStableIdentityRegistry(context.Background(), Verified, "a.test/a", key, "did:aw:a", "", nil).status; got != want {
					t.Errorf("marked %v: %s, want %s", store.IdentityForked("did:aw:a"), got, want)
				}
			}
		})
	}
}

// Marks that do not read are no reason to trust: the store is refused.
func TestAStoreWhoseMarksDoNotReadIsRefused(t *testing.T) {
	data, err := markedAt(t, didOfTestKey(t), forkRegistry).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePinStore(data); err != nil {
		t.Fatalf("the store as it was written: %v", err)
	}
	for _, spoiled := range []string{"two", "[2]", "{}", "~", "0", "-1"} {
		text := strings.Replace(string(data), "did:aw:a: 2\n", "did:aw:a: "+spoiled+"\n", 1)
		if text == string(data) {
			t.Fatalf("no mark to spoil in\n%s", data)
		}
		if _, err := ParsePinStore([]byte(text)); err == nil {
			t.Errorf("a mark that is %s was read", spoiled)
		}
	}
	for _, spoiled := range []string{"forked_identities: 2\n", "forked_identities: ~\n", "forked_identities:\n  https://registry: 2\n", "forked_identities:\n  https://registry: ~\n"} {
		if _, err := ParsePinStore([]byte("pins: {}\naddresses: {}\n" + spoiled)); err == nil {
			t.Errorf("marks that are %q were read", spoiled)
		}
	}
}

// Should such marks reach a check all the same, nobody is verified, and
// nothing ends.
func TestMarksThatDoNotReadTrustNobody(t *testing.T) {
	key := didOfTestKey(t)
	store := pinned(t, "did:aw:a", "a.test/a", key, "2026-01-01T00:00:00Z")
	store.unknown = map[string]any{forkedIdentitiesField: "spoiled"}
	client := &Client{pinStore: store, resolver: &stubStableIdentityResolver{result: &StableIdentityVerification{
		Outcome: StableIdentityVerified, RegistryURL: forkRegistry, CurrentDIDKey: key, VerifiedHead: &VerifiedLogHead{Seq: 1, EntryHash: hash("a"), CurrentDIDKey: key}}}}
	if got := client.checkStableIdentityRegistry(context.Background(), Verified, "a.test/a", key, "did:aw:a", "", nil).status; got != IdentityMismatch {
		t.Fatalf("%s from a store whose marks do not read", got)
	}
	if _, err := JoinPinStores(NewPinStore(), store); err == nil {
		t.Fatal("a store whose marks do not read was joined")
	}
}

func didOfTestKey(t *testing.T) string {
	t.Helper()
	public, _, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return ComputeDIDKey(public)
}
