package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// A long-running read (aweb mail sync's watch) keeps one sender-roster scope
// for its whole life. A member who joins after the scope's first read is
// absent from the reused roster: the reader reads it once more for that
// sender, and decides on that answer. Present is verified, absent again is
// identity_mismatch, and a failed read is verification_stale. Each sender
// costs at most one such read in the scope (aweb-aegq.4.8).
func TestSenderRosterScopeReadsAgainOnceForASenderItLacks(t *testing.T) {
	_, selfKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	member := func(seed byte) string {
		raw := make([]byte, ed25519.SeedSize)
		for i := range raw {
			raw[i] = seed
		}
		return ComputeDIDKey(ed25519.NewKeyFromSeed(raw).Public().(ed25519.PublicKey))
	}
	aliceDID, carolDID, daveDID, zedDID := member(81), member(82), member(83), member(84)

	var mu sync.Mutex
	reads, refuse := 0, false
	agents := []AgentView{{Alias: "alice", DIDKey: aliceDID, IdentityScope: IdentityModeLocal}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if olderServerWithoutMemberLookup(w, r) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/v1/agents" {
			t.Errorf("path=%q, want /v1/agents", r.URL.Path)
		}
		reads++
		if refuse {
			// Not a bare 503, which the transport retries: one read, one answer.
			http.Error(w, "roster unavailable", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(ListAgentsResponse{TeamID: "backend:acme.com", Agents: agents})
	}))
	t.Cleanup(server.Close)

	client, err := NewWithCertificate(server.URL, selfKey, testTeamCertificate(t, selfKey, "bob"))
	if err != nil {
		t.Fatal(err)
	}
	client.SetAddress("backend:acme.com/bob")
	client.SetPinStore(NewPinStore(), "")
	client.SetResolver(&ChainResolver{Team: &TeamRosterResolver{Client: client, TeamID: "backend:acme.com"}})
	watch := WithSenderRosterRead(context.Background())
	expect := func(alias, did string, want VerificationStatus, wantReads int) {
		t.Helper()
		got, _ := client.NormalizeSenderTrust(watch, Verified, alias, did, "", nil, nil, nil)
		mu.Lock()
		defer mu.Unlock()
		if got != want || reads != wantReads {
			t.Fatalf("%s: status=%q after %d roster reads, want %q after %d", alias, got, reads, want, wantReads)
		}
	}

	expect("alice", aliceDID, Verified, 1)
	expect("alice", aliceDID, Verified, 1)

	mu.Lock()
	agents = append(agents, AgentView{Alias: "carol", DIDKey: carolDID, IdentityScope: IdentityModeLocal})
	mu.Unlock()
	expect("carol", carolDID, Verified, 2)
	expect("carol", carolDID, Verified, 2)
	expect("alice", aliceDID, Verified, 2)

	// A sender the team does not hold: one read to confirm, then no more.
	expect("zed", zedDID, IdentityMismatch, 3)
	expect("zed", zedDID, IdentityMismatch, 3)

	mu.Lock()
	agents = append(agents, AgentView{Alias: "dave", DIDKey: daveDID, IdentityScope: IdentityModeLocal})
	refuse = true
	mu.Unlock()
	expect("dave", daveDID, VerificationStale, 4)
	expect("dave", daveDID, VerificationStale, 4)
	expect("carol", carolDID, Verified, 4)
}
