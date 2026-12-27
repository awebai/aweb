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
// sender, and decides on that answer. Absent again is identity_mismatch;
// present, or a failed read, is verification_stale. Each sender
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

	expect("alice", aliceDID, VerificationStale, 1)
	expect("alice", aliceDID, VerificationStale, 1)

	mu.Lock()
	agents = append(agents, AgentView{Alias: "carol", DIDKey: carolDID, IdentityScope: IdentityModeLocal})
	mu.Unlock()
	expect("carol", carolDID, VerificationStale, 2)
	expect("carol", carolDID, VerificationStale, 2)
	expect("alice", aliceDID, VerificationStale, 2)

	// A sender the team does not hold: one read to confirm, then no more.
	expect("zed", zedDID, IdentityMismatch, 3)
	expect("zed", zedDID, IdentityMismatch, 3)

	mu.Lock()
	agents = append(agents, AgentView{Alias: "dave", DIDKey: daveDID, IdentityScope: IdentityModeLocal})
	refuse = true
	mu.Unlock()
	expect("dave", daveDID, VerificationStale, 4)
	expect("dave", daveDID, VerificationStale, 4)
	expect("carol", carolDID, VerificationStale, 4)
}

// A sender for whom the server holds no row, and who signs a name of the
// reader's own team, is a stranger or somebody else's name: the projection
// says nothing (its team is empty), so the live roster decides. No such member,
// or one with another key, is identity_mismatch; a roster that cannot be read
// is verification_stale. Never verified, and nothing is pinned.
func TestAStrangerUnderANameOfTheReadersTeamIsReadAgainstTheRoster(t *testing.T) {
	_, selfKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := func() string {
		_, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return ComputeDIDKey(key.Public().(ed25519.PublicKey))
	}
	stranger, carol := did(), did()
	for _, tc := range []struct {
		name   string
		status int
		want   VerificationStatus
	}{
		{"no such member", http.StatusNotFound, IdentityMismatch},
		{"a member with another key", http.StatusOK, IdentityMismatch},
		{"the roster cannot be read", http.StatusInternalServerError, VerificationStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/agents/by-alias/carol" {
					t.Errorf("path=%q, want one member by alias", r.URL.Path)
				}
				reads++
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				switch tc.status {
				case http.StatusNotFound:
					_, _ = w.Write([]byte(`{"detail":{"code":"member_not_found"}}`))
				case http.StatusOK:
					_ = json.NewEncoder(w).Encode(map[string]any{"team_id": "backend:acme.com", "standing": "active", "alias": "carol", "did_key": carol, "identity_scope": IdentityModeLocal})
				}
			}))
			t.Cleanup(server.Close)
			client, err := NewWithCertificate(server.URL, selfKey, testTeamCertificate(t, selfKey, "bob"))
			if err != nil {
				t.Fatal(err)
			}
			client.SetAddress("backend:acme.com/bob")
			client.SetPinStore(NewPinStore(), "")
			client.SetResolver(&ChainResolver{Team: &TeamRosterResolver{Client: client, TeamID: "backend:acme.com"}})
			got, _ := client.NormalizeReceivedSender(context.Background(), Verified, ReceivedSender{
				Alias: "carol", DID: stranger, Membership: &SenderMembership{State: "unknown"},
				Binding: &ReceivedSenderBinding{ProjectedDID: stranger, TeamID: "backend:acme.com"},
			})
			if got != tc.want || reads != 1 || len(client.pinStore.Pins) != 0 {
				t.Fatalf("a stranger called carol reads %s after %d roster reads, with pins %v; want %s after 1, and none", got, reads, client.pinStore.Pins, tc.want)
			}
		})
	}
}
