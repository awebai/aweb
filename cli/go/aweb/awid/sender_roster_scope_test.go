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

// One command shares one roster read (WithSenderRosterRead). A command that
// runs for a long time takes its read from a SenderRosterRenewal (this fork):
// its checks share one read for at most SenderRosterLife, and the first check
// after that reads the roster as it is now, so a member that left or joined
// since the start is read as it is.
func TestASenderRosterRenewalReadsTheRosterAgainAfterItsLife(t *testing.T) {
	_, selfKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	requests := 0
	members := []AgentView{{Alias: "alice", IdentityScope: IdentityModeLocal}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests++
		_ = json.NewEncoder(w).Encode(ListAgentsResponse{TeamID: "backend:acme.com", Agents: members})
	}))
	t.Cleanup(server.Close)
	client, err := NewWithCertificate(server.URL, selfKey, testTeamCertificate(t, selfKey, "bob"))
	if err != nil {
		t.Fatal(err)
	}
	resolver := &TeamRosterResolver{Client: client, TeamID: "backend:acme.com"}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return requests
	}

	clock := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	roster := &SenderRosterRenewal{Now: func() time.Time { return clock }}
	// The command's own scope does not hold the renewal's checks back.
	command := WithSenderRosterRead(context.Background())

	if _, err := resolver.ResolveFresh(roster.Context(command), "backend:acme.com/alice"); err != nil {
		t.Fatalf("alice: %v", err)
	}
	mu.Lock()
	members = []AgentView{{Alias: "carol", IdentityScope: IdentityModeLocal}}
	mu.Unlock()

	// Within the life: the read of the first check, where alice is a member
	// and carol is not.
	clock = clock.Add(SenderRosterLife - time.Second)
	if _, err := resolver.ResolveFresh(roster.Context(command), "backend:acme.com/carol"); err == nil {
		t.Fatal("carol was found within the life of the first read; want the shared read")
	}
	if got := count(); got != 1 {
		t.Fatalf("requests within one life: %d; want 1", got)
	}

	// After the life: the roster as it is now, where alice left and carol
	// joined.
	clock = clock.Add(time.Second)
	if _, err := resolver.ResolveFresh(roster.Context(command), "backend:acme.com/carol"); err != nil {
		t.Fatalf("carol after the life: %v", err)
	}
	if _, err := resolver.ResolveFresh(roster.Context(command), "backend:acme.com/alice"); err == nil {
		t.Fatal("alice, who left, was found after the life; want the roster as it is now")
	}
	if got := count(); got != 2 {
		t.Fatalf("requests after the life: %d; want 2", got)
	}
}

// The context of a renewal keeps the caller's own: its cancellation and its
// values. The renewal holds no context of an earlier call.
func TestASenderRosterRenewalKeepsTheCallersContext(t *testing.T) {
	type key struct{}
	roster := &SenderRosterRenewal{}
	first := roster.Context(context.WithValue(context.Background(), key{}, "first"))
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), key{}, "second"))
	cancel()
	second := roster.Context(ctx)
	if second.Err() == nil {
		t.Fatal("the caller's context was cancelled; the renewal's is not")
	}
	if got := second.Value(key{}); got != "second" {
		t.Fatalf("value=%v; want the caller's own", got)
	}
	if first.Value(senderRosterScopeKey{}) != second.Value(senderRosterScopeKey{}) {
		t.Fatal("two calls within one life took two roster reads; want one")
	}
}
