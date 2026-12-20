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

// One command shares one roster read (WithSenderRosterRead), also across a
// long run. A new scope (WithNewSenderRosterRead, this fork) reads the roster
// again, so a long-running command that takes one for each read knows a
// member that joined after its start.
func TestANewSenderRosterScopeReadsTheRosterAgain(t *testing.T) {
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

	command := WithSenderRosterRead(context.Background())
	if _, err := resolver.ResolveFresh(command, "backend:acme.com/alice"); err != nil {
		t.Fatalf("alice: %v", err)
	}
	mu.Lock()
	members = append(members, AgentView{Alias: "carol", IdentityScope: IdentityModeLocal})
	mu.Unlock()
	// The same command: the read of its start, which has no carol.
	if _, err := resolver.ResolveFresh(WithSenderRosterRead(command), "backend:acme.com/carol"); err == nil {
		t.Fatal("carol was found in the command's first read; want the shared read of its start")
	}
	if got := count(); got != 1 {
		t.Fatalf("requests in one scope: %d; want 1", got)
	}
	// A new scope reads the roster as it is now.
	if _, err := resolver.ResolveFresh(WithNewSenderRosterRead(command), "backend:acme.com/carol"); err != nil {
		t.Fatalf("carol in a new scope: %v", err)
	}
	if got := count(); got != 2 {
		t.Fatalf("requests after a new scope: %d; want 2", got)
	}
}
