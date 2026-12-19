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

// rosterService is the service's team roster for the tests of the kept read:
// its members can change, a read can fail, and a read can wait until it is
// released.
type rosterService struct {
	mu       sync.Mutex
	members  map[string]string // alias -> did:key
	fail     bool
	reads    int
	started  chan struct{} // gets one value when a read starts, when set
	released chan struct{} // a read waits for it to close, when set
}

func (s *rosterService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/agents" || r.Header.Get("Cache-Control") != "no-cache" {
		http.Error(w, "not a fresh roster read", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.reads++
	started, released, fail := s.started, s.released, s.fail
	agents := []AgentView{}
	for alias, did := range s.members {
		agents = append(agents, AgentView{Alias: alias, DIDKey: did, IdentityScope: IdentityModeLocal})
	}
	s.mu.Unlock()
	if started != nil {
		started <- struct{}{}
	}
	if released != nil {
		<-released
	}
	if fail {
		http.Error(w, "the roster is not there", http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(ListAgentsResponse{TeamID: "backend:acme.com", Agents: agents})
}

func (s *rosterService) set(change func(*rosterService)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change(s)
}

func (s *rosterService) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

func rosterDID(seed byte) string {
	key := make([]byte, ed25519.SeedSize)
	for i := range key {
		key[i] = seed
	}
	return ComputeDIDKey(ed25519.NewKeyFromSeed(key).Public().(ed25519.PublicKey))
}

// rosterClient is a team member's client whose identity checks read service's
// roster, and the clock of its kept read.
func rosterClient(t *testing.T, service *rosterService) (*Client, *time.Time) {
	t.Helper()
	server := httptest.NewServer(service)
	t.Cleanup(server.Close)
	_, selfKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewWithCertificate(server.URL, selfKey, testTeamCertificate(t, selfKey, "bob"))
	if err != nil {
		t.Fatal(err)
	}
	client.SetAddress("backend:acme.com/bob")
	client.SetPinStore(NewPinStore(), "")
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	client.SetResolver(&ChainResolver{Team: &TeamRosterResolver{Client: client, TeamID: "backend:acme.com",
		now: func() time.Time { return clock }}})
	return client, &clock
}

func check(client *Client, alias, did string) VerificationStatus {
	status, _ := client.NormalizeSenderTrust(context.Background(), Verified, "acme.com/"+alias, did, "", nil, nil, nil)
	return status
}

// A member removed from the roster reads as a member only while the read
// that listed it is kept; after teamRosterLife, the next check reads the
// roster again, and the sender is not verified.
func TestTeamRosterReadKeepsARemovedMemberOnlyForItsLife(t *testing.T) {
	alice := rosterDID(81)
	service := &rosterService{members: map[string]string{"alice": alice}}
	client, clock := rosterClient(t, service)

	if got := check(client, "alice", alice); got != Verified || service.readCount() != 1 {
		t.Fatalf("first check: %q after %d reads; want verified after 1", got, service.readCount())
	}
	service.set(func(s *rosterService) { delete(s.members, "alice") })
	*clock = clock.Add(teamRosterLife - time.Second)
	if got := check(client, "alice", alice); got != Verified || service.readCount() != 1 {
		t.Fatalf("within the life: %q after %d reads; want verified from the kept read, after 1", got, service.readCount())
	}
	*clock = clock.Add(time.Second)
	if got := check(client, "alice", alice); got != IdentityMismatch || service.readCount() != 2 {
		t.Fatalf("after the life: %q after %d reads; want %q after 2", got, service.readCount(), IdentityMismatch)
	}
}

// The checks of many mails in one run make one roster read, also when they
// run in parallel: the checks that come while the read is under way wait for
// it.
func TestTeamRosterReadServesManyMailsWithOneRead(t *testing.T) {
	alice, grace := rosterDID(82), rosterDID(83)
	service := &rosterService{members: map[string]string{"alice": alice, "grace": grace}}
	client, clock := rosterClient(t, service)

	for i := 0; i < 50; i++ {
		alias, did := "alice", alice
		if i%2 == 1 {
			alias, did = "grace", grace
		}
		if got := check(client, alias, did); got != Verified {
			t.Fatalf("mail %d from %s: %q; want verified", i, alias, got)
		}
	}
	if got := service.readCount(); got != 1 {
		t.Fatalf("50 mails made %d roster reads; want 1", got)
	}

	*clock = clock.Add(teamRosterLife)
	started, released := make(chan struct{}, 16), make(chan struct{})
	service.set(func(s *rosterService) { s.started, s.released = started, released })
	statuses := make(chan VerificationStatus, 8)
	for i := 0; i < 8; i++ {
		go func() { statuses <- check(client, "alice", alice) }()
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no roster read started after the life")
	}
	time.Sleep(100 * time.Millisecond) // the other seven checks reach the read under way
	close(released)
	for i := 0; i < 8; i++ {
		if got := <-statuses; got != Verified {
			t.Fatalf("a parallel check: %q; want verified", got)
		}
	}
	if got := service.readCount(); got != 2 {
		t.Fatalf("8 parallel checks after the life made %d more roster reads; want 1", got-1)
	}
}

// A failed read is never kept: the check is not verified, and the next check
// reads the roster again. A failed read after the life never falls back to
// the read before it.
func TestTeamRosterReadKeepsNoError(t *testing.T) {
	alice := rosterDID(84)
	service := &rosterService{members: map[string]string{"alice": alice}, fail: true}
	client, clock := rosterClient(t, service)

	if got := check(client, "alice", alice); got != VerificationStale || service.readCount() != 1 {
		t.Fatalf("a failed read: %q after %d reads; want %q after 1", got, service.readCount(), VerificationStale)
	}
	service.set(func(s *rosterService) { s.fail = false })
	if got := check(client, "alice", alice); got != Verified || service.readCount() != 2 {
		t.Fatalf("after a failed read: %q after %d reads; want verified after a new read, 2", got, service.readCount())
	}
	*clock = clock.Add(teamRosterLife)
	service.set(func(s *rosterService) { s.fail = true })
	if got := check(client, "alice", alice); got != VerificationStale || service.readCount() != 3 {
		t.Fatalf("a failed read after the life: %q after %d reads; want %q after 3, not the older read", got, service.readCount(), VerificationStale)
	}
	if got := check(client, "alice", alice); got != VerificationStale || service.readCount() != 4 {
		t.Fatalf("again: %q after %d reads; want %q after 4", got, service.readCount(), VerificationStale)
	}
}

// A sender that the kept read does not list is never taken from it: a member
// that joined since is verified at once, with one more read, and a sender
// that the roster never listed is not verified.
func TestTeamRosterReadAsksAgainForASenderItDoesNotList(t *testing.T) {
	alice, carol, dave := rosterDID(85), rosterDID(86), rosterDID(87)
	service := &rosterService{members: map[string]string{"alice": alice}}
	client, _ := rosterClient(t, service)

	if got := check(client, "alice", alice); got != Verified || service.readCount() != 1 {
		t.Fatalf("first check: %q after %d reads; want verified after 1", got, service.readCount())
	}
	service.set(func(s *rosterService) { s.members["carol"] = carol })
	if got := check(client, "carol", carol); got != Verified || service.readCount() != 2 {
		t.Fatalf("a member that joined: %q after %d reads; want verified after 2", got, service.readCount())
	}
	// The new read is the kept one: the new member's next mails, within the
	// life, cost no read.
	for mail := 2; mail <= 6; mail++ {
		if got := check(client, "carol", carol); got != Verified || service.readCount() != 2 {
			t.Fatalf("the new member's mail %d: %q after %d reads; want verified from the kept read, after 2", mail, got, service.readCount())
		}
	}
	if got := check(client, "dave", dave); got != IdentityMismatch || service.readCount() != 3 {
		t.Fatalf("a sender the roster never listed: %q after %d reads; want %q after 3", got, service.readCount(), IdentityMismatch)
	}
	if got := check(client, "alice", alice); got != Verified || service.readCount() != 3 {
		t.Fatalf("alice again: %q after %d reads; want verified from the kept read, after 3", got, service.readCount())
	}
}
