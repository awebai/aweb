package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// lookupServer is a server with the member lookup routes (aweb-aegq.4.9):
// it answers the lookup with “answer“ and counts every roster read.
func lookupServer(t *testing.T, answer func(http.ResponseWriter, *http.Request)) (*Client, *int, *int) {
	t.Helper()
	lookups, rosters := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/agents/by-"):
			lookups++
			answer(w, r)
		case r.URL.Path == "/v1/agents":
			rosters++
			_ = json.NewEncoder(w).Encode(ListAgentsResponse{TeamID: "backend:acme.com", Agents: []AgentView{{Alias: "alice", DIDKey: "did:key:zRoster"}}})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewWithCertificate(server.URL, key, testTeamCertificate(t, key, "bob"))
	if err != nil {
		t.Fatal(err)
	}
	return client, &lookups, &rosters
}

func member(standing, team string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(memberLookupResponse{
			AgentView: AgentView{Alias: "alice", DIDKey: "did:key:zLookup"},
			TeamID:    team,
			Standing:  standing,
		})
	}
}

func TestAnActiveMemberIsOneKeyedReadAndNoRoster(t *testing.T) {
	client, lookups, rosters := lookupServer(t, member("active", "backend:acme.com"))
	for _, find := range []func() (AgentView, bool, error){
		func() (AgentView, bool, error) { return client.TeamMemberByAlias(context.Background(), "alice") },
		func() (AgentView, bool, error) {
			return client.TeamMemberByDID(context.Background(), "did:key:zLookup")
		},
	} {
		agent, found, err := find()
		if err != nil || !found || agent.DIDKey != "did:key:zLookup" {
			t.Fatalf("agent=%+v found=%v err=%v", agent, found, err)
		}
	}
	if *lookups != 2 || *rosters != 0 {
		t.Fatalf("lookups=%d rosters=%d, want 2 and 0", *lookups, *rosters)
	}
}

func TestOnlyMemberNotFoundMeansNotAMember(t *testing.T) {
	client, lookups, rosters := lookupServer(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"detail":{"code":"member_not_found"}}`, http.StatusNotFound)
	})
	_, found, err := client.TeamMemberByAlias(context.Background(), "alice")
	if err != nil || found {
		t.Fatalf("found=%v err=%v, want a definitive absence", found, err)
	}
	if *lookups != 1 || *rosters != 0 {
		t.Fatalf("lookups=%d rosters=%d, want 1 and 0", *lookups, *rosters)
	}
}

func TestAServerWithoutTheRoutesIsReadFromItsRosterOnce(t *testing.T) {
	client, lookups, rosters := lookupServer(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"detail":"Not Found"}`, http.StatusNotFound)
	})
	for range 2 {
		agent, found, err := client.TeamMemberByAlias(context.Background(), "alice")
		if err != nil || !found || agent.DIDKey != "did:key:zRoster" {
			t.Fatalf("agent=%+v found=%v err=%v", agent, found, err)
		}
	}
	// The refused lookup is remembered: the second resolution goes straight
	// to the roster.
	if *lookups != 1 || *rosters != 2 {
		t.Fatalf("lookups=%d rosters=%d, want 1 and 2", *lookups, *rosters)
	}
}

func TestAMemberOutOfStandingIsNotFoundAndUnknownStandingIsAnError(t *testing.T) {
	client, _, rosters := lookupServer(t, member("inactive", "backend:acme.com"))
	if _, found, err := client.TeamMemberByAlias(context.Background(), "alice"); err != nil || found {
		t.Fatalf("inactive: found=%v err=%v, want not found", found, err)
	}
	client, _, _ = lookupServer(t, member("unknown", "backend:acme.com"))
	if _, found, err := client.TeamMemberByAlias(context.Background(), "alice"); err == nil || found {
		t.Fatalf("unknown: found=%v err=%v, want an error", found, err)
	}
	client, _, _ = lookupServer(t, member("active", "other:acme.com"))
	if _, found, err := client.TeamMemberByAlias(context.Background(), "alice"); err == nil || found {
		t.Fatalf("another team: found=%v err=%v, want an error", found, err)
	}
	if *rosters != 0 {
		t.Fatalf("rosters=%d, want 0", *rosters)
	}
}

func TestTheTeamResolverTreatsMemberNotFoundAsAbsence(t *testing.T) {
	client, lookups, rosters := lookupServer(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"detail":{"code":"member_not_found"}}`, http.StatusNotFound)
	})
	resolver := &TeamRosterResolver{Client: client, TeamID: "backend:acme.com"}
	_, err := resolver.ResolveFresh(WithSenderRosterRead(context.Background()), "backend:acme.com/alice")
	var apiErr *APIError
	if !asAPIError(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("err=%v, want a 404 absence", err)
	}
	if *lookups != 1 || *rosters != 0 {
		t.Fatalf("lookups=%d rosters=%d, want 1 and 0", *lookups, *rosters)
	}
}

func asAPIError(err error, target **APIError) bool {
	apiErr, ok := err.(*APIError)
	if ok {
		*target = apiErr
	}
	return ok
}
