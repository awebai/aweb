package founderauth

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/olderclient"
)

// No client refuses a name in a person's homes, only a member of their files.
func TestAnOlderClientReadsASignIn(t *testing.T) {
	olderclient.CheckKeys(t, "login.json", state{})
}

// asRelease018 makes p's retained sign-in the file release 0.1.8 writes for
// a person whose ID the sign-in issued, under the service's own domain:
// change edits its members last.
func asRelease018(t *testing.T, p *Profile, change func(map[string]any)) {
	t.Helper()
	p.state.Domain = p.state.IssuerDomain
	if err := p.ownRequest(t.Context(), p.state.IssuerDomain, "10000000-0000-4000-8000-000000000001"); err != nil {
		t.Fatal(err)
	}
	request, err := p.checkRequest()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.acceptResponse(responseBytes(t, p, request.RequestID())); err != nil {
		t.Fatal(err)
	}
	p.state.Registered, p.state.Person = true, &Person{ID: p.state.ID, Key: p.state.Key, Custody: CustodySelf, Domain: p.state.Domain}
	raw, err := json.Marshal(p.state)
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]any
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	delete(file, "domain")
	delete(file["person"].(map[string]any), "domain")
	file["person"].(map[string]any)["custody"] = ""
	file["scopes"] = []string{"cli.machine_add", "cli.org_create", "cli.person_bind", "cli.person_issue"}
	file["invitation"] = map[string]any{"invitation_id": request.InvitationID(), "kind": "human", "domain": p.state.IssuerDomain, "expires_at": "2026-12-01T00:00:00Z",
		"parent": map[string]any{"kind": "namespace", "id": p.state.IssuerDomain}}
	change(file)
	if raw, err = json.Marshal(file); err != nil {
		t.Fatal(err)
	}
	if err := p.store.Write(raw); err != nil {
		t.Fatal(err)
	}
}

func retainedFile(t *testing.T, p *Profile) map[string]any {
	t.Helper()
	raw, err := p.store.ReadBounded(131072)
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]any
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	return file
}

// A person who signed in with an older client is still signed in: their ID
// is under the service's own domain, and this client signs as them. What it
// writes back, after a new sign-in too, the older client reads as before: no
// member it refuses, the enrolment's invitation it signs by, and no scope of
// another kind.
func TestAnOlderClientReadsAServiceDomainPersonsSignIn(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	asRelease018(t, p, func(map[string]any) {})
	written := retainedFile(t, p)
	p.Close()

	if p, err = OpenExisting(o); err != nil {
		t.Fatalf("a sign-in of release 0.1.8: %v", err)
	}
	defer p.Close()
	if s := p.Selection(); s.ID != p.ID() || s.Domain != o.IssuerDomain {
		t.Fatalf("the person signed in: %+v", s)
	}
	if err := p.checkResponse(p.state.Response); err != nil {
		t.Fatalf("their ID's certificate: %v", err)
	}
	// The service answers their next session with the domain of their ID.
	next := answer(o.Origin)
	next.Session.Scopes = slices.Clone(p.state.Scopes)
	next.Person = &Person{ID: p.ID(), Key: p.Key(), Custody: CustodySelf, Domain: o.IssuerDomain}
	if err := p.accept(next); err != nil {
		t.Fatal(err)
	}
	kept := retainedFile(t, p)
	if _, has := kept["domain"]; has {
		t.Error("the sign-in names a domain an older client refuses")
	}
	if _, has := kept["person"].(map[string]any)["domain"]; has {
		t.Error("the sign-in's person names a domain an older client refuses")
	}
	if was, is := string(mustMarshal(t, written["invitation"])), string(mustMarshal(t, kept["invitation"])); was != is {
		t.Errorf("the invitation became %s, was %s", is, was)
	}

	// One under their organisation says so: no older client can serve them.
	p.state.Domain = "acme." + o.IssuerDomain
	if err := p.save(); err != nil {
		t.Fatal(err)
	}
	if got := retainedFile(t, p)["domain"]; got != "acme."+o.IssuerDomain {
		t.Errorf("a person under their organisation is written with domain %v", got)
	}
}

// An older client's sign-in that never got its ID registered asks no service
// for one any more: the person is signed in with no ID, and their first
// organisation, or the one that invites them, gives them one.
func TestAnOlderClientsUnfinishedIDIsNotInTheWay(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	asRelease018(t, p, func(file map[string]any) {
		file["registration_verified"], file["person"], file["original_response"], file["chain"] = false, nil, nil, nil
	})
	p.Close()
	if p, err = OpenExisting(o); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if s := p.Selection(); s.ID != "" || s.Domain != "" {
		t.Fatalf("an unregistered ID signs in as %+v", s)
	}
	if err := p.founderRequest(t.Context(), "acme."+o.IssuerDomain); err != nil {
		t.Fatalf("the person's first organisation: %v", err)
	}
	if !strings.Contains(string(mustMarshal(t, retainedFile(t, p)["domain"])), "acme.") {
		t.Fatal("the new request's organisation is not kept")
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
