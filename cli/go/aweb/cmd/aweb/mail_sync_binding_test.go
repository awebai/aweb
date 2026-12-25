package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A sync whose person's membership names another service than at its start
// asks that service nothing: it refuses the act with selected_person_mismatch,
// and ends.
func TestMailSyncEndsWhenItsMembershipNamesAnotherService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	every := mailSyncEvery
	mailSyncEvery = 100 * time.Millisecond
	t.Cleanup(func() { mailSyncEvery = every })
	var asked atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		http.Error(w, "another service", http.StatusNotFound)
	}))
	defer other.Close()

	_, thread, _, asFounder, _ := syncBehindIDProxy(t, ctx)
	sync := startMailSync(t, asFounder...)
	sync.until("synced line", lineIs("synced"))
	sync.until("open stream", lineIs("connected"))

	team, id, domain := asFounder[1], asFounder[3], asFounder[5]
	dir, err := awconfig.HumanRecordDir(domain, id)
	if err != nil {
		t.Fatal(err)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership(team).AwebURL = strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	if err := awconfig.SaveTeamStateToIdentityHome(dir, state); err != nil {
		t.Fatal(err)
	}

	sync.write(`{"op":"send","id":"after","conversation_id":"` + thread + `","body":"To which service?"}`)
	lines := sync.until("answer of the send", func(line map[string]any) bool { return line["id"] == "after" })
	answer := lines[len(lines)-1]
	if n := asked.Load(); n != 0 {
		t.Errorf("%d requests went to the other service", n)
	}
	if answer["type"] != "error" || answer["code"] != syncNotSent || answer["reason"] != "selected_person_mismatch" {
		t.Errorf("the send was answered %v", answer)
	}
	if n := len(slices.DeleteFunc(lines, func(line map[string]any) bool {
		return line["id"] != nil || line["reason"] != "selected_person_mismatch"
	})); n != 1 {
		t.Errorf("the sync said %d times why it ends; want 1", n)
	}
	select {
	case err := <-sync.exit:
		sync.exit <- err
		if !isOtherPerson(err) {
			t.Fatalf("the sync ended with %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the sync goes on with another service's membership")
	}
}

// A sync keeps the person that was selected at its start. When another is
// selected it opens no custody and asks for no passphrase: it refuses the act
// with selected_person_mismatch, and ends.
func TestMailSyncEndsWhenAnotherPersonIsSelected(t *testing.T) {
	bob := signedIn(t, "bob@example.com")
	s, out, _ := testSync()
	ended := false
	s.cancel = func() { ended = true }
	s.person = &personSelection{ID: bob.ID, Domain: bob.Domain, Terminal: func() error {
		t.Error("the sync went to the person's keychain")
		return errors.New("no terminal")
	}}
	retainSelection(s.person)

	alice := bob
	alice.ID, alice.Address, alice.Home = "did:aw:alice", "alice@example.com", filepath.Join(filepath.Dir(bob.Home), "alice")
	if err := personlocal.Choose(alice); err != nil {
		t.Fatal(err)
	}
	_, err := s.open(t.Context())
	if !isOtherPerson(err) || !ended || !isOtherPerson(s.failed()) {
		t.Fatalf("an act with another person selected: %v, ended %v with %v", err, ended, s.failed())
	}
	// The line comes from the act itself, since not every act says its error
	// (the notice follower), and it comes one time.
	if lines := syncLinesOf(t, out); len(lines) != 1 || lines[0]["code"] != syncReadFailed || lines[0]["reason"] != otherPersonCode {
		t.Fatalf("the act printed %v", lines)
	}
	if s.readError(err); out.buf.Len() != 0 {
		t.Fatalf("the act's error printed %v again", syncLinesOf(t, out))
	}
}

// Every part of the membership that an act needs is the start's.
func TestMailSyncComparesTheMembershipOfEachAct(t *testing.T) {
	start := messaging{
		Service:  standinghome.Service{Team: "work:acme.example", Base: "https://one.example", Registry: "https://registry.example", IdentityRegistry: "https://ids.example"},
		standing: &teamStandingSource{signed: standinghome.SignedService{Certificate: &awid.TeamCertificate{CertificateID: "certificate-1"}}},
	}
	s, _, _ := testSync()
	membership := membershipOf(start)
	s.membership = &membership
	if err := s.sameMembership(start); err != nil {
		t.Fatalf("the membership of the start: %v", err)
	}
	// A seat's membership is its grant: a seat of another grant is another one.
	seat := func(grantID string) messaging {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c, err := aweb.NewWithGrant("https://one.example", key, grantID)
		if err != nil {
			t.Fatal(err)
		}
		return messaging{Client: c, Service: start.Service}
	}
	seated := membershipOf(seat("grant-1"))
	if seated != membershipOf(seat("grant-1")) || seated == membershipOf(seat("grant-2")) || seated == membership {
		t.Fatalf("a seat's membership does not follow its grant: %+v", seated)
	}
	for name, change := range map[string]func(*messaging){
		"service":           func(m *messaging) { m.Service.Base = "https://other.example" },
		"team":              func(m *messaging) { m.Service.Team = "home:acme.example" },
		"team's registry":   func(m *messaging) { m.Service.Registry = "https://other.example" },
		"person's registry": func(m *messaging) { m.Service.IdentityRegistry = "https://other.example" },
		"team's certificates": func(m *messaging) {
			m.standing = &teamStandingSource{signed: standinghome.SignedService{Certificate: &awid.TeamCertificate{CertificateID: "certificate-2"}}}
		},
	} {
		act := start
		change(&act)
		if err := s.sameMembership(act); !isOtherPerson(err) {
			t.Errorf("an act with another %s: %v", name, err)
		}
	}
}
