package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// A person who signs in at a hosted service has an account and no ID. Their
// first organisation issues it (the person model: an ID is issued by an
// organisation, never by a sign-in): the instruction carries their request,
// signed by the sign-in's key alone; they register the ID the organisation
// issued and sign the same instruction again as it; and the organisation
// registers their address before it admits them to its teams. A name that is
// somebody else's issues nothing and leaves them free to choose another.
// The registry is the real one; the service is hostedIssuer.
func TestAFirstOrganisationIssuesItsFoundersID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	issuer, o := newHostedIssuer(t, w)
	account := signInAccount(t, ctx, o)
	directory := canonicalDir(t)
	domain := "alice." + w.person.Domain

	p, err := founderauth.Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// A name with a capital is refused, not changed, and nothing is sent.
	if _, err := p.CreateOrganisation(ctx, "alice", directory, "Alice", false); !refusedWith(err, "member_name_invalid") {
		t.Fatalf("--member-name Alice: %v", err)
	}
	// An organisation the service does not begin will not issue the ID: the
	// next name is tried as if this one had not been.
	for slug, code := range hostedIssuerRefusals {
		if _, err := p.CreateOrganisation(ctx, slug, directory, "alice", false); !refusedWith(err, code) {
			t.Fatalf("a founding the service refuses %s: %v", code, err)
		}
	}
	if bare, asID := issuer.sent(); bare != 0 || asID != 0 {
		t.Fatalf("the service took %d and %d instructions for refused names", bare, asID)
	}
	if selection := p.Selection(); selection != account {
		t.Fatalf("a refused name left the sign-in as %+v, want the account %+v", selection, account)
	}

	// The first try asks the organisation for the ID and stops there. While
	// it issues, no other organisation is begun: one ID, from one of them.
	if _, err := p.CreateOrganisation(ctx, "alice", directory, "alice", false); !refusedWith(err, "organisation_pending") {
		t.Fatalf("the first try: %v", err)
	}
	if _, err := p.CreateOrganisation(ctx, "another", canonicalDir(t), "alice", false); !refusedWith(err, "founding_another_organisation") {
		t.Fatalf("a second organisation while the first issues the ID: %v", err)
	}
	if bare, asID := issuer.sent(); bare != 1 || asID != 0 {
		t.Fatalf("the service took %d and %d instructions; want the first organisation's one", bare, asID)
	}
	// The ID is registered and its record on this machine cannot be written:
	// the person is not in use yet, and the same command finishes.
	record, err := awconfig.HumanRecordDir(domain, p.ID())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(record), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(record, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateOrganisation(ctx, "alice", directory, "alice", false); err == nil || refusedWith(err, "organisation_pending") || p.Selection().ID != "" {
		t.Fatalf("with no place for the person's record: %v, %+v", err, p.Selection())
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	created, err := p.WaitOrganisation(ctx, "alice", directory, "alice", false)
	if err != nil || created.Status != "created" || created.Domain != domain || created.FounderID != p.ID() ||
		created.AdminTeamID != awid.BuildTeamID(domain, "admin") || created.MainTeamID != awid.BuildTeamID(domain, "main") {
		t.Fatalf("the first organisation: %+v, %v", created, err)
	}
	// One instruction with the sign-in's key alone, one as the registered ID.
	if bare, asID := issuer.sent(); bare != 1 || asID != 1 {
		t.Fatalf("the service took %d instructions by the key alone and %d as the ID; want 1 and 1", bare, asID)
	}

	// The ID is the sign-in's own key's, issued by the organisation and
	// registered at the registry, with its address there.
	registry := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), w.person.Resolver)
	if err := registry.TrustRegistryOrigin(w.pin); err != nil {
		t.Fatal(err)
	}
	key, err := registry.ResolveKeyAt(ctx, w.pin, p.ID())
	if err != nil || key.CurrentDIDKey != p.Key() {
		t.Fatalf("the registry's key for %s: %+v, %v", p.ID(), key, err)
	}
	address, _, err := registry.GetNamespaceAddressAt(ctx, w.pin, domain, "alice")
	if err != nil || address.DIDAW != p.ID() || address.CurrentDIDKey != p.Key() {
		t.Fatalf("the address %s/alice: %+v, %v", domain, address, err)
	}
	// The person is the one in use here, in their organisation's teams, and
	// the directory holds its definition.
	selection, err := personlocal.Selected()
	if err != nil || selection.ID != p.ID() || selection.Domain != domain || selection.Home != account.Home {
		t.Fatalf("the person in use: %+v, %v", selection, err)
	}
	if organizations, err := personlocal.Organizations(selection); err != nil || !slices.Equal(organizations, []string{domain}) {
		t.Fatalf("their organizations: %v, %v", organizations, err)
	}
	if _, err := os.Stat(filepath.Join(directory, "aweb-org.yaml")); err != nil {
		t.Fatal(err)
	}

	// The same command again finds it made, and sends nothing.
	again, err := p.CreateOrganisation(ctx, "alice", directory, "alice", false)
	if err != nil || again.Status != "created" {
		t.Fatalf("the same create again: %+v, %v", again, err)
	}
	if bare, asID := issuer.sent(); bare != 1 || asID != 1 {
		t.Fatalf("the rerun sent an instruction: %d and %d", bare, asID)
	}
	status, err := p.Status(ctx)
	if err != nil || status.Status != "registered" || status.ID != p.ID() || status.Domain != domain {
		t.Fatalf("the sign-in's status: %+v, %v", status, err)
	}
}

// Somebody who loses their computer in the middle of their first organisation
// finishes it on another one: they sign in there, with a new key, and the
// same command asks for the ID with that key.
func TestAFoundingBegunOnALostComputerIsFinishedOnAnother(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	issuer, lost := newHostedIssuer(t, w)
	signInAccount(t, ctx, lost)
	first := os.Getenv("HOME")
	begun, err := founderauth.Open(lost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := begun.CreateOrganisation(ctx, "alice", canonicalDir(t), "alice", false); !refusedWith(err, "organisation_pending") {
		t.Fatalf("the founding begun: %v", err)
	}
	lostID := begun.ID()
	begun.Close()

	t.Setenv("HOME", canonicalDir(t))
	other := lost
	other.Home = filepath.Join(canonicalDir(t), "sign-in")
	selection := signInHosted(t, ctx, w, other)
	if selection.ID == lostID {
		t.Fatal("the other computer has the lost one's key")
	}

	// The first computer is found again. Neither command there takes anything
	// back, and each says where the organization is now.
	t.Setenv("HOME", first)
	t.Chdir(canonicalDir(t))
	noHomeSelected(t)
	issued := issuer.request
	for name, args := range map[string][]string{
		"org create": {"org", "create", "alice", "--auth-home", lost.Home},
		"auth login": {"auth", "login", lost.Address, "--service", lost.Origin, "--auth-home", lost.Home, "--registry", lost.Registry},
	} {
		var stdout, stderr bytes.Buffer
		exit := runCLI(args, &stdout, &stderr)
		if exit != 2 || !strings.Contains(stderr.String(), "This email address already has an ID whose key is kept somewhere else") || issuer.request != issued || issuer.bound["did_aw"] != selection.ID {
			t.Errorf("%s on the first computer: exit %d; the service's founder is %v\n%s%s", name, exit, issuer.bound, stdout.String(), stderr.String())
		}
	}
}

// refusedWith reports whether err is founderauth's refusal of code.
func refusedWith(err error, code string) bool {
	var refused *founderauth.Error
	return errors.As(err, &refused) && refused.Code == code
}
