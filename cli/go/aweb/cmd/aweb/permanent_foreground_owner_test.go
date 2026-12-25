package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestPermanentForegroundOwnerRequiresIndependentSelections(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	root := filepath.Join(canonicalDir(t), "resident")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	home, err := standinghome.Resolve("", &root)
	if err != nil || home.State != standinghome.StateStanding {
		t.Fatalf("explicit standing home: %#v, %v", home, err)
	}

	ambient := home
	ambient.Source = standinghome.SourceEnvironment
	if _, err := newPermanentForegroundOwner(ambient, nil); err == nil || !strings.Contains(err.Error(), "Select the permanent resident") {
		t.Fatalf("ambient resident selection returned %v", err)
	}
	worker := home
	worker.State = standinghome.StateGrantSeat
	if _, err := newPermanentForegroundOwner(worker, nil); err == nil || !strings.Contains(err.Error(), "Select the permanent resident") {
		t.Fatalf("worker seat selection returned %v", err)
	}
	if _, err := newPermanentForegroundOwner(home, nil); !errors.Is(err, personlocal.ErrNoSelection) {
		t.Fatalf("no selected person returned %v", err)
	}

	actor := personlocal.Selection{
		Version: 1, Kind: "founder", Home: canonicalDir(t), Domain: "owner.test",
		Registry: "https://registry.test", ID: "did:aw:3zNBZY6N2VcnyrbCk5EdUZj4DQcW",
	}
	if err := personlocal.Select(actor); err != nil {
		t.Fatal(err)
	}
	withoutCustody, err := newPermanentForegroundOwner(home, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := withoutCustody(t.Context(), "mint"); err == nil || !strings.Contains(err.Error(), "no verified resident custody provider") {
		t.Fatalf("mint without custody returned %v", err)
	}
	openOwner, err := newPermanentForegroundOwner(home, func(context.Context, standinghome.Home, standinghome.SignedService, permanentRunRequest, func(string, string) error) (string, string, error) {
		t.Fatal("a changed selection must refuse before opening the custody provider")
		return "", "", nil
	})
	if err != nil {
		t.Fatal(err)
	}

	changed := actor
	changed.Home = canonicalDir(t)
	if err := personlocal.Choose(changed); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"prepare", "mint", "release"} {
		if _, err := openOwner(t.Context(), operation); err == nil || !strings.Contains(err.Error(), "selected person changed") {
			t.Fatalf("%s after changed selection returned %v", operation, err)
		}
	}
}

func TestPermanentForegroundOwnerOpensCurrentSelectedPerson(t *testing.T) {
	world := newFoundedWorld(t, t.Context())
	previousResolver := net.DefaultResolver
	net.DefaultResolver = zoneResolver(world.stack.zoneAddress())
	t.Cleanup(func() { net.DefaultResolver = previousResolver })
	actor, err := personlocal.Selected()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(canonicalDir(t), "resident")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	home, err := standinghome.Resolve("", &root)
	if err != nil {
		t.Fatal(err)
	}
	openOwner, err := newPermanentForegroundOwner(home, nil)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := openOwner(t.Context(), "release")
	if err != nil || owner.actorDID != actor.ID {
		t.Fatalf("release owner=%s, want the selected founder %s: %v", owner.actorDID, actor.ID, err)
	}
	// Opening the current founder never makes an empty resident home eligible.
	if _, err := owner.lookup(actor.ID, awid.BuildTeamID(world.domain, "main")); err == nil {
		t.Fatal("the founder's selection substituted for a resident with no standing")
	}
}

// A run is signed by its resident alone, so whoever's key their service holds
// owns a permanent agent like anybody: the start checks them, and asks for no
// signature of theirs (product spec section 13).
func TestAPersonWhoseKeyTheServiceHoldsOwnsAPermanentAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	previousResolver := net.DefaultResolver
	net.DefaultResolver = zoneResolver(w.stack.zoneAddress())
	t.Cleanup(func() { net.DefaultResolver = previousResolver })
	h := &heldPersonService{t: t, person: w.person, resolver: resolver}
	selection := signInHeld(t, ctx, h)
	m := makeOnSiteHeld(t, ctx, w, h, "acme")

	root := filepath.Join(canonicalDir(t), "resident")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	home, err := standinghome.Resolve("", &root)
	if err != nil {
		t.Fatal(err)
	}
	openOwner, err := newPermanentForegroundOwner(home, func(context.Context, standinghome.Home, standinghome.SignedService, permanentRunRequest, func(string, string) error) (string, string, error) {
		t.Fatal("nothing here reaches the custody")
		return "", "", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"mint", "release"} {
		owner, err := openOwner(ctx, operation)
		if err != nil || owner.actorDID != selection.ID {
			t.Fatalf("%s as a person whose key the service holds: %s, %v", operation, owner.actorDID, err)
		}
	}
	// The start begins with the machine: it is the owner's, or nothing runs.
	var refused *refusal
	if _, err := openOwner(ctx, "prepare"); !errors.As(err, &refused) || refused.code != "machine_not_added" {
		t.Fatalf("prepare on a machine that nobody added: %v", err)
	}

	membership, err := openOwnerStanding(ctx, selection, resolver)
	if err != nil {
		t.Fatal(err)
	}
	mainID := awid.BuildTeamID(m.domain, orgcreate.MainTeam)
	signed := standinghome.SignedService{Service: standinghome.Service{Registry: m.pin, Team: mainID}}
	certificate, err := membership(ctx, signed)
	if err != nil || certificate.MemberDIDAW != selection.ID || encodedCertificate(t, certificate) != h.memberships[mainID] {
		t.Fatalf("the owner's membership: %+v, %v", certificate, err)
	}
	// Out of the team, they start nothing there, whatever the service says.
	if err := m.registry.RevokeCertificate(ctx, m.pin, m.domain, orgcreate.MainTeam, certificate.CertificateID, m.keys[orgcreate.MainTeam]); err != nil {
		t.Fatal(err)
	}
	if certificate, err := membership(ctx, signed); err == nil {
		t.Fatalf("a revoked membership still owns: %+v", certificate)
	}
}

func TestOnlyTheOwnerStartsAPermanentAgent(t *testing.T) {
	binding := permanentRunBinding{Address: "acme.test/librarian"}
	binding.OwnerDID = "did:aw:owner"
	_, err := permanentRunOwner{actorDID: "did:aw:somebody"}.selected(binding)
	if err == nil || err.Error() != "acme.test/librarian answers to did:aw:owner, and only its owner starts it, on a machine that they added. You are did:aw:somebody." {
		t.Fatalf("another person's start: %v", err)
	}
}
