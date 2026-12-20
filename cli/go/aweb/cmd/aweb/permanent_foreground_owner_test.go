package main

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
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
