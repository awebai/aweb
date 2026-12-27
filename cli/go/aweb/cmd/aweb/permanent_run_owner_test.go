package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// Nothing in front names the owner or the agent's home: the command finds the
// person in use and the kept place, and refuses in words without them.
func TestAPermanentStartNeedsItsOwnerSignedInHere(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	noCustody := permanentCustody(nil)
	if _, err := openPermanentOwner(t.Context(), "start", keptResidentHome, noCustody); !errors.Is(err, personlocal.ErrNoSelection) {
		t.Fatalf("nobody signed in: %v", err)
	}
	if err := personlocal.Select(personlocal.Selection{
		Version: 1, Kind: "founder", Home: canonicalDir(t), Domain: "owner.test",
		Registry: "https://registry.test", ID: "did:aw:3zNBZY6N2VcnyrbCk5EdUZj4DQcW",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := openPermanentOwner(t.Context(), "start", keptResidentHome, noCustody); refusalCode(err) != "permanent_custody_unavailable" {
		t.Fatalf("no custody beside this program: %v", err)
	}
	if _, err := keptResidentHome("did:aw:3zNBZY6N2VcnyrbCk5EdUZj4DQcW"); refusalCode(err) != "permanent_resident_unknown" {
		t.Fatalf("a home that nobody named here: %v", err)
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

	openOwner := func(ctx context.Context, operation string) (permanentRunOwner, error) {
		return openPermanentOwner(ctx, operation, keptResidentHome, func(context.Context, standinghome.Home, standinghome.SignedService, permanentRunRequest, func(string, string) error) (string, string, error) {
			t.Fatal("nothing here reaches the custody")
			return "", "", nil
		})
	}
	for _, operation := range []string{"prepare", "release"} {
		owner, err := openOwner(ctx, operation)
		if err != nil || owner.actorDID != selection.ID {
			t.Fatalf("%s as a person whose key the service holds: %s, %v", operation, owner.actorDID, err)
		}
	}
	// The start begins with the machine: it is the owner's, or nothing runs.
	var refused *refusal
	if _, err := openOwner(ctx, "start"); !errors.As(err, &refused) || refused.code != "machine_not_added" {
		t.Fatalf("a start on a machine that nobody added: %v", err)
	}

	// An agent's identity directory, in front of retire, names to the framework
	// whose run may be ended; what a shell held of it does not count.
	t.Setenv(retireAgentEnv, "did:aw:left-over")
	var named []string
	previousFramework := foregroundFramework
	foregroundFramework = func() (frameworkbundle.Framework, error) {
		named = append(named, os.Getenv(retireAgentEnv))
		return frameworkbundle.Framework{}, errors.New("not run here")
	}
	t.Cleanup(func() { foregroundFramework = previousFramework })
	runCLI([]string{"retire", "helper-1"}, io.Discard, io.Discard)
	root := filepath.Join(canonicalDir(t), "librarian")
	fresh, err := standinghome.Resolve("", &root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeIDCreate(ctx, fresh, idCreateRequest{Name: "librarian", Domain: w.domain, FounderHome: w.home, Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	self, err := selectStandingIdentity(resolvedHome(t, root), resolver)
	if err != nil {
		t.Fatal(err)
	}
	runCLI([]string{"--identity-home", root, "retire", "helper-1"}, io.Discard, io.Discard)
	if !slices.Equal(named, []string{"", self.record.StableID}) {
		t.Fatalf("whose run may be ended: %q", named)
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
