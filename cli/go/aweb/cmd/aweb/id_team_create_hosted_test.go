package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// confirmationClass is the classification a hosted create's confirmation
// refused with, "" when it confirmed.
func confirmationClass(err error) string {
	if err == nil {
		return ""
	}
	if classified, ok := err.(*classifiedError); ok {
		return classified.classification
	}
	return "unclassified: " + err.Error()
}

// A registered team is confirmed by the registry's two anonymous reads at
// the selected pin, private teams included: the namespace controller's
// create_team act naming the claimed key, signed by the controller the
// namespace's _awid establishes, and the team's server record signed under
// that key naming exactly the selected service. Evidence that is absent
// leaves the team unconfirmed; evidence that names anything else contradicts
// the claim. The world's teams are private (standingregistry.CreateTeam).
func TestHostedTeamIsConfirmedByTheRegistrysAnonymousReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	op.register(t, op.base).answer(t, registerKeys...)
	op.setServer(t, op.base).answer(t, serverKeys...)
	resolver := op.stack.TXTResolver()
	crewKey := didOf(op.teamKey(t))
	bare, err := op.teamCreate(t, ctx, "bare", resolver)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other := awid.ComputeDIDKey(otherPub)
	if crew, err := op.registry(t).GetTeam(ctx, op.pin(t), op.domain, "crew", nil); err == nil {
		t.Fatalf("crew answered an anonymous read (%+v): the world's team is not private", crew)
	}

	for _, tc := range []struct {
		name, team, key, base, want string
	}{
		{"the private team, its key and its service", "crew", crewKey, op.base, ""},
		{"another service than the record names", "crew", crewKey, strings.Replace(op.base, "/api", "/other", 1), "team_create_contradicted"},
		{"another key than the act names", "crew", other, op.base, "team_create_contradicted"},
		{"a team with no server record", "bare", bare.TeamDIDKey, op.base, "team_create_unconfirmed"},
		{"a team the registry does not have", "absent", other, op.base, "team_create_unconfirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := confirmHostedTeam(ctx, resolver, op.pin(t), op.domain, tc.team, tc.key, tc.base)
			if got := confirmationClass(err); got != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}

	t.Run("a registry the namespace does not allow is not read", func(t *testing.T) {
		err := confirmHostedTeam(ctx, resolver, "https://registry.elsewhere.example", op.domain, "crew", crewKey, op.base)
		if err == nil || confirmationClass(err) == "" {
			t.Fatalf("another registry: %v", err)
		}
	})
}

// createdTeamAct is decided from the act alone, so each act the registry
// cannot be made to serve is refused here: an act that did not create the
// team, one signed by another than the controller, and one served for
// another team.
func TestCreatedTeamActIsTheControllersCreateForTheTeam(t *testing.T) {
	_, controller, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	controllerDID := awid.ComputeDIDKey(controller.Public().(ed25519.PublicKey))
	teamPub, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	teamDID := awid.ComputeDIDKey(teamPub)
	act := func(operation, keyClaim, teamID string) awid.TeamKeyActRecord {
		payload, err := awid.ControllerRequestPayload("https://registry.example", "POST", "/v1/namespaces/acme.example/teams", []byte("{}"), "2026-12-06T12:00:00Z", "acme.example", operation, map[string]any{"name": "builders", keyClaim: teamDID})
		if err != nil {
			t.Fatal(err)
		}
		return awid.TeamKeyActRecord{
			TeamID: teamID, TeamDIDKey: teamDID, SignerDIDKey: controllerDID,
			SignedPayload: base64.RawURLEncoding.EncodeToString(payload),
			Signature:     base64.RawStdEncoding.EncodeToString(ed25519.Sign(controller, payload)),
		}
	}
	if err := createdTeamAct(act("create_team", "team_did_key", "builders:acme.example"), "acme.example", "builders", teamDID, controllerDID); err != nil {
		t.Fatalf("the controller's create act: %v", err)
	}
	_, stranger, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	// The registry serves the act behind its CURRENT key: an act naming the
	// claimed key beside another current key is an old act, not this team's.
	rotatedSince := act("create_team", "team_did_key", "builders:acme.example")
	rotatedSince.TeamDIDKey = awid.ComputeDIDKey(stranger.Public().(ed25519.PublicKey))
	for name, tc := range map[string]struct {
		act        awid.TeamKeyActRecord
		controller string
	}{
		"a rotation act":                     {act("rotate_team_key", "new_team_did_key", "builders:acme.example"), controllerDID},
		"another signer than the controller": {act("create_team", "team_did_key", "builders:acme.example"), awid.ComputeDIDKey(stranger.Public().(ed25519.PublicKey))},
		"an act served for another team":     {act("create_team", "team_did_key", "other:acme.example"), controllerDID},
		"a current key other than the act's": {rotatedSince, controllerDID},
	} {
		t.Run(name, func(t *testing.T) {
			if got := confirmationClass(createdTeamAct(tc.act, "acme.example", "builders", teamDID, tc.controller)); got != "team_create_contradicted" {
				t.Fatalf("got %q", got)
			}
		})
	}
}
