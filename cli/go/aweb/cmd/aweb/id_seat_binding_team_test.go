package main

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestSeatBindingTeamFacts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	resolver := op.stack.TXTResolver()
	bound := seatBindingTeam{
		ID: op.teamID, Namespace: op.domain, Name: "crew", RegistryURL: op.pin(t),
		ReaderHome: op.member(t, ctx), ServiceOrigin: op.origin, APIBase: op.base,
	}

	t.Run("a team that has published no server record", func(t *testing.T) {
		_, err := checkSeatBindingTeam(ctx, bound, resolver)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
	})
	op.setServer(t, op.base).answer(t, serverKeys...)

	t.Run("the bound reader verifies the bound team's record", func(t *testing.T) {
		facts, err := checkSeatBindingTeam(ctx, bound, resolver)
		if err != nil {
			t.Fatal(err)
		}
		want := seatBindingTeamFacts{ID: op.teamID, RegistryURL: op.pin(t), APIBase: op.base, Verified: true, TeamDIDKey: didOf(op.teamKey(t))}
		if facts != want {
			t.Fatalf("facts %+v, want %+v", facts, want)
		}
	})

	t.Run("another registry", func(t *testing.T) {
		crossed := bound
		crossed.RegistryURL = "https://registry.elsewhere.example"
		_, err := checkSeatBindingTeam(ctx, crossed, resolver)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
	})

	t.Run("the same team at another service base", func(t *testing.T) {
		crossed := bound
		crossed.APIBase = strings.TrimSuffix(op.base, "/api") + "/other"
		_, err := checkSeatBindingTeam(ctx, crossed, resolver)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
	})

	t.Run("a keyless reader of the private team", func(t *testing.T) {
		keyless := filepath.Join(canonicalDir(t), "keyless")
		if err := standinghome.WriteMarker(keyless); err != nil {
			t.Fatal(err)
		}
		if err := standinghome.SaveControllerMeta(keyless, op.domain, &awconfig.ControllerMeta{
			Domain: op.domain, ControllerDID: didOf(op.controller), RegistryURL: op.pin(t), CreatedAt: "2026-11-30T00:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
		crossed := bound
		crossed.ReaderHome = keyless
		facts, err := checkSeatBindingTeam(ctx, crossed, resolver)
		if err != nil || !facts.Verified {
			t.Fatalf("public routing for a keyless reader: %+v %v", facts, err)
		}
		registry, err := registrysel.Client(resolver, op.pin(t))
		if err != nil {
			t.Fatal(err)
		}
		_, err = registry.GetTeam(ctx, op.pin(t), op.domain, "crew", nil)
		var private *awid.RegistryError
		if !errors.As(err, &private) || private.StatusCode != http.StatusForbidden || private.Code != awid.RegistryCodeTeamPrivate {
			t.Fatalf("private metadata access changed: %v", err)
		}
	})
}

// The machine's identity and issuance are native, and it has no team
// membership. These are real registry/policy/native CLI/preflight reads for
// both accepted profiles. Hosted branch selection is distinguished separately
// by TestPublicTeamRoutingHostedProfile's route-specific controls.
func TestPublicTeamRoutingNonmemberMachine(t *testing.T) {
	testPublicTeamRoutingNonmemberMachine(t, false)
}

func TestPublicTeamRoutingHostedNonmemberMachine(t *testing.T) {
	testPublicTeamRoutingNonmemberMachine(t, true)
}

func testPublicTeamRoutingNonmemberMachine(t *testing.T, hosted bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	// This local-stack public pin is metadata only: no controller key is
	// installed in the machine. Production's fixture names R in its DNS TXT.
	if err := standinghome.SaveControllerMeta(w.machine.Root, w.op.domain, &awconfig.ControllerMeta{
		Domain: w.op.domain, ControllerDID: didOf(w.op.controller), RegistryURL: w.op.pin(t), CreatedAt: "2026-12-06T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	w.binding.Team.ReaderHome = w.machine.Root
	binding := w.bindingJSON(t)
	if hosted {
		team := binding["team"].(map[string]any)
		team["admission"] = "hosted"
		team["admission_home"] = nil
	}
	registry, err := registrysel.Client(resolver, w.op.pin(t))
	if err != nil {
		t.Fatal(err)
	}
	key, err := awid.LoadSigningKey(filepath.Join(w.machine.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	assertPrivate := func() {
		t.Helper()
		_, err := registry.GetTeam(ctx, w.op.pin(t), w.op.domain, "crew", key)
		var private *awid.RegistryError
		if !errors.As(err, &private) || private.StatusCode != http.StatusForbidden || private.Code != awid.RegistryCodeTeamPrivate {
			t.Fatalf("nonmember read of private metadata: %v", err)
		}
	}
	assertPrivate()
	shown := runCommandLine(t, resolver, w.machine.Root, "id", "team", "show-server", "--team", "crew", "--namespace", w.op.domain)
	answer := shown.answer(t, serverKeys...)
	if answer["team_id"] != w.op.teamID || answer["server_url"] != w.op.base || answer["registry_url"] != w.op.pin(t) {
		t.Fatalf("routing answer: %v", answer)
	}
	resolved := writeSeatBindingJSON(t, map[string]any{"surface": seatBindingTestSurface(), "mode": "resolve", "expected": binding})
	resolvedAnswer := w.preflight(t, resolved).answer(t, "surface", "mode", "binding", "machine", "team")
	resolvedBinding := resolvedAnswer["binding"].(map[string]any)
	requireTeamFacts := func(answer map[string]any) {
		t.Helper()
		facts := answer["team"].(map[string]any)
		if facts["id"] != w.op.teamID || facts["registry_url"] != w.op.pin(t) || facts["api_base"] != w.op.base || facts["verified"] != true {
			t.Fatalf("preflight lost verified team routing: %v", facts)
		}
	}
	requireTeamFacts(resolvedAnswer)
	if hosted {
		resolvedTeam := resolvedBinding["team"].(map[string]any)
		admissionHome, present := resolvedTeam["admission_home"]
		if resolvedTeam["admission"] != "hosted" || !present || admissionHome != nil {
			t.Fatalf("resolve lost hosted binding: %v", resolvedTeam)
		}
	}

	membership := handbackRef(t, encodeMembershipHandback(w.handback))
	checked := writeSeatBindingJSON(t, map[string]any{
		"surface": seatBindingTestSurface(), "mode": "check", "stage": "before_create", "binding": resolvedBinding,
		"membership": map[string]any{"path": membership.Path, "sha256": membership.SHA256},
	})
	checkedAnswer := w.preflight(t, checked).answer(t, "surface", "mode", "stage", "binding_id", "machine", "team", "seat_home", "membership")
	requireTeamFacts(checkedAnswer)
	assertPrivate()
}
