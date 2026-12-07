package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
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
		_, err := checkSeatBindingTeam(ctx, crossed, resolver)
		requireSeatBindingRefusal(t, err, codeSeatBindingUnavailable, 1)
	})
}
