package main

import (
	"context"
	"errors"
	"testing"

	"github.com/awebai/aw/aweb/internal/personlocal"
)

// aweb auth cancel-replacement signs nothing and sends nothing for a person
// who did not sign in through a hosted service, the only place a replacement
// can be pending, nor without a person at an interactive terminal.
func TestCancelReplacementNeedsAHostedSignInAndATerminal(t *testing.T) {
	ctx := context.Background()
	asked := false
	confirm := func(string) (bool, error) { asked = true; return true, nil }
	founder := personlocal.Selection{Version: 1, Kind: "founder", Domain: "example.test", ID: "did:aw:2Wq7Ckq1T1hcBDpRiXm7EA2bvP1F", Home: t.TempDir()}
	var refused *refusal
	if _, err := executeCancelReplacement(ctx, founder, func() error { return nil }, confirm); !errors.As(err, &refused) || refused.code != "replacement_not_hosted" {
		t.Fatalf("an own-domain founder: %v; want replacement_not_hosted", err)
	}
	hosted := founder
	hosted.Kind, hosted.Origin, hosted.Address = "hosted", "https://app.aweb.example", "ana@example.test"
	noTerminal := errors.New("no terminal here")
	if _, err := executeCancelReplacement(ctx, hosted, func() error { return noTerminal }, confirm); !errors.Is(err, noTerminal) {
		t.Fatalf("with no terminal: %v", err)
	}
	if asked {
		t.Fatal("a refused cancel asked the question")
	}
}
