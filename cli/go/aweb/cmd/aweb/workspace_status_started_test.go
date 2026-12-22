//go:build unix

package main

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// rosterOf is the aliases the team's roster shows to the seat in home, and
// the alias it shows as that seat's own, through workspace status.
func rosterOf(t *testing.T, ctx context.Context, home string) (string, []string) {
	t.Helper()
	out, err := executeWorkspaceStatus(ctx, resolvedHome(t, home), 50)
	if err != nil {
		t.Fatalf("workspace status of %s: %v", home, err)
	}
	aliases := []string{}
	for _, member := range out.Team {
		aliases = append(aliases, member.Alias)
	}
	return out.Workspace.Alias, aliases
}

// Each agent is in its team's workspace status as soon as its start ends:
// one its person started, and a helper an agent started from its session,
// each as itself and in the other's roster (adyx.25 item 6).
func TestEachStartedSeatIsInItsTeamsWorkspaceStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newHelperWorld(t, ctx)
	own, roster := rosterOf(t, ctx, w.seatHome())
	if own != "starter" || slices.Contains(roster, "helper") {
		t.Fatalf("before the helper, the person's seat sees itself as %q and the team as %v", own, roster)
	}

	helper := w.start(t, ctx, w.seatHome(), "helper")
	if helper.Thrown != nil || !helper.Result.OK {
		t.Fatalf("the helper's start: %s", helper)
	}
	own, roster = rosterOf(t, ctx, filepath.Join(helper.Home, ".aweb-standing-seat"))
	if own != "helper" || !slices.Contains(roster, "starter") {
		t.Fatalf("the helper sees itself as %q and the team as %v", own, roster)
	}
	if _, roster = rosterOf(t, ctx, w.seatHome()); !slices.Contains(roster, "helper") {
		t.Fatalf("the starter's team, right after the helper's start: %v", roster)
	}
}
