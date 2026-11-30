package main

import (
	"context"
	"testing"
	"time"
)

// connected admits and connects one more seat of world's team, returning its
// home.
func (w *serviceTeam) connected(t *testing.T, ctx context.Context, alias string) string {
	t.Helper()
	home, _ := w.seat(t, ctx, alias)
	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), w.stack.ServerURL, w.teamID, w.stack.TXTResolver()); err != nil {
		t.Fatalf("connect %s: %v", alias, err)
	}
	return home
}

// workspace status reads the selected team's roster from the home's bound
// service: the home's own workspace apart, the others as the roster.
func TestWorkspaceStatusShowsTheSelectedTeamsRoster(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	home := world.connected(t, ctx, "seat")
	world.connected(t, ctx, "peer")

	out, err := executeWorkspaceStatus(ctx, resolvedHome(t, home), 50)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if out.SelectedTeam != world.teamID || out.Workspace.Alias != "seat" || out.Workspace.WorkspaceID == "" {
		t.Fatalf("status %+v, want seat in %s with its workspace", out, world.teamID)
	}
	if len(out.Team) != 1 || out.Team[0].Alias != "peer" || out.Team[0].Status == "" || out.TeamHasMore {
		t.Fatalf("roster %+v (has_more %v), want peer alone, complete", out.Team, out.TeamHasMore)
	}
	if out.Workspace.Role != nil || out.Team[0].Role != nil {
		t.Fatalf("a role was reported, though the server has none: %+v", out)
	}
}

// The roster is bounded by --limit, and a page that leaves workspaces out
// says so with team_has_more.
func TestWorkspaceStatusBoundsTheRoster(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	home := world.connected(t, ctx, "seat")
	world.connected(t, ctx, "peer")
	world.connected(t, ctx, "other")

	out, err := executeWorkspaceStatus(ctx, resolvedHome(t, home), 1)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !out.TeamHasMore || len(out.Team) > 1 || out.TeamLimit != 1 {
		t.Fatalf("status with --limit 1: roster %+v, has_more %v, limit %d", out.Team, out.TeamHasMore, out.TeamLimit)
	}
}
