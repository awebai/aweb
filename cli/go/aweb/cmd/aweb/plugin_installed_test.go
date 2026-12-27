package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// installedAppsOf is the answer that the framework reads before it starts an
// agent: exactly these two fields.
func installedAppsOf(t *testing.T, out []byte) map[string]any {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil || len(got) != 2 || got["apps"] == nil {
		t.Fatalf("the team's apps: %s (%v)", out, err)
	}
	return got
}

func TestAMemberListsTheAppsOfTheTeam(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	w := newOwnerActWorld(t, ctx, 2, false, func(origin string) []byte { return hookedManifest(t, origin, "1.0.0") })
	apps := func() []any {
		out := w.run(t, w.other, "plugin", "installed", "--team-id", w.teamID).must(t)
		got := installedAppsOf(t, out.stdout)
		if got["team_id"] != w.teamID {
			t.Fatalf("the apps of another team: %v", got)
		}
		return got["apps"].([]any)
	}
	if got := apps(); len(got) != 0 {
		t.Fatalf("a team without apps has %v", got)
	}
	w.run(t, w.owner, "plugin", "install", w.appOrigin).must(t)
	if got := apps(); len(got) != 1 || got[0] != "fixture" {
		t.Fatalf("the team's apps are %v", got)
	}
	w.run(t, w.owner, "plugin", "uninstall", "fixture").must(t)
	if got := apps(); len(got) != 0 {
		t.Fatalf("after the uninstall the team has %v", got)
	}
	// A failure is no empty list.
	if out := w.run(t, w.other, "plugin", "installed", "--team-id", "elsewhere:"+w.domain); out.exit == 0 || out.code == "" {
		t.Fatalf("a team that the agent is not in: exit %d %s", out.exit, out.stdout)
	}
}

func TestAPersonListsTheAppsOfTheirTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorldWith(t, ctx, false).connected(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	run := w.personRun(t, &prompts, "plugin", "installed", "--team-id", w.op.teamID)
	if run.exit != 0 {
		t.Fatalf("exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	if got := installedAppsOf(t, run.stdout); got["team_id"] != w.op.teamID || len(got["apps"].([]any)) != 0 {
		t.Fatalf("the person read %v", got)
	}
}
