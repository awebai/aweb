package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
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
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home := world.connected(t, ctx, "seat")
	world.connected(t, ctx, "peer")

	out, err := executeWorkspaceStatus(ctx, resolvedHome(t, home), "", 50)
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
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home := world.connected(t, ctx, "seat")
	world.connected(t, ctx, "peer")
	world.connected(t, ctx, "other")

	out, err := executeWorkspaceStatus(ctx, resolvedHome(t, home), "", 1)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !out.TeamHasMore || len(out.Team) > 1 || out.TeamLimit != 1 {
		t.Fatalf("status with --limit 1: roster %+v, has_more %v, limit %d", out.Team, out.TeamHasMore, out.TeamLimit)
	}
}

// The two entry points its consumers use, through the built binary: Hermes
// reads a nonempty selected_team from --json, and Pi checks the plain
// command's exit. A home with no service binding exits nonzero.
func TestWorkspaceStatusThroughTheBinary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	home := world.connected(t, ctx, "seat")
	world.connected(t, ctx, "peer")
	bin := buildAweb(t, ctx)
	dir := canonicalDir(t)

	run := runAweb(t, ctx, bin, dir, world.stack.ServerURL, nil, "--identity-home", home, "workspace", "status", "--json")
	if run.exit != 0 {
		t.Fatalf("status --json exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
	var answer struct {
		SelectedTeam string `json:"selected_team"`
		Team         []struct {
			Alias  string `json:"alias"`
			Status string `json:"status"`
		} `json:"team"`
		TeamHasMore bool           `json:"team_has_more"`
		Workspace   map[string]any `json:"workspace"`
	}
	if err := json.Unmarshal(run.stdout, &answer); err != nil {
		t.Fatalf("decode %q: %v", run.stdout, err)
	}
	if answer.SelectedTeam != world.teamID || len(answer.Team) != 1 || answer.Team[0].Alias != "peer" || answer.Workspace["alias"] != "seat" {
		t.Fatalf("status --json %+v", answer)
	}

	plain := runAweb(t, ctx, bin, dir, world.stack.ServerURL, nil, "--identity-home", home, "workspace", "status")
	if plain.exit != 0 || !strings.Contains(string(plain.stdout), "## Team") || !strings.Contains(string(plain.stdout), "peer") {
		t.Fatalf("plain status exit %d\nstdout: %s\nstderr: %s", plain.exit, plain.stdout, plain.stderr)
	}

	unbound, _ := world.seat(t, ctx, "unbound")
	refused := runAweb(t, ctx, bin, dir, world.stack.ServerURL, nil, "--identity-home", unbound, "workspace", "status")
	if refused.exit == 0 {
		t.Fatalf("status of a home with no binding exited 0\nstdout: %s", refused.stdout)
	}
}

// The roster is read for the team whose binding LoadService checked, not for
// whatever teams.yaml names after it: a home whose active team changes once
// the binding is read still reports, and signs for, the checked team.
func TestWorkspaceStatusReadsTheCheckedTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home := world.connected(t, ctx, "seat")
	world.connected(t, ctx, "peer")

	afterBindingRead = func() {
		state, err := awconfig.LoadTeamStateFromIdentityHome(home)
		if err != nil {
			t.Fatalf("read teams: %v", err)
		}
		state.Memberships = append(state.Memberships, awconfig.TeamMembership{TeamID: "other:example.com", Alias: "seat", CertPath: "team-certs/other.pem"})
		state.ActiveTeam = "other:example.com"
		if err := awconfig.SaveTeamStateToIdentityHome(home, state); err != nil {
			t.Fatalf("switch the active team: %v", err)
		}
	}
	t.Cleanup(func() { afterBindingRead = nil })

	out, err := executeWorkspaceStatus(ctx, resolvedHome(t, home), "", 50)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if out.SelectedTeam != world.teamID || len(out.Team) != 1 || out.Team[0].Alias != "peer" {
		t.Fatalf("status %+v, want the checked team %s", out, world.teamID)
	}
}

// The certificate at the membership's path must be the checked team's: a
// certificate for another team there is refused, so another team's roster is
// never shown as the selected team's.
func TestWorkspaceStatusRefusesAnotherTeamsCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home := world.connected(t, ctx, "seat")
	certPath, err := awconfig.TeamCertificatePathFromIdentityHome(home, world.teamID)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := awid.LoadTeamCertificate(certPath)
	if err != nil {
		t.Fatal(err)
	}
	other, err := awid.SignTeamCertificate(world.teamKey, awid.TeamCertificateFields{
		Team: awid.BuildTeamID(world.domain, "other"), MemberDIDKey: cert.MemberDIDKey, Alias: "seat", IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveTeamCertificate(certPath, other); err != nil {
		t.Fatal(err)
	}

	_, err = executeWorkspaceStatus(ctx, resolvedHome(t, home), "", 50)
	if err == nil || !strings.Contains(err.Error(), "for team") {
		t.Fatalf("status: %v, want the certificate's team to refuse it", err)
	}
}

// The plain roster is written through aw's terminal filter: a control
// sequence in a service-provided field is escaped, never sent to the
// terminal, and --json keeps the field as the service gave it.
func TestWorkspaceStatusEscapesTerminalControls(t *testing.T) {
	hostile := "peer\x1b]0;owned\a"
	out := workspaceStatusOutput{SelectedTeam: "backend:example.com", Workspace: aweb.WorkspaceInfo{Alias: "seat", Status: "active"},
		Team: []aweb.WorkspaceInfo{{Alias: hostile, Status: "active"}}, TeamLimit: 50}

	var plain bytes.Buffer
	cmd := &cobra.Command{}
	cmd.Flags().Bool("json", false, "")
	cmd.SetOut(&plain)
	if err := printOutput(cmd, out, formatWorkspaceStatus); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(plain.String(), "\x1b\a") || !strings.Contains(plain.String(), "peer") {
		t.Fatalf("plain status wrote %q", plain.String())
	}

	var encoded bytes.Buffer
	cmd.SetOut(&encoded)
	if err := cmd.Flags().Set("json", "true"); err != nil {
		t.Fatal(err)
	}
	if err := printOutput(cmd, out, formatWorkspaceStatus); err != nil {
		t.Fatal(err)
	}
	var decoded workspaceStatusOutput
	if err := json.Unmarshal(encoded.Bytes(), &decoded); err != nil || decoded.Team[0].Alias != hostile {
		t.Fatalf("--json roster %+v (%v), want the alias as given", decoded.Team, err)
	}
}

// Each field of a workspace is one line, in your own part and in the team's.
func TestWorkspaceStatusPrintsEachFieldAsOneLine(t *testing.T) {
	for field, set := range map[string]func(w *aweb.WorkspaceInfo, value string){
		"role":     func(w *aweb.WorkspaceInfo, value string) { w.Role = &value },
		"status":   func(w *aweb.WorkspaceInfo, value string) { w.Status = value },
		"hostname": func(w *aweb.WorkspaceInfo, value string) { w.Hostname = &value },
		"path":     func(w *aweb.WorkspaceInfo, value string) { w.WorkspacePath = &value },
		"repo":     func(w *aweb.WorkspaceInfo, value string) { w.Repo = &value },
		"branch":   func(w *aweb.WorkspaceInfo, value string) { w.Branch = &value },
	} {
		// The other fields of a line are there too, so each form of it is read.
		workspace := func(value string) aweb.WorkspaceInfo {
			role, host, path, repo, branch := "developer", "laptop", "/srv/acme", "acme.com/app", "dev"
			w := aweb.WorkspaceInfo{Alias: "ann", Status: "active", Role: &role, Hostname: &host, WorkspacePath: &path, Repo: &repo, Branch: &branch}
			set(&w, value)
			return w
		}
		alone := func(value string) aweb.WorkspaceInfo {
			w := aweb.WorkspaceInfo{Alias: "ann", Status: "active"}
			set(&w, value)
			return w
		}
		for part, out := range map[string]func(value string) workspaceStatusOutput{
			"self": func(value string) workspaceStatusOutput { return workspaceStatusOutput{Workspace: workspace(value)} },
			"team": func(value string) workspaceStatusOutput {
				return workspaceStatusOutput{Team: []aweb.WorkspaceInfo{workspace(value)}}
			},
			"team, alone": func(value string) workspaceStatusOutput {
				return workspaceStatusOutput{Team: []aweb.WorkspaceInfo{alone(value)}}
			},
		} {
			if field == "path" && part != "self" {
				continue // Only the home's own is printed.
			}
			t.Run(field+", "+part, func(t *testing.T) {
				printsOneLine(t, func(value string) string { return termtext.Body(formatWorkspaceStatus(out(value))) })
			})
		}
	}
}

// The time a workspace was last seen is one line too when it is shown as the
// service gave it, as it is when it is not a time.
func TestWorkspaceStatusPrintsTheLastSeenAsOneLine(t *testing.T) {
	printsOneLine(t, func(value string) string {
		return termtext.Body(formatWorkspaceStatus(workspaceStatusOutput{Team: []aweb.WorkspaceInfo{{Alias: "ann", Status: "offline", LastSeen: &value}}}))
	})
}

// --limit is the bound status reports, so a bound the service would not
// apply is refused before any request.
func TestWorkspaceStatusRefusesANonpositiveLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newServiceTeam(t, ctx)
	home := world.connected(t, ctx, "seat")
	for _, limit := range []int{0, -1} {
		if _, err := executeWorkspaceStatus(ctx, resolvedHome(t, home), "", limit); err == nil || !strings.Contains(err.Error(), "--limit") {
			t.Fatalf("status with --limit %d: %v, want it refused", limit, err)
		}
	}
}
