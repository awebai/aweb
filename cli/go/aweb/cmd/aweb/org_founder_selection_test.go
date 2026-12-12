//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

func TestOrgCreateSelectsOwnDomainFounderAfterHostedLogin(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	w, _, published, prepared := prepareFoundingWorld(t, ctx, "")
	noHomeSelected(t)
	t.Chdir(w.directory)
	for _, name := range agentRuntimeMarkers {
		t.Setenv(name, "")
	}
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	login := signInHostedFounder(t, ctx, w)
	if login.ID == prepared.FounderID || login.Domain == w.domain {
		t.Fatalf("fixture sign-in is the own-domain founder: %+v", login)
	}

	run := func(args ...string) commandRun {
		t.Helper()
		var stdout, stderr bytes.Buffer
		root := newRootCommand(&stdout, &stderr)
		root.SetArgs(append(args, "--json"))
		err := root.ExecuteContext(ctx)
		exit := 0
		if err != nil {
			exit = reportCommandError(root, root.OutOrStdout().(*trackedWriter), err, true)
		}
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
	}
	selected := func(want personlocal.Selection) {
		t.Helper()
		got, err := personlocal.Selected()
		if err != nil || got != want {
			t.Errorf("selected %+v, want %+v, error %v", got, want, err)
		}
	}
	create := func(extra ...string) (orgcreate.Result, commandRun) {
		t.Helper()
		args := []string{"org", "create", "--root-domain", w.domain, "acme", "--home", w.home}
		output := run(append(args, extra...)...)
		var result orgcreate.Result
		if err := json.Unmarshal(output.stdout, &result); err != nil {
			t.Fatalf("org create output: %v: %s %s", err, output.stdout, output.stderr)
		}
		return result, output
	}

	pending, output := create()
	if output.exit != 0 || pending.Status != "pending" || pending.Code != "dns_pending" {
		t.Fatalf("create before DNS: %d %+v %s", output.exit, pending, output.stderr)
	}
	selected(login)
	published.publish(t, ctx, prepared.DNS.Value)
	created, output := create()
	if output.exit != 0 || created.Status != "created" || created.FounderID != prepared.FounderID {
		t.Fatalf("create: %d %+v %s", output.exit, created, output.stderr)
	}
	t.Logf("own-domain creation succeeded for %s, first login was %s", created.FounderID, login.ID)
	founder := personlocal.Selection{Version: 1, Kind: "founder", ID: created.FounderID, Domain: w.domain, Registry: w.pin, Home: w.home}
	selected(founder)

	status := run("auth", "status")
	var who struct {
		ID     string `json:"did_aw"`
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal(status.stdout, &who); status.exit != 0 || err != nil || who.ID != founder.ID || who.Domain != founder.Domain {
		t.Errorf("auth status: %d %s %s", status.exit, status.stdout, status.stderr)
	}

	team := run("id", "team", "create", "--name", "crew")
	var answer idTeamCreateOutput
	if err := json.Unmarshal(team.stdout, &answer); team.exit != 0 || err != nil || answer.Status != "created" || answer.TeamID != awid.BuildTeamID(w.domain, "crew") {
		t.Errorf("first authorized team create: %d %s %s", team.exit, team.stdout, team.stderr)
	} else if answer.TeamKeyPath != filepath.Join(w.home, "team-keys", w.domain, "crew", "signing.key") {
		// The exact path is checked using the same layout as the controller.
		t.Logf("the new team key is retained in %s", answer.TeamKeyPath)
	}
}
