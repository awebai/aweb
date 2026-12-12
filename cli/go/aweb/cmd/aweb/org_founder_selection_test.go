//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestOrgCreateSelectsOwnDomainFounderAfterHostedLogin(t *testing.T) {
	t.Run("first_use", func(t *testing.T) {
		checkFounderSelection(t, false)
	})
	t.Run("service_setup_failed", func(t *testing.T) {
		checkFounderSelection(t, true)
	})
}

func checkFounderSelection(t *testing.T, serviceFails bool) {
	t.Helper()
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

	runContext := func(commandCtx context.Context, input string, args ...string) commandRun {
		t.Helper()
		var stdout, stderr bytes.Buffer
		root := newRootCommand(&stdout, &stderr)
		root.SetIn(strings.NewReader(input))
		root.SetArgs(append(args, "--json"))
		err := root.ExecuteContext(commandCtx)
		exit := 0
		if err != nil {
			exit = reportCommandError(root, root.OutOrStdout().(*trackedWriter), err, true)
		}
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
	}
	run := func(args ...string) commandRun { return runContext(ctx, "", args...) }
	loginOptions := hostedFounderLoginOptions(t, w)
	loginFlags := []string{loginOptions.Address, "--service", loginOptions.Origin, "--auth-home", loginOptions.Home, "--registry", loginOptions.Registry}
	signedIn := runContext(ctx, "68195342\n", append([]string{"auth", "login"}, loginFlags...)...)
	var identity founderauth.IdentityResult
	if err := json.Unmarshal(signedIn.stdout, &identity); signedIn.exit != 0 || err != nil || identity.Status != "registered" ||
		identity.ID == prepared.FounderID || identity.Domain == w.domain {
		t.Fatalf("first login: %d %s %s", signedIn.exit, signedIn.stdout, signedIn.stderr)
	}
	login := personlocal.Selection{Version: 1, Kind: "hosted", ID: identity.ID, Domain: identity.Domain,
		Registry: w.pin, Home: loginOptions.Home, Address: loginOptions.Address, Origin: loginOptions.Origin}
	selected := func(want personlocal.Selection) {
		t.Helper()
		got, err := personlocal.Selected()
		if err != nil || got != want {
			t.Errorf("selected %+v, want %+v, error %v", got, want, err)
		}
	}
	checkStatus := func(want personlocal.Selection, key string) {
		t.Helper()
		status := run("auth", "status")
		var who founderauth.IdentityResult
		if err := json.Unmarshal(status.stdout, &who); status.exit != 0 || err != nil || who.Status != "registered" ||
			who.ID != want.ID || who.Domain != want.Domain || who.Key != key || who.Registry != want.Registry {
			t.Errorf("auth status: %d %s %s", status.exit, status.stdout, status.stderr)
		}
	}
	createArgs := []string{"org", "create", "--root-domain", w.domain, "acme", "--home", w.home}
	create := func(extra ...string) (orgcreate.Result, commandRun) {
		t.Helper()
		output := run(append(append([]string{}, createArgs...), extra...)...)
		var result orgcreate.Result
		if err := json.Unmarshal(output.stdout, &result); err != nil {
			t.Fatalf("org create output: %v: %s %s", err, output.stdout, output.stderr)
		}
		return result, output
	}
	selected(login)
	checkStatus(login, identity.Key)

	pending, output := create()
	if output.exit != 0 || pending.Status != "pending" || pending.Code != "dns_pending" {
		t.Fatalf("create before DNS: %d %+v %s", output.exit, pending, output.stderr)
	}
	selected(login)
	published.publish(t, ctx, prepared.DNS.Value)

	interrupted, stop := context.WithCancel(ctx)
	stop()
	if output := runContext(interrupted, "", createArgs...); output.exit == 0 {
		t.Fatalf("cancelled create completed: %s %s", output.stdout, output.stderr)
	}
	selected(login)

	if serviceFails {
		failed, output := create("--service", "https://localhost:1/api")
		if output.exit == 0 || failed.Status != "failed" || !strings.Contains(failed.Message, "is made, but its team") {
			t.Fatalf("late service failure: %d %+v %s", output.exit, failed, output.stderr)
		}
		selected(login)
		replay, output := create()
		if output.exit != 0 || replay.Status != "created" || replay.FounderID != prepared.FounderID ||
			replay.Selection == nil || replay.Selection.Status != "retained_other" || replay.Selection.ID != login.ID {
			t.Fatalf("recovered original: %d %+v %s", output.exit, replay, output.stderr)
		}
		checkStatus(login, identity.Key)
		return
	}

	created, output := create("--service", w.stack.ServerURL)
	if output.exit != 0 || created.Status != "created" || created.FounderID != prepared.FounderID ||
		created.Service != w.stack.ServerURL || !created.Connected {
		t.Fatalf("create: %d %+v %s", output.exit, created, output.stderr)
	}
	t.Logf("own-domain creation succeeded for %s, first login was %s", created.FounderID, login.ID)
	founder := personlocal.Selection{Version: 1, Kind: "founder", ID: created.FounderID, Domain: w.domain, Registry: w.pin, Home: w.home}
	selected(founder)
	checkStatus(founder, created.FounderKey)

	t.Run("agent_context", func(t *testing.T) {
		t.Setenv("OATS_INSTANCE_HOME", canonicalDir(t))
		if output := run(createArgs...); output.exit == 0 || !strings.Contains(string(output.stdout), "OATS_INSTANCE_HOME") {
			t.Fatalf("org create in an agent runtime: %d %s %s", output.exit, output.stdout, output.stderr)
		}
		if output := run("id", "team", "create", "--name", "crew"); output.exit == 0 || !strings.Contains(string(output.stdout), "OATS_INSTANCE_HOME") {
			t.Fatalf("team create took the selected founder in an agent runtime: %d %s %s", output.exit, output.stdout, output.stderr)
		}
		requireNoFile(t, standinghome.TeamKeyPath(w.home, w.domain, "crew"))
	})

	team := run("id", "team", "create", "--name", "crew")
	var answer idTeamCreateOutput
	if err := json.Unmarshal(team.stdout, &answer); team.exit != 0 || err != nil || answer.Status != "created" ||
		answer.TeamID != awid.BuildTeamID(w.domain, "crew") || answer.TeamKeyPath != standinghome.TeamKeyPath(w.home, w.domain, "crew") {
		t.Fatalf("first authorized team create: %d %s %s", team.exit, team.stdout, team.stderr)
	}

	hostedStatus := run(append([]string{"auth", "status"}, loginFlags...)...)
	var hostedWho founderauth.IdentityResult
	if err := json.Unmarshal(hostedStatus.stdout, &hostedWho); hostedStatus.exit != 0 || err != nil ||
		hostedWho.Status != "registered" || hostedWho.ID != login.ID || hostedWho.Key != identity.Key {
		t.Fatalf("explicit hosted status: %d %s %s", hostedStatus.exit, hostedStatus.stdout, hostedStatus.stderr)
	}
	selected(founder)

	switchBack := run(append([]string{"auth", "select"}, loginFlags...)...)
	if switchBack.exit != 0 {
		t.Fatalf("explicit switch back: %d %s %s", switchBack.exit, switchBack.stdout, switchBack.stderr)
	}
	selected(login)
	checkStatus(login, identity.Key)

	replay, output := create()
	if output.exit != 0 || replay.Status != "created" || replay.FounderID != founder.ID ||
		replay.Selection == nil || replay.Selection.Status != "retained_other" || replay.Selection.ID != login.ID {
		t.Fatalf("completed replay: %d %+v %s", output.exit, replay, output.stderr)
	}
	selected(login)
	if _, err := os.Stat(filepath.Join(login.Home, "login.json")); err != nil {
		t.Fatal(err)
	}
}
