//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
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

func TestOrgCreateKeepsClearedHostedSelection(t *testing.T) {
	ctx := t.Context()
	w, options, published, prepared := prepareFoundingWorld(t, ctx, "")
	noHomeSelected(t)
	t.Chdir(w.directory)
	prior := signInHostedFounder(t, ctx, w)
	path, err := awconfig.PathInUserState("selected-person", "selected.json")
	if err != nil {
		t.Fatal(err)
	}
	resolver := w.stack.TXTResolver()
	published.publish(t, ctx, prepared.DNS.Value)
	options.PriorLogin = &prior
	options.Serve = func(ctx context.Context, out *orgcreate.Result) error {
		if err := serveFounding(ctx, out, w.stack.ServerURL, resolver); err != nil {
			return err
		}
		// Clear only the selection after the registry and service have finished
		// and before the founder can replace the initial login.
		return os.Rename(path, path+".cleared")
	}
	created, err := orgcreate.Create(ctx, options)
	if err != nil || created.Status != "created" || created.FounderID != prepared.FounderID || created.Service != w.stack.ServerURL {
		t.Fatalf("public founding did not complete: %+v, %v", created, err)
	}
	namespace, _, err := options.Client.GetNamespaceAt(ctx, w.pin, w.domain)
	if err != nil {
		t.Fatal(err)
	}
	record, err := awid.DecodeOrganisationRecord(namespace.OrganisationRecord)
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.VerifyOrganisationRecord(record, w.domain, w.pin, namespace.ControllerDID); err != nil {
		t.Fatal(err)
	}
	if selected, err := personlocal.Selected(); !errors.Is(err, personlocal.ErrNoSelection) {
		t.Fatalf("founding replaced the cleared selection with %+v, %v", selected, err)
	}
	previousPersonAt, previousResolver := personAt, teamServiceResolver
	personAt = func(*personSelection) { t.Fatal("automatic connect opened a person after selection was cleared") }
	teamServiceResolver = resolver
	t.Cleanup(func() { personAt, teamServiceResolver = previousPersonAt, previousResolver })
	connectFounding(ctx, &created, resolver, io.Discard)
	for _, args := range [][]string{
		{"auth", "select", prior.Address, "--auth-home", prior.Home, "--service", prior.Origin, "--registry", prior.Registry},
		{"auth", "select", "--founder-home", w.home, "--root-domain", w.domain},
	} {
		var stdout, stderr bytes.Buffer
		if exit := runCLI(args, &stdout, &stderr); exit != 0 {
			t.Fatalf("retained profile could not be selected explicitly: %d %s %s", exit, &stdout, &stderr)
		}
	}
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
	if err := json.Unmarshal(signedIn.stdout, &identity); signedIn.exit != 0 || err != nil || identity.Status != founderauth.StatusAccount ||
		identity.ID != "" || identity.Domain != "" {
		t.Fatalf("first login: %d %s %s", signedIn.exit, signedIn.stdout, signedIn.stderr)
	}
	// The sign-in made an account only: it is the one in use, with no ID.
	login := personlocal.Selection{Version: 1, Kind: "hosted",
		Registry: w.pin, Home: loginOptions.Home, Address: loginOptions.Address, Origin: loginOptions.Origin}
	selected := func(want personlocal.Selection) {
		t.Helper()
		got, err := personlocal.SignedIn()
		if err != nil || got != want {
			t.Errorf("selected %+v, want %+v, error %v", got, want, err)
		}
	}
	checkStatus := func(want personlocal.Selection, key string) {
		t.Helper()
		status := run("auth", "status")
		state := "registered"
		if want.ID == "" {
			state = founderauth.StatusAccount
		}
		var who founderauth.IdentityResult
		if err := json.Unmarshal(status.stdout, &who); status.exit != 0 || err != nil || who.Status != state ||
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

	// The sign-in in words ends at the next step (the first-run analysis,
	// J5): the retained session signs in again, and says the person has no
	// ID yet and how they get one.
	var words, wordsErr bytes.Buffer
	text := newRootCommand(&words, &wordsErr)
	text.SetIn(strings.NewReader(""))
	text.SetArgs(append([]string{"auth", "login"}, loginFlags...))
	if err := text.ExecuteContext(ctx); err != nil {
		t.Fatalf("sign-in in words: %v %s", err, wordsErr.String())
	}
	if want := "Signed in as " + loginOptions.Address + ".\nYou have no ID yet: it comes with your first organization. To make one, in a new, empty directory, run this with a short name such as acme in place of NAME:\n\n  aweb org create NAME\n\nIf you were invited to one instead, run the command your invitation gives.\n"; words.String() != want {
		t.Fatalf("sign-in in words says %q, want %q", words.String(), want)
	}
	keepsTheStandard(t, words.String())
	selected(login)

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
		hostedWho.Status != founderauth.StatusAccount || hostedWho.ID != "" || hostedWho.Key != "" {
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
