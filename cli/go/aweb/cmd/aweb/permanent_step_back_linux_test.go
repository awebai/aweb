//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// A permanent agent made and run by this version, on a computer that goes back
// to an older published one and then forward again. The change notes promise:
// an earlier version does not start it, nothing is lost, and it starts again
// after the update.
//
// It runs where TestInstalledPairRunsAPermanentAgent does, by the same inputs,
// in a run of its own, and with the older pair installed at
// AWEB_PERMANENT_JOURNEY_OLDER. The two are beside each other, and each step
// installs its own background service, as an update does.
func TestInstalledPairKeepsAPermanentAgentOverAStepBack(t *testing.T) {
	pair := os.Getenv("AWEB_PERMANENT_JOURNEY_PAIR")
	older := os.Getenv("AWEB_PERMANENT_JOURNEY_OLDER")
	home := os.Getenv("AWEB_PERMANENT_JOURNEY_HOME")
	receiptPath := os.Getenv("AWEB_PERMANENT_JOURNEY_RECEIPT")
	if pair == "" || older == "" || home == "" || receiptPath == "" {
		t.Skip("runs on a disposable systemd machine with this pair and an older one")
	}
	if own, err := os.UserHomeDir(); err != nil || canonicalOrSame(own) != canonicalOrSame(home) {
		t.Fatalf("run it as the login whose home is %s, with HOME set to it (HOME is %s: %v)", home, own, err)
	}
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	t.Cleanup(cancel) // Not deferred: the clean-up below uses it.
	receipt, steps := map[string]any{"result": "fail"}, []string{}
	t.Cleanup(func() {
		if !t.Failed() {
			receipt["result"] = "pass"
		}
		receipt["steps"] = steps
		data, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(receiptPath, append(data, '\n'), 0o600); err != nil {
			t.Error(err)
		}
	})
	step := func(name string) { steps = append(steps, name); t.Log(name) }

	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	useFramework(t, newOrgClient(t).framework)
	w, selection, env := installedPairStack(t, ctx, home)
	t.Chdir(w.directory)
	remote, _, mirror, _ := frameworkMirror(t, ctx, source, filepath.Join(pair, "framework"))
	env = append(env, "GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=url.file://"+mirror+".insteadOf", "GIT_CONFIG_VALUE_0="+remote,
		"GIT_CONFIG_KEY_1=protocol.file.allow", "GIT_CONFIG_VALUE_1=always")
	markers := canonicalDir(t)
	standIn := installStandInClaude(t, home, markers)
	writeFileMode(t, filepath.Join(markers, "stays"), "", 0o600)
	run := func(t *testing.T, bin, dir string, args ...string) awebRun {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env, cmd.Dir = env, dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
			t.Fatalf("%s %v: %v", bin, args, err)
		}
		return awebRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: cmd.ProcessState.ExitCode()}
	}
	must := func(what string, ran awebRun, into any) {
		t.Helper()
		if ran.exit != 0 {
			t.Fatalf("%s: exit %d\n%s%s", what, ran.exit, ran.stdout, ran.stderr)
		}
		if into != nil {
			if err := json.Unmarshal(ran.stdout, into); err != nil {
				t.Fatalf("%s: %v in %s", what, err, ran.stdout)
			}
		}
	}
	newer, before := filepath.Join(pair, "aweb"), filepath.Join(older, "aweb")
	receipt["newer"], receipt["older"] = strings.TrimSpace(string(run(t, newer, home, "version").stdout)), strings.TrimSpace(string(run(t, before, home, "version").stdout))
	installed := func(t *testing.T, args ...string) awebRun { return run(t, newer, w.directory, args...) }

	// This version: the agent is declared, applied, started, and has written
	// a note. Its mail comes.
	const soul = "oats.framework/aweb-agent"
	d := declarePermanentAgent(t, ctx, w, soul, installed)
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, person, selection.Registry, w.stack.TXTResolver()); err != nil {
		t.Fatalf("add the machine: %v", err)
	}
	service := func(bin string) {
		must("install the service of "+bin, run(t, bin, home, "wake", "service", "install", "--json"), nil)
	}
	service(newer)
	t.Cleanup(func() {
		if out := run(t, newer, home, "wake", "service", "remove", "--json"); out.exit != 0 {
			t.Errorf("remove the wake service: %s%s", out.stdout, out.stderr)
		}
	})
	must("start the agent", installed(t, "--identity-home", d.home.Root, "spawn", soul, "--team", d.team, "--permanent", d.name, "--json"), nil)
	t.Cleanup(func() {
		if out := installed(t, "retire", d.name, "--json"); out.exit != 0 {
			t.Errorf("retire %s: %s%s", d.name, out.stdout, out.stderr)
		}
	})
	place := filepath.Join(w.directory, "agents", "aweb-agent", "instances", d.name)
	grantHome := func() string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(place, "instance.json"))
		if err != nil {
			t.Fatal(err)
		}
		var record struct {
			CapabilityMeta map[string]struct {
				GrantHome string `json:"grant_home"`
				Binding   struct {
					DID string `json:"did_aw"`
				}
			}
		}
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatal(err)
		}
		meta := record.CapabilityMeta["aweb.messaging"]
		if meta.GrantHome == "" || meta.Binding.DID != d.identity.StableID {
			t.Fatalf("the run isn't the agent's: %+v", meta)
		}
		return meta.GrantHome
	}
	received := func(sent sendAnswer, body string) {
		t.Helper()
		var inbox awid.InboxResponse
		must("the agent reads its mail", installed(t, "--identity-home", grantHome(), "--team", d.teamID, "mail", "inbox", "--show-all", "--json"), &inbox)
		at := slices.IndexFunc(inbox.Messages, func(m awid.InboxMessage) bool { return m.MessageID == sent.MessageID })
		if at < 0 || inbox.Messages[at].VerificationStatus != awid.Verified || inbox.Messages[at].Body != body {
			t.Fatalf("mail %s didn't reach the agent: %+v", sent.MessageID, inbox)
		}
	}
	const first, second = "Written before the step back", "Written while the older version was there"
	one := d.send(t, first, "")
	received(one, first)
	note := filepath.Join(place, "notes-of-its-own.md")
	writeFileMode(t, note, "Oats arrive on Tuesday.\n", 0o600)
	must("stop the agent", installed(t, "stop", d.name, "--json"), nil)
	step("made, started, its mail read, stopped, by this version")

	// What the notes ask for before a step back: no automation of a permanent
	// agent in the file, committed and applied.
	file := filepath.Join(w.directory, "aweb-org.yaml")
	definition, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	without, _, found := strings.Cut(string(definition), "    automations:\n")
	if !found {
		t.Fatalf("the file has no automations to take out:\n%s", definition)
	}
	writeFileMode(t, file, without, 0o644)
	if out, err := exec.CommandContext(ctx, "git", "-C", w.directory, "-c", "user.name=journey", "-c", "user.email=journey@example.test", "commit", "-qm", "before going back", "--", "aweb-org.yaml").CombinedOutput(); err != nil {
		t.Fatalf("commit: %v %s", err, out)
	}
	if applied, err := (foundedOrg{w}).apply(t, w.home); err != nil {
		t.Fatalf("apply: %q, %v", applied, err)
	}
	step("the file made ready, as the notes say")

	// The older version: it doesn't start the agent, and takes nothing away.
	olderSince := time.Now().Format("2006-01-02 15:04:05")
	service(before)
	refused := run(t, before, w.directory, "start", d.name)
	receipt["older_start"] = map[string]any{"exit": refused.exit, "said": string(refused.stdout) + string(refused.stderr)}
	t.Logf("the older version's start: exit %d\n%s%s", refused.exit, refused.stdout, refused.stderr)
	if refused.exit == 0 {
		t.Errorf("the older version started the agent, which the notes say it does not")
		must("stop it there", run(t, before, w.directory, "stop", d.name, "--json"), nil)
	}
	// What the older service says of what the newer one left.
	log := exec.CommandContext(ctx, "journalctl", "--user", "--no-pager", "-o", "cat", "-u", "ai.aweb.standing-wake.service", "--since", olderSince)
	log.Env = env
	said, err := log.CombinedOutput()
	receipt["older_service_log"] = string(said)
	t.Logf("the older version's service: %v\n%s", err, said)
	kept := func(when string) {
		t.Helper()
		if held, err := os.ReadFile(note); err != nil || string(held) != "Oats arrive on Tuesday.\n" {
			t.Fatalf("the agent's note %s: %q, %v", when, held, err)
		}
	}
	kept("after the older version")
	two := d.send(t, second, one.ConversationID)
	step("the older version answered a start, and the home stayed")

	// Forward again: the same agent, in its home, with its mail.
	service(newer)
	must("start it after the update", installed(t, "start", d.name, "--json"), nil)
	kept("after the update")
	received(two, second)
	received(one, first)
	step("after the update: the same agent, its note and all its mail")

	// Who goes back without doing what the notes ask: the file still keeps the
	// agent on, and the newer version's timer is left, since the older one's
	// installer doesn't renew it. The agent falls over, and that timer looks.
	writeFileMode(t, file, string(definition), 0o644)
	for _, args := range [][]string{{"commit", "-qm", "always on again", "--", "aweb-org.yaml"}, {"remote", "add", "origin", "https://github.com/acme/org.git"}} {
		if out, err := exec.CommandContext(ctx, "git", append([]string{"-C", w.directory, "-c", "user.name=journey", "-c", "user.email=journey@example.test"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if applied, err := (foundedOrg{w}).apply(t, w.home); err != nil {
		t.Fatalf("apply: %q, %v", applied, err)
	}
	writeFileMode(t, filepath.Join(w.directory, "aweb-local.yaml"), "organization: github.com/acme/org\nmachine: "+d.team+"/build-1\n", 0o644)
	timer := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "node", append([]string{filepath.Join(pair, "framework", frameworkbundle.LauncherName)}, args...)...)
		cmd.Env, cmd.Dir = env, w.directory
		out, err := cmd.CombinedOutput()
		return fmt.Sprintf("%s(%v)", out, err)
	}
	t.Logf("read the automations: %s", timer("automations", "refresh", "--json"))
	if out, err := exec.CommandContext(ctx, "pkill", "-KILL", "-f", standIn).CombinedOutput(); err != nil {
		t.Fatalf("kill the agent's program: %v %s", err, out)
	}
	runs := func() bool { return exec.CommandContext(ctx, "pgrep", "-f", standIn).Run() == nil }
	for runs() {
		if ctx.Err() != nil {
			t.Fatal("the killed program still runs")
		}
		time.Sleep(50 * time.Millisecond)
	}
	service(before)
	left := timer("schedule", "run", d.team+"/desk", "--json")
	receipt["newer_timer_beside_older_service"] = map[string]any{"said": left, "agent_runs": runs()}
	t.Logf("the timer that was left: %s, the agent runs: %v", left, runs())
	if runs() {
		t.Error("the timer that was left started the agent beside the older version, which the notes don't say")
	}
	kept("after the timer that was left")
	three := d.send(t, "Written beside the older version", one.ConversationID)
	service(newer)
	must("start it after the second update", installed(t, "start", d.name, "--json"), nil)
	received(three, "Written beside the older version")
	step("back again with the file as it was: what the timer that was left did, and the agent whole after the update")
}
