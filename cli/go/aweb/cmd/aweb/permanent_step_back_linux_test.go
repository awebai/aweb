//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A computer where a permanent agent of this version has run goes back to an
// older published version, which the change notes say not to do: the older one
// can't take over the background service. This version installed again, the
// same agent starts, with its note and all its mail.
//
// It runs where TestInstalledPairRunsAPermanentAgent does, by the same inputs,
// in a run of its own, and with the older pair installed at
// AWEB_PERMANENT_JOURNEY_OLDER. The two are beside each other, and each step
// installs its own background service, as an update does.
func TestInstalledPairComesBackAfterARefusedStepBack(t *testing.T) {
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
	installStandInClaude(t, home, markers)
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

	// The older version refuses to put its own service in place, although the
	// agent is stopped, and what a person tries next takes nothing away.
	refused := run(t, before, home, "wake", "service", "install", "--json")
	said := string(refused.stdout) + string(refused.stderr)
	receipt["older_install"] = map[string]any{"exit": refused.exit, "said": said}
	t.Logf("the older version's service: exit %d\n%s", refused.exit, said)
	if refused.exit == 0 {
		t.Fatal("the older version took over the service, which the notes say it can't")
	}
	start := run(t, before, w.directory, "start", d.name)
	receipt["older_start"] = map[string]any{"exit": start.exit, "said": string(start.stdout) + string(start.stderr)}
	t.Logf("the older version's start: exit %d\n%s%s", start.exit, start.stdout, start.stderr)
	if start.exit == 0 {
		must("stop it there", run(t, before, w.directory, "stop", d.name, "--json"), nil)
	}
	kept := func(when string) {
		t.Helper()
		if held, err := os.ReadFile(note); err != nil || string(held) != "Oats arrive on Tuesday.\n" {
			t.Fatalf("the agent's note %s: %q, %v", when, held, err)
		}
	}
	kept("after the older version")
	two := d.send(t, second, one.ConversationID)
	step("the older version was refused the service, and the home stayed")

	// Forward again: the same agent, in its home, with its mail.
	service(newer)
	must("start it after the update", installed(t, "start", d.name, "--json"), nil)
	kept("after the update")
	received(two, second)
	received(one, first)
	step("after the update: the same agent, its note and all its mail")
	// It hears by itself what was written meanwhile, and what comes now.
	const third = "Written after the update"
	d.send(t, third, one.ConversationID)
	for until := time.Now().Add(time.Minute); ; time.Sleep(200 * time.Millisecond) {
		heard, _ := os.ReadFile(filepath.Join(markers, "heard-claude"))
		if strings.Contains(string(heard), second) && strings.Contains(string(heard), third) {
			break
		}
		if time.Now().After(until) {
			deaf, _ := os.ReadFile(filepath.Join(markers, "deaf-claude"))
			t.Fatalf("the agent didn't hear its mail in a minute: %s\n%s", heard, deaf)
		}
	}
	step("after the update: it hears its mail by itself")
}
