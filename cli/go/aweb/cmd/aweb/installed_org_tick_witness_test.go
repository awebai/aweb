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
)

// The organisation-automation witness (aweb-adyk.24): on a disposable Linux
// machine with the installed pair, an organisation applies an aweb-org.yaml
// whose team declares a schedule that runs on this machine; `aweb machine
// add`, run by the installed aweb in the organisation's directory, installs
// the timer under the real systemd user manager; the timer's tick runs the
// schedule; and `aweb schedule show` reads the run back.
//
// It runs only as the ordinary login whose home is AWEB_ORG_TICK_HOME, with
// passwordless sudo for the stack's CA and the resolver route
// (installedPairStack), the pair installed at AWEB_ORG_TICK_PAIR, and tmux and
// git on PATH. It writes its receipt to AWEB_ORG_TICK_RECEIPT. The agent's
// harness is a stand-in `claude` that waits and exits: the witness is the
// scheduler's run on the installed pair, not a model's work.
func TestInstalledPairRunsTheOrganisationsSchedule(t *testing.T) {
	pair := os.Getenv("AWEB_ORG_TICK_PAIR")
	home := os.Getenv("AWEB_ORG_TICK_HOME")
	receiptPath := os.Getenv("AWEB_ORG_TICK_RECEIPT")
	if pair == "" || home == "" || receiptPath == "" {
		t.Skip("runs on a disposable systemd machine with the installed pair")
	}
	// The machine's identity is made in this process and read by the installed
	// aweb: both are the login's.
	if own, err := os.UserHomeDir(); err != nil || canonicalOrSame(own) != canonicalOrSame(home) {
		t.Fatalf("run it as the login whose home is %s, with HOME set to it (HOME is %s: %v)", home, own, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	receipt := map[string]any{}
	defer func() {
		data, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(receiptPath, append(data, '\n'), 0o600); err != nil {
			t.Error(err)
		}
	}()
	bin := filepath.Join(pair, "aweb")
	receipt["pair"] = map[string]string{"aweb": bin, "aweb_sha256": fileSHA(t, bin)}

	// The organisation's file is read by the repository's framework in this
	// process (as org apply's own tests do); everything after the apply is
	// the installed pair's.
	useFramework(t, newOrgClient(t).framework)
	w, selection, env := installedPairStack(t, ctx, home)
	o := foundedOrg{w}
	t.Chdir(w.directory)
	git := func(dir string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "git", append([]string{"-C", dir, "-c", "user.name=witness", "-c", "user.email=witness@example.test"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	// The soul the team offers, from a repository on this machine.
	souls := canonicalDir(t)
	writeFileMode(t, filepath.Join(souls, "souls", "reviewer", "soul.yaml"), "schemaVersion: 2\nname: reviewer\ndescription: Reviews.\nwork: directory\nlaunch:\n  harness: claude\n", 0o644)
	writeFileMode(t, filepath.Join(souls, "souls", "reviewer", "AGENTS.md"), "# reviewer\n", 0o644)
	git(souls, "init", "-q")
	git(souls, "add", "-A")
	git(souls, "commit", "-q", "-m", "reviewer")

	// The organisation applies a file, committed, whose team product runs a
	// schedule on its machine build-1 every minute.
	o.createTeam(t, "product")
	definition := "organization: " + w.domain + "\nrepositories: [" + souls + "]\nteams:\n  admin: {}\n  main: {}\n" +
		"  product: { souls: [reviewer], machines: { build-1: {} }, automations: { nightly: { soul: reviewer, owner: founder, runs: build-1, schedule: \"* * * * *\" } } }\n"
	writeFileMode(t, filepath.Join(w.directory, "aweb-org.yaml"), definition, 0o644)
	git(w.directory, "init", "-q")
	git(w.directory, "remote", "add", "origin", "https://github.com/acme/org.git")
	git(w.directory, "add", "aweb-org.yaml")
	git(w.directory, "commit", "-q", "-m", "the organisation")
	applied, err := o.apply(t, "")
	if err != nil {
		t.Fatalf("apply: %q, %v", applied, err)
	}
	commit := git(w.directory, "rev-parse", "HEAD")
	if got := o.published(t)["definition_commit"]; got != commit {
		t.Fatalf("applied from %v, not the commit %s", got, commit)
	}
	receipt["applied"] = map[string]string{"organization": w.domain, "definition_commit": commit}
	writeFileMode(t, filepath.Join(w.directory, "aweb-local.yaml"), "organization: github.com/acme/org\nmachine: product/build-1\n", 0o644)

	// The stand-in harness, on the PATH the installed aweb runs with: the
	// timer's unit records that PATH.
	harness := canonicalDir(t)
	writeFileMode(t, filepath.Join(harness, "claude"), "#!/bin/sh\nprintf '> '\nsleep 20\n", 0o755)
	for i, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			env[i] = "PATH=" + harness + ":" + strings.TrimPrefix(entry, "PATH=")
		}
	}
	installed := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env, cmd.Dir = env, w.directory
		out, err := cmd.Output()
		if err != nil {
			var stderr []byte
			if exit, ok := err.(*exec.ExitError); ok {
				stderr = exit.Stderr
			}
			t.Fatalf("installed aweb %v: %v %s %s", args, err, out, stderr)
		}
		return out
	}

	// The machine added: its identity here, then the installed aweb's add in
	// the organisation's directory, which installs the wake service and the
	// timer under this user's systemd.
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, person, selection.Registry, w.stack.TXTResolver()); err != nil {
		t.Fatalf("add the machine: %v", err)
	}
	t.Cleanup(func() {
		cmd := exec.Command(bin, "wake", "service", "remove", "--json")
		cmd.Env, cmd.Dir = env, home
		out, err := cmd.CombinedOutput()
		receipt["remove"] = string(out)
		if err != nil {
			t.Errorf("remove the service and the timer: %v %s", err, out)
		}
	})
	var added machineAddOutput
	raw := installed("machine", "add", "--json")
	receipt["machine_add"] = json.RawMessage(raw)
	if err := json.Unmarshal(raw, &added); err != nil || added.Status != "already_added" || !added.Tick.Installed ||
		added.Tick.Directory != w.directory || added.Tick.Machine != "product/build-1" {
		t.Fatalf("machine add in the organisation's directory: %s, %v", raw, err)
	}
	timer, err := exec.CommandContext(ctx, "systemctl", "--user", "show", "--no-pager", "-p", "Id,LoadState,ActiveState", "oats-schedule-tick.timer").Output()
	if err != nil || !strings.Contains(string(timer), "ActiveState=active") {
		t.Fatalf("the timer under systemd: %v %s", err, timer)
	}
	service, err := os.ReadFile(filepath.Join(home, ".config", "systemd", "user", "oats-schedule-tick.service"))
	if err != nil || !strings.Contains(string(service), filepath.Join(pair, "framework", "aweb-framework")) {
		t.Fatalf("the timer's unit does not run the installed pair's launcher: %v\n%s", err, service)
	}
	receipt["timer"], receipt["unit"] = string(timer), string(service)

	// The timer's tick runs the schedule; aweb schedule show reads the run.
	type shown struct {
		Result struct {
			Schedule struct {
				RunsHere   bool             `json:"runsHere"`
				LastRun    map[string]any   `json:"lastRun"`
				RecentRuns []map[string]any `json:"recentRuns"`
			} `json:"schedule"`
		} `json:"result"`
	}
	ran := []string{"launched", "active", "ended", "stopped"}
	var last shown
	for until := time.Now().Add(4 * time.Minute); ; time.Sleep(10 * time.Second) {
		raw := installed("schedule", "show", "product/nightly", "--json")
		if err := json.Unmarshal(raw, &last); err != nil {
			t.Fatalf("schedule show: %s, %v", raw, err)
		}
		receipt["schedule_show"] = json.RawMessage(raw)
		runs := last.Result.Schedule.RecentRuns
		if len(runs) > 0 {
			outcome, _ := runs[len(runs)-1]["outcome"].(string)
			if !slices.Contains(ran, outcome) {
				t.Fatalf("the schedule ran and did not launch: %s", raw)
			}
			break
		}
		if time.Now().After(until) {
			journal, _ := exec.CommandContext(ctx, "journalctl", "--user", "--no-pager", "-o", "cat", "-u", "oats-schedule-tick.service").CombinedOutput()
			receipt["tick_journal"] = string(journal)
			t.Fatalf("no run of product/nightly in four minutes: %s", raw)
		}
	}
	if !last.Result.Schedule.RunsHere {
		t.Fatalf("the schedule ran, though it does not run here: %+v", last.Result.Schedule)
	}
	receipt["result"] = "pass"
}
