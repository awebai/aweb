//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
// git on PATH. It writes its receipt to AWEB_ORG_TICK_RECEIPT, after its
// cleanup. The agent's harness is a stand-in `claude` that leaves a marker
// when it starts, waits and exits: the witness is the scheduler's run on the
// installed pair, not a model's work. The run counted is one that started
// after the registration and whose harness left its marker in the run's home.
//
// Run it with `go test -timeout 20m` (the case's context is twelve minutes,
// and cleanup is bounded on its own). It is witnessed only by the test's
// PASS together with a receipt whose result is "pass": without its inputs it
// skips, and a skip witnesses nothing.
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
	// The receipt is written by the first cleanup registered, so last: after
	// the service is removed, with the removal's output and the final verdict.
	receipt := map[string]any{"result": "fail"}
	witnessed := false
	t.Cleanup(func() {
		if witnessed && !t.Failed() {
			receipt["result"] = "pass"
		}
		data, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(receiptPath, append(data, '\n'), 0o600); err != nil {
			t.Error(err)
		}
	})
	bin := filepath.Join(pair, "aweb")
	receipt["pair"] = map[string]string{"aweb": bin, "aweb_sha256": fileSHA(t, bin)}

	// The organisation applies a file, committed, whose team product runs a
	// schedule on its machine build-1 every minute; everything after the
	// apply is the installed pair's.
	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	useFramework(t, newOrgClient(t).framework)
	w, selection, env := installedPairStack(t, ctx, home)
	world := scheduleIn(t, ctx, w, source)
	receipt["applied"] = map[string]string{"organization": w.domain, "definition_commit": world.commit}
	// The timer's tick fetches the framework's package from the catalog's
	// repository, whose tag is cut at a release: git fetches it from the
	// mirror of this source instead, through the environment this user's
	// systemd gives the units it starts.
	if out, err := exec.CommandContext(ctx, "systemctl", append([]string{"--user", "set-environment"}, world.mirror...)...).CombinedOutput(); err != nil {
		t.Fatalf("give the units the mirror: %v %s", err, out)
	}
	t.Cleanup(func() {
		names := make([]string, 0, len(world.mirror))
		for _, entry := range world.mirror {
			names = append(names, strings.SplitN(entry, "=", 2)[0])
		}
		unsetting, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		if out, err := exec.CommandContext(unsetting, "systemctl", append([]string{"--user", "unset-environment"}, names...)...).CombinedOutput(); err != nil {
			t.Errorf("take the mirror from the units: %v %s", err, out)
		}
	})
	receipt["package_mirror"] = world.mirror

	// The stand-in harness, on the PATH the installed aweb runs with: the
	// timer's unit records that PATH.
	// It leaves a marker when it starts, naming the directory it started in
	// and the instance home it was given, so the run read back is one whose
	// harness ran.
	harness, markers := canonicalDir(t), canonicalDir(t)
	writeFileMode(t, filepath.Join(harness, "claude"), "#!/bin/sh\nprintf '%s\\n%s\\n' \"$PWD\" \"${OATS_INSTANCE_HOME:-}\" > "+markers+"/started-$$\nprintf '> '\nsleep 20\n", 0o755)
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
		removing, stop := context.WithTimeout(context.Background(), 2*time.Minute)
		defer stop()
		cmd := exec.CommandContext(removing, bin, "wake", "service", "remove", "--json")
		cmd.Env, cmd.Dir = env, home
		out, err := cmd.CombinedOutput()
		receipt["remove"] = string(out)
		if err != nil {
			t.Errorf("remove the service: %v %s", err, out)
		}
		// The organisation's directory is still registered, so the timer stays
		// (docs/design/aweb-cli.md section 2.8.2) until the guest is discarded.
		// Its own bound, from now: the removal may have taken its full two minutes.
		reading, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		after, err := exec.CommandContext(reading, "systemctl", "--user", "show", "--no-pager", "-p", "ActiveState", "oats-schedule-tick.timer").CombinedOutput()
		observed := map[string]string{"expected": "ActiveState=active: a directory is still registered", "observed": strings.TrimSpace(string(after))}
		if err != nil {
			observed["error"] = err.Error()
			t.Errorf("read the timer after removal: %v %s", err, after)
		} else if observed["observed"] != "ActiveState=active" {
			t.Errorf("the timer after removal: %s, not ActiveState=active", after)
		}
		receipt["timer_after_remove"] = observed
	})
	// tmux, as the process that runs the installed pair finds it.
	probe := exec.CommandContext(ctx, "sh", "-c", "command -v tmux && tmux -V")
	probe.Env = env
	tmux, err := probe.CombinedOutput()
	receipt["tmux"] = strings.TrimSpace(string(tmux))
	if err != nil {
		t.Fatalf("tmux under the installed pair's PATH: %v %s", err, tmux)
	}
	registered := time.Now().UTC().Truncate(time.Second)
	receipt["registered_at"] = registered.Format(time.RFC3339)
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

	// The timer's tick runs the schedule after the registration, its harness
	// starts, and aweb schedule show reads that run back.
	type run struct {
		RunID        string `json:"runId"`
		Outcome      string `json:"outcome"`
		ScheduledFor string `json:"scheduledFor"`
		StartedAt    string `json:"startedAt"`
		Instance     string `json:"instance"`
		Home         string `json:"home"`
	}
	var shown struct {
		Result struct {
			Schedule struct {
				RunsHere   bool  `json:"runsHere"`
				LastRun    *run  `json:"lastRun"`
				RecentRuns []run `json:"recentRuns"`
			} `json:"schedule"`
		} `json:"result"`
	}
	failed := []string{"launch-failed", "failed", "unknown", "refused", "invalid", "blocked", "skipped"}
	// A run is fresh by when it started; a launch that failed may have no home.
	fresh := func(r *run) bool {
		if r == nil {
			return false
		}
		started, err := time.Parse(time.RFC3339Nano, r.StartedAt)
		return err == nil && !started.Before(registered)
	}
	// started is the marker of a harness that ran in home, or "".
	started := func(home string) string {
		if home == "" {
			return ""
		}
		entries, _ := os.ReadDir(markers)
		for _, entry := range entries {
			raw, err := os.ReadFile(filepath.Join(markers, entry.Name()))
			if err != nil {
				continue
			}
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			for _, dir := range lines {
				if dir != "" && (dir == home || strings.HasPrefix(dir, home+"/")) {
					return string(raw)
				}
			}
		}
		return ""
	}
	// show is the installed schedule show, and false while the organisation's
	// automations have no snapshot yet: the timer's first tick takes it.
	show := func() ([]byte, bool) {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, "schedule", "show", "product/nightly", "--json")
		cmd.Env, cmd.Dir = env, w.directory
		raw, err := cmd.Output()
		if err == nil {
			return raw, true
		}
		var answer struct {
			Error struct{ Code, Message string } `json:"error"`
		}
		if json.Unmarshal(raw, &answer) != nil || answer.Error.Code != "E_SCHEDULE_UNKNOWN" || !strings.Contains(answer.Error.Message, "no automations snapshot yet") {
			var stderr []byte
			if exit, ok := err.(*exec.ExitError); ok {
				stderr = exit.Stderr
			}
			t.Fatalf("installed aweb schedule show: %v %s %s", err, raw, stderr)
		}
		receipt["schedule_show"] = json.RawMessage(raw)
		return raw, false
	}
	// diagnose records, for a run that failed or never came, what the timer's
	// tick logged since the registration, whether this user's systemd gives its
	// units the mirror's settings, and what git answers in such a unit, as the
	// tick does (mirrorProbe). No other value of either environment is kept.
	failureClassOf := func(err error) string {
		if err == nil {
			return ""
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Sprintf("exit %d", exit.ExitCode())
		}
		return failureClass(err.Error())
	}
	diagnose := func() {
		bounded := func(limit time.Duration, name string, args ...string) (string, error) {
			running, done := context.WithTimeout(context.Background(), limit)
			defer done()
			cmd := exec.CommandContext(running, name, args...)
			// A child that keeps the pipes open cannot hold the case past the bound.
			cmd.WaitDelay = 5 * time.Second
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		journal, err := bounded(30*time.Second, "journalctl", "--user", "--no-pager", "-o", "cat", "-u", "oats-schedule-tick.service",
			"--since", fmt.Sprintf("@%d", registered.Unix()))
		entries, other := screenJournal(journal)
		receipt["tick_journal"] = map[string]any{"since": registered.Format(time.RFC3339), "considered": entries, "other_lines": other, "error": failureClassOf(err)}
		manager, err := bounded(30*time.Second, "systemctl", "--user", "show-environment")
		receipt["unit_environment"] = map[string]any{"mirror": mirrorPresence(manager, world.mirror), "error": failureClassOf(err)}
		// systemd stops the probe's unit, with its git children, after a
		// minute; the client's own bound comes after that.
		probe, err := bounded(90*time.Second, "systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet",
			"--property=RuntimeMaxSec=60s", "--property=TimeoutStopSec=10s", "--", "/bin/sh", "-c", mirrorProbe(world.remote, world.ref, world.mirror))
		receipt["unit_git_probe"] = map[string]any{"screened": screenProbe(probe, world.ref), "error": failureClassOf(err)}
	}
	var last []byte
	for until := time.Now().Add(4 * time.Minute); ; time.Sleep(10 * time.Second) {
		raw, ok := show()
		last = raw
		if ok {
			if err := json.Unmarshal(raw, &shown); err != nil {
				t.Fatalf("schedule show: %s, %v", raw, err)
			}
			receipt["schedule_show"] = json.RawMessage(raw)
			schedule := shown.Result.Schedule
			candidates := []*run{schedule.LastRun}
			if len(schedule.RecentRuns) > 0 {
				candidates = append(candidates, &schedule.RecentRuns[0]) // newest first
			}
			var observed *run
			for _, candidate := range candidates {
				if candidate != nil && fresh(candidate) {
					observed = candidate
					break
				}
			}
			if observed != nil {
				if slices.Contains(failed, observed.Outcome) {
					diagnose()
					t.Fatalf("the run after the registration did not launch: %+v", *observed)
				}
				if marker := started(observed.Home); marker != "" && observed.RunID != "" {
					if !schedule.RunsHere {
						t.Fatalf("the schedule ran, though it does not run here: %s", raw)
					}
					receipt["run"] = map[string]string{"run_id": observed.RunID, "scheduled_for": observed.ScheduledFor, "started_at": observed.StartedAt,
						"instance": observed.Instance, "home": observed.Home, "outcome": observed.Outcome, "harness_marker": marker}
					break
				}
			}
		}
		if time.Now().After(until) {
			diagnose()
			entries, _ := os.ReadDir(markers)
			receipt["markers"] = len(entries)
			t.Fatalf("no run of product/nightly after %s whose harness started, in four minutes: %s", registered.Format(time.RFC3339), last)
		}
	}
	witnessed = true
}
