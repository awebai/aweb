package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// `aweb machine add`, run by the installed pair in an organisation's
// directory, sets the timer under this login's real launchd, and that timer,
// ticked by nobody else, starts the agent of a schedule at its time. The Linux
// one is TestInstalledPairRunsTheOrganisationsSchedule. It runs where the
// permanent agent's journeys do, by their inputs, on a disposable Mac.
func TestInstalledPairsTimerStartsAnAgentOnAMac(t *testing.T) {
	pair, home, receiptPath := os.Getenv("AWEB_PERMANENT_JOURNEY_PAIR"), os.Getenv("AWEB_PERMANENT_JOURNEY_HOME"), os.Getenv("AWEB_PERMANENT_JOURNEY_RECEIPT")
	if pair == "" || home == "" || receiptPath == "" {
		t.Skip("runs on a disposable Mac with the installed pair")
	}
	if own, err := os.UserHomeDir(); err != nil || canonicalOrSame(own) != canonicalOrSame(home) {
		t.Fatalf("run it as the login whose home is %s, with HOME set to it (HOME is %s: %v)", home, own, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	t.Cleanup(cancel) // Last: the cleanups below run in it.
	receipt := map[string]any{"result": "fail"}
	t.Cleanup(func() {
		if !t.Failed() {
			receipt["result"] = "pass"
		}
		data, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(receiptPath, append(data, '\n'), 0o600); err != nil {
			t.Error(err)
		}
	})
	bin := filepath.Join(pair, "aweb")
	receipt["pair"] = map[string]string{"aweb": bin, "aweb_sha256": fileSHA(t, bin)}
	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	useFramework(t, newOrgClient(t).framework)
	w, selection, env := installedPairStack(t, ctx, home)
	// Its team product runs the schedule nightly on this machine every minute.
	world := scheduleIn(t, ctx, w, source, filepath.Join(pair, "framework"))
	env = append(env, world.mirror...)
	// What launchd starts fetches the framework's package from the mirror too.
	for _, entry := range world.mirror {
		name, value, _ := strings.Cut(entry, "=")
		if out, err := exec.CommandContext(ctx, "launchctl", "setenv", name, value).CombinedOutput(); err != nil {
			t.Fatalf("launchctl setenv %s: %v %s", name, err, out)
		}
		t.Cleanup(func() { _ = exec.Command("launchctl", "unsetenv", name).Run() })
	}
	markers := canonicalDir(t)
	installStandInClaude(t, home, markers)
	installed := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env, cmd.Dir = env, w.directory
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Logf("aweb %v: %v %s %s", args, err, out, stderr.Bytes())
		}
		return out, err
	}
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, person, selection.Registry, w.stack.TXTResolver()); err != nil {
		t.Fatalf("add the machine: %v", err)
	}
	t.Cleanup(func() { _, _ = installed("wake", "service", "remove", "--json") })
	registered := time.Now().UTC().Truncate(time.Second)
	receipt["registered_at"] = registered.Format(time.RFC3339)
	raw, err := installed("machine", "add", "--json")
	var added machineAddOutput
	if err != nil || json.Unmarshal(raw, &added) != nil || !added.Tick.Installed || added.Tick.Directory != w.directory || added.Tick.Machine != "product/build-1" {
		t.Fatalf("machine add in the organisation's directory: %s, %v", raw, err)
	}
	const label = "ai.oats.schedule-tick"
	plist, err := os.ReadFile(filepath.Join(home, "Library", "LaunchAgents", label+".plist"))
	if err != nil || !strings.Contains(string(plist), filepath.Join(pair, "framework", "aweb-framework")) {
		t.Fatalf("the timer does not run the installed pair's launcher: %v\n%s", err, plist)
	}
	t.Cleanup(func() { _ = exec.Command("launchctl", "remove", label).Run() })

	var last string
	for until := time.Now().Add(6 * time.Minute); ; time.Sleep(10 * time.Second) {
		var answer struct {
			Result struct {
				Schedule struct {
					LastRun *struct{ StartedAt, Outcome, Home, Error string }
				}
			}
		}
		raw, _ := installed("schedule", "show", "product/nightly", "--json")
		last = string(raw)
		if json.Unmarshal(raw, &answer) == nil && answer.Result.Schedule.LastRun != nil {
			run := answer.Result.Schedule.LastRun
			at, err := time.Parse(time.RFC3339Nano, run.StartedAt)
			if run.Outcome == "launch-failed" {
				t.Fatalf("the timer's run did not start its agent: %s", run.Error)
			}
			marked, _ := os.ReadDir(markers)
			if err == nil && !at.Before(registered) && run.Home != "" && len(marked) > 0 {
				receipt["run"] = map[string]any{"started_at": run.StartedAt, "outcome": run.Outcome, "harness_started": true, "ticked_by": "launchd " + label}
				return
			}
		}
		if time.Now().After(until) {
			listed, _ := exec.Command("launchctl", "print", "gui/"+strings.TrimSpace(userID(t))+"/"+label).CombinedOutput()
			t.Fatalf("no run by the timer in six minutes: %s\n%s", last, listed)
		}
	}
}

func userID(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("id", "-u").Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
