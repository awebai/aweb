package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
)

type readState struct {
	State   string `json:"state"`
	Read    bool   `json:"state_read"`
	Machine *struct {
		ID string `json:"id"`
	} `json:"machine"`
}

// TestTheTeamSeesWhatAnAgentOnThisComputerDoes: the framework really starts
// and stops an agent, and the real service gives a member of its team what
// this computer says of it. Each change also writes a file that the computer
// looks at: a framework that no longer does makes the states a minute late.
func TestTheTeamSeesWhatAnAgentOnThisComputerDoes(t *testing.T) {
	hook, err := filepath.Abs("../../../../../framework/oats-package/capabilities/oats-core/bin/claude-turn.mjs")
	if err != nil {
		t.Fatal(err)
	}
	f := newFrameworkActs(t)
	ctx, w := f.ctx, f.w
	home := filepath.Join(w.directory, "agents", "reviewer", "instances", "rev-1")
	var reported []wake.AgentStatesStatus
	loop := &agentStateLoop{
		home: machineHomePath, resolver: w.stack.TXTResolver(), now: time.Now, logf: t.Logf,
		homes:  func() []string { return []string{home} },
		report: func(states []wake.AgentStatesStatus) { reported = states },
		watch:  agentWatch{framework: f.framework, now: time.Now, logf: t.Logf},
		allows: func(context.Context, string, []string) reportsAllowed {
			return reportsAllowed{agents: true, automations: true}
		},
	}
	framework := func(args ...string) {
		t.Helper()
		if out, errOut, exit, err := captureFramework(ctx, f.framework, w.directory, nil, args...); err != nil || exit != 0 {
			t.Fatalf("%v: exit %d %v %s %s", args, exit, err, out, errOut)
		}
	}
	if f.tmux == "" {
		t.Skip("needs a real tmux (" + machineActTmuxEnv + ")")
	}

	f.is("start", f.start("rev-1", "reviewer", "claude"), awid.MachineActStarted, "")
	seat := filepath.Join(home, standinghome.SeatDirName)
	record, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(seat, standinghome.IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	client, _, err := newTeamClient(ctx, resolvedHome(t, seat), "")
	if err != nil {
		t.Fatal(err)
	}
	reads := func(what, state string, read bool) {
		t.Helper()
		// The service takes no two reports within 5 seconds, by its own clock.
		time.Sleep(agentStatesApart)
		loop.round(ctx)
		var listed struct {
			Agents []struct {
				DID  string    `json:"did_key"`
				Live readState `json:"live"`
			} `json:"agents"`
		}
		if err := client.Get(ctx, "/v1/agents", &listed); err != nil {
			t.Fatal(err)
		}
		for _, agent := range listed.Agents {
			if agent.DID == record.DID {
				if agent.Live.State != state || agent.Live.Read != read || agent.Live.Machine == nil || agent.Live.Machine.ID != f.a.machineID {
					t.Fatalf("%s: the team reads %+v, want %s, read %v; the service: %+v", what, agent.Live, state, read, reported)
				}
				return
			}
		}
		t.Fatalf("%s: the team does not list the agent: %+v", what, listed)
	}
	// touches is that act writes a file that the computer looks at.
	touches := func(what string, act func()) {
		t.Helper()
		rows := loop.watch.rows()
		if len(rows) != 1 || rows[0].Home != home {
			t.Fatalf("the framework lists %+v, want the agent in %s", rows, home)
		}
		before := stateFiles(rows)
		act()
		for path, stamp := range stateFiles(rows) {
			if before[path] != stamp {
				return
			}
		}
		t.Errorf("%s writes no file that is looked at", what)
	}

	// The organisation's directory is in Git, which takes none of the seat's
	// keys, though everything is added.
	for _, args := range [][]string{{"add", "-A"}, {"diff", "--cached", "--name-only"}} {
		out, err := exec.Command("git", append([]string{"-C", w.directory}, args...)...).CombinedOutput()
		if err != nil || strings.Contains(string(out), "instances/") || strings.Contains(string(out), ".key") {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if _, err := os.Lstat(filepath.Join(seat, "signing.key")); err != nil {
		t.Fatalf("the seat's key: %v", err)
	}

	// The stand-in says nothing of itself: it runs, and is not called idle.
	reads("started", "unknown", false)

	// A harness that says nothing of itself has its turns recorded by hooks.
	for _, turn := range [][2]string{{"turn-start", "working"}, {"turn-end", "idle"}} {
		touches("the hook's "+turn[0], func() {
			run := exec.Command("node", hook, turn[0], home)
			run.Stdin = strings.NewReader("{}")
			if out, err := run.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v %s", turn[0], err, out)
			}
		})
		reads("the hook's "+turn[0], turn[1], true)
	}

	// What Claude Code says of itself, in the file that it keeps.
	sockets, err := filepath.Glob(filepath.Join(os.Getenv("TMUX_TMPDIR"), "*", "*"))
	if err != nil || len(sockets) != 1 {
		t.Fatalf("the test's tmux servers: %v %v", sockets, err)
	}
	panes, err := exec.Command(filepath.Join(f.tmux, "tmux"), "-S", sockets[0], "list-panes", "-a", "-F", "#{pane_pid}").Output()
	if err != nil {
		t.Fatal(err)
	}
	user, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	claude := func(status string) func() {
		return func() {
			said, _ := json.Marshal(map[string]any{"kind": "interactive", "status": status, "waitingFor": "permission prompt", "statusUpdatedAt": time.Now().UnixMilli()})
			for _, pid := range strings.Fields(string(panes)) {
				path := filepath.Join(user, ".claude", claudeSessions, pid+".json")
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				writeFileMode(t, path, string(said), 0o600)
			}
		}
	}
	for status, state := range map[string]string{"busy": "working", "idle": "idle", "waiting": "needs-you"} {
		touches("Claude's "+status, claude(status))
		reads("Claude's "+status, state, true)
	}
	claude("idle")()
	reads("Claude is idle", "idle", true)

	touches("a claim that somebody is needed", func() {
		framework("instance", "waiting", "set", "--producer", "test", "--reason", "question", "--home", home, "--json")
	})
	reads("a claim", "needs-you", true)
	touches("the claim's end", func() {
		framework("instance", "waiting", "clear", "--producer", "test", "--home", home, "--json")
	})
	reads("the claim's end", "idle", true)

	touches("a stop", func() { f.is("stop", f.stopAgent("rev-1"), awid.MachineActStopped, "") })
	reads("stopped", "stopped", true)

	// A start whose harness is not there fails.
	program := filepath.Join(f.harness, "claude")
	if err := os.Rename(program, program+".away"); err != nil {
		t.Fatal(err)
	}
	touches("a start that fails", func() {
		if _, _, exit, err := captureFramework(ctx, f.framework, w.directory, nil, "start", "rev-1", "--json"); err != nil || exit == 0 {
			t.Fatalf("a start with no harness: exit %d %v", exit, err)
		}
	})
	reads("a start that failed", "failed", true)
	if err := os.Rename(program+".away", program); err != nil {
		t.Fatal(err)
	}
	touches("a start", func() { framework("start", "rev-1", "--json") })
	if len(reported) != 1 || reported[0].Service != w.stack.ServerURL || reported[0].LastError != "" {
		t.Fatalf("its status is %+v", reported)
	}
	reads("started again", "unknown", false)
}

// TestTheTeamSeesTheRunsOfItsAutomations: the framework really runs two
// automations of the applied file, one that starts its agent and one that
// answers to somebody else, and the real service gives them to a member of the
// team as this computer says them.
func TestTheTeamSeesTheRunsOfItsAutomations(t *testing.T) {
	f := newFrameworkActs(t)
	if f.tmux == "" {
		t.Skip("needs a real tmux (" + machineActTmuxEnv + ")")
	}
	ctx, w := f.ctx, f.w
	framework := func(args ...string) []byte {
		t.Helper()
		out, errOut, _, err := captureFramework(ctx, f.framework, w.directory, nil, args...)
		if err != nil {
			t.Fatalf("%v: %v %s %s", args, err, out, errOut)
		}
		return out
	}
	// At their own computer the person is signed in, and so its timer starts
	// their agents.
	if err := personlocal.Select(f.selection); err != nil {
		t.Fatal(err)
	}
	framework("automations", "refresh", "--json")
	var ran struct {
		Result struct {
			Run struct{ Home, Outcome string }
		}
	}
	if out := framework("schedule", "run", "product/nightly", "--json"); json.Unmarshal(out, &ran) != nil || ran.Result.Run.Home == "" {
		t.Fatalf("run nightly: %s", out)
	}
	framework("schedule", "run", "product/weekly", "--json")

	loop := &agentStateLoop{
		home: machineHomePath, resolver: w.stack.TXTResolver(), now: time.Now, logf: t.Logf,
		homes: func() []string { return []string{ran.Result.Run.Home} },
		watch: agentWatch{framework: f.framework, now: time.Now, logf: t.Logf},
		allows: func(context.Context, string, []string) reportsAllowed {
			return reportsAllowed{agents: true, automations: true}
		},
	}
	client, _, err := newTeamClient(ctx, resolvedHome(t, filepath.Join(ran.Result.Run.Home, standinghome.SeatDirName)), "")
	if err != nil {
		t.Fatal(err)
	}
	type run struct {
		Result  string `json:"result"`
		Failure string `json:"failure"`
		Agent   *struct {
			Alias string `json:"alias"`
		} `json:"agent"`
	}
	reads := func() map[string]run {
		t.Helper()
		var listed struct {
			Automations []struct {
				Name            string `json:"name"`
				On              bool   `json:"on"`
				Soul            string `json:"soul"`
				SoulDescription string `json:"soul_description"`
				LastRun         *run   `json:"last_run"`
			} `json:"automations"`
		}
		if err := client.Get(ctx, "/v1/automations", &listed); err != nil {
			t.Fatal(err)
		}
		found := map[string]run{}
		for _, one := range listed.Automations {
			if !one.On || one.Soul != "reviewer" || one.SoulDescription != "Reviews." {
				t.Fatalf("the team reads %+v", one)
			}
			if one.LastRun != nil {
				found[one.Name] = *one.LastRun
			}
		}
		return found
	}
	var found map[string]run
	for range 6 {
		// The service takes no two reports within 5 seconds, by its own clock.
		time.Sleep(agentStatesApart)
		loop.round(ctx)
		if found = reads(); len(found) == 2 {
			break
		}
	}
	if nightly := found["nightly"]; nightly.Result != "running" || nightly.Agent == nil || nightly.Agent.Alias != filepath.Base(ran.Result.Run.Home) {
		t.Fatalf("nightly reads %+v of %+v", nightly, found)
	}
	if weekly := found["weekly"]; weekly.Result != "failed" || weekly.Failure != "wrong_owner" || weekly.Agent != nil {
		t.Fatalf("weekly reads %+v of %+v", weekly, found)
	}

	// Its agent is stopped: so is its run.
	framework("stop", filepath.Base(ran.Result.Run.Home), "--json")
	time.Sleep(agentStatesApart)
	loop.round(ctx)
	if nightly := reads()["nightly"]; nightly.Result != "stopped" || nightly.Agent == nil {
		t.Fatalf("after its agent's stop nightly reads %+v", nightly)
	}
}
