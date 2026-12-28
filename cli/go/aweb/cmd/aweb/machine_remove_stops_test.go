//go:build unix

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

// An agent framework stand-in for one running agent, aweb-agent-1, whose
// process is the pid in pidFile: status says whether that process runs, and
// stop ends it, as the framework's own stop ends an agent's session. Each
// call's arguments and working directory are appended to record.
func oneAgentOats(t *testing.T, pidFile, record string) string {
	t.Helper()
	oats := filepath.Join(t.TempDir(), "oats")
	script := "#!/bin/sh\n" +
		"echo \"$(pwd -P) $*\" >> '" + record + "'\n" +
		"pid=$(cat '" + pidFile + "')\n" +
		"case \"$1\" in\n" +
		"status)\n" +
		"  running=false; kill -0 \"$pid\" 2>/dev/null && running=true\n" +
		"  printf '{\"agents\":[{\"name\":\"aweb-agent\",\"instances\":[{\"instance\":\"aweb-agent-1\",\"running\":%s}]}]}\\n' \"$running\" ;;\n" +
		"stop)\n" +
		"  [ \"$2\" = aweb-agent-1 ] || { echo \"no agent $2\" >&2; exit 3; }\n" +
		"  kill \"$pid\" ;;\n" +
		"*) exit 9 ;;\n" +
		"esac\n"
	writeFileMode(t, oats, script, 0o755)
	return oats
}

// What aweb machine remove says it stops it stops (walk 0.1.4, aweb-aeho;
// Fable's option A): once the machine is revoked, each running agent that
// aweb status lists in the directory remove runs in is stopped through the
// framework's stop, as aweb stop does, and is named. An agent running before
// remove is not running after, and status agrees. For agents elsewhere the
// words say what is true, never that they no longer run.
func TestMachineRemoveStopsTheAgentsHere(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	alice := signInHostedAs(t, ctx, w, "alice@example.test")
	adds := noKeychain(t, alice.ID, alice.Domain, &bytes.Buffer{})
	adds.Address, adds.Terminal = alice.Address, func() error { return nil }
	adds.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, adds, alice.Registry, resolver); err != nil {
		t.Fatalf("alice adds the machine: %v", err)
	}

	agent := exec.Command("sleep", "600")
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = agent.Wait(); close(ended) }()
	t.Cleanup(func() { _ = agent.Process.Kill() })
	scratch := t.TempDir()
	pidFile, record := filepath.Join(scratch, "agent.pid"), filepath.Join(scratch, "record")
	writeFileMode(t, pidFile, strconv.Itoa(agent.Process.Pid)+"\n", 0o644)
	useFramework(t, frameworktest.Write(t, oneAgentOats(t, pidFile, record)))

	org := canonicalDir(t)
	writeFileMode(t, filepath.Join(org, "aweb-org.yaml"), "organization: "+w.domain+"\n", 0o644)
	t.Chdir(org)
	if running, _, err := agentsRunningHere(ctx); err != nil || !slices.Equal(running, []string{"aweb-agent-1"}) {
		t.Fatalf("before remove, status here lists running %q (%v)", running, err)
	}

	out, err := executeMachineRemove(ctx, machineRemover{Terminal: func() error { return nil }, Confirm: func(string) (bool, error) { return true, nil }}, resolver)
	if err != nil || out.Status != "removed" || !slices.Equal(out.Stopped, []string{"aweb-agent-1"}) {
		t.Fatalf("remove: %+v, %v", out, err)
	}
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the agent's process still runs after remove said it stopped it")
	}
	if running, _, err := agentsRunningHere(ctx); err != nil || len(running) != 0 {
		t.Fatalf("after remove, status here lists running %q (%v)", running, err)
	}
	calls, err := os.ReadFile(record)
	if err != nil || !strings.Contains(string(calls), org+" stop aweb-agent-1\n") {
		t.Fatalf("the framework's stop was not asked for aweb-agent-1 in %s: %q (%v)", org, calls, err)
	}

	text := out.lines()
	for _, want := range []string{
		"This machine is removed.\n",
		"Stopped here: aweb-agent-1.\n",
		"Agents started on it in other directories may still run: to stop one, run aweb stop NAME in its organisation's directory.\n",
		"The agents started on it stay members of their teams: to remove one, run aweb retire NAME in its organisation's directory.\n",
		"So do the programs added on it: to remove one, run aweb program remove NAME there.\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("remove says\n%s\nwithout %q", text, want)
		}
	}
	if strings.Contains(text, "no longer run") {
		t.Fatalf("remove still promises a stop it does not make:\n%s", text)
	}
}
