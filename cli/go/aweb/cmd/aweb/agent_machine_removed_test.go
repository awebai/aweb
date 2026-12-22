//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

// removedMachineOats is an agent framework stand-in whose status lists, as
// running, the instances given, each with its seat binding's issuer as the
// framework's status --json gives it (capabilityMeta aweb.messaging), and
// whose stop prints the framework's own closing line, or, for "broken",
// fails as the framework does.
func removedMachineOats(t *testing.T, instances []map[string]any) string {
	t.Helper()
	status, err := json.Marshal(map[string]any{"agents": []any{map[string]any{"name": "aweb-agent", "instances": instances}}})
	if err != nil {
		t.Fatal(err)
	}
	answer := filepath.Join(t.TempDir(), "status.json")
	writeFileMode(t, answer, string(status)+"\n", 0o644)
	oats := filepath.Join(t.TempDir(), "oats")
	writeFileMode(t, oats, "#!/bin/sh\n"+
		"case \"$1\" in\n"+
		"status) cat '"+answer+"' ;;\n"+
		"stop)\n"+
		"  [ \"$2\" = broken ] && { echo 'cannot stop broken: its session is busy' >&2; exit 4; }\n"+
		"  echo \"  $2: stopped\"\n"+
		"  echo 'stopped; home, work, transcript and launch configuration retained — start it again with `aweb start`' ;;\n"+
		"*) exit 9 ;;\n"+
		"esac\n", 0o755)
	return oats
}

func seatInstance(name, kind string, issuer map[string]any) map[string]any {
	instance := map[string]any{"agent": "aweb-agent", "instance": name, "kind": kind, "running": true}
	if issuer != nil {
		instance["capabilityMeta"] = map[string]any{"aweb.messaging": map[string]any{"v": 1, "binding": map[string]any{"issuer": issuer}}}
	}
	return instance
}

// After aweb machine remove, the agents started on that machine in another
// directory are refused by their team, and cannot start again: their ID is a
// child of the revoked machine. Status says so for each, once the registry
// confirms the machine's revocation; start refuses before the framework runs;
// stop says it in place of "start it again" (aweb-aehv (b); Protocol
// 326e09d1). An agent whose issuer is not revoked, and a permanent agent,
// whose ID is the team's, get no line; a registry that cannot answer gets the
// weaker fact. In JSON mode the lines go to stderr.
func TestAgentsOfARemovedMachineAreToldSo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	prior := agentMachineResolver
	agentMachineResolver = resolver
	t.Cleanup(func() { agentMachineResolver = prior })
	alice := signInHostedAs(t, ctx, w, "alice@example.test")
	adds := noKeychain(t, alice.ID, alice.Domain, &bytes.Buffer{})
	adds.Address, adds.Terminal = alice.Address, func() error { return nil }
	adds.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, adds, alice.Registry, resolver); err != nil {
		t.Fatalf("alice adds the machine: %v", err)
	}
	machineHome, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	machine, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(machineHome, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	issuer := func(id, registry string) map[string]any {
		return map[string]any{"identity_home": machineHome, "id": id, "domain": alice.Domain, "registry_url": registry}
	}
	useFramework(t, frameworktest.Write(t, removedMachineOats(t, []map[string]any{
		seatInstance("agent-1", "persistent", issuer(machine.StableID, machine.RegistryURL)),
		seatInstance("broken", "persistent", issuer(machine.StableID, machine.RegistryURL)),
		seatInstance("perm-1", "permanent", nil),
		seatInstance("kept-1", "persistent", issuer(alice.ID, machine.RegistryURL)),
		seatInstance("lost-1", "persistent", issuer(machine.StableID, "http://127.0.0.1:9")),
	})))
	org := canonicalDir(t)
	writeFileMode(t, filepath.Join(org, "aweb-org.yaml"), "organization: "+w.domain+"\n", 0o644)
	t.Chdir(org)

	statusSays := func(asJSON bool) (string, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		if _, handled, err := beforeFrameworkVerb(ctx, "status", nil, asJSON, &out, &errOut); handled || err != nil {
			t.Fatalf("status is handed over after its lines: handled %v, %v", handled, err)
		}
		return out.String(), errOut.String()
	}
	if out, errOut := statusSays(false); out != "" || errOut != "" {
		t.Fatalf("while the machine is added, status adds nothing: %q %q", out, errOut)
	}

	t.Chdir(t.TempDir())
	if out, err := executeMachineRemove(ctx, machineRemover{Terminal: func() error { return nil }, Confirm: func(string) (bool, error) { return true, nil }}, resolver); err != nil || out.Status != "removed" {
		t.Fatalf("remove: %+v, %v", out, err)
	}
	t.Chdir(org)

	agent1 := "agent-1 was started on a machine that has since been removed. Its team refuses it and it cannot start again: retire it with `aweb retire agent-1`, then spawn a new one.\n"
	lost1 := "lost-1 was started on a machine that is not added here now; if that machine was removed, lost-1 cannot start again.\n"
	out, errOut := statusSays(false)
	if !strings.Contains(out, agent1) || !strings.Contains(out, lost1) || errOut != "" {
		t.Fatalf("status after remove says\n%s\n(stderr %q)", out, errOut)
	}
	for _, quiet := range []string{"perm-1", "kept-1"} {
		if strings.Contains(out, quiet) {
			t.Fatalf("status names %s, whose machine was not removed:\n%s", quiet, out)
		}
	}
	if out, errOut := statusSays(true); out != "" || !strings.Contains(errOut, agent1) {
		t.Fatalf("in JSON mode stdout stays the framework's: %q, stderr %q", out, errOut)
	}

	var discard bytes.Buffer
	_, _, err = beforeFrameworkVerb(ctx, "start", []string{"agent-1"}, false, &discard, &discard)
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "agent_machine_removed" ||
		refused.message != "agent-1 cannot start: its machine was removed. Retire it with `aweb retire agent-1`, then spawn a new one." {
		t.Fatalf("start of agent-1: %v", err)
	}
	for _, name := range []string{"perm-1", "kept-1", "lost-1"} {
		if _, handled, err := beforeFrameworkVerb(ctx, "start", []string{name}, false, &discard, &discard); handled || err != nil {
			t.Fatalf("start of %s is the framework's: handled %v, %v", name, handled, err)
		}
	}

	var stopOut, stopErr bytes.Buffer
	exit, handled, err := beforeFrameworkVerb(ctx, "stop", []string{"agent-1"}, false, &stopOut, &stopErr)
	if !handled || err != nil || exit != 0 ||
		stopOut.String() != "  agent-1: stopped\nagent-1 is stopped. Its machine was removed, so it cannot start again: retire it with `aweb retire agent-1`.\n" {
		t.Fatalf("stop of agent-1: exit %d, handled %v, %v:\n%s", exit, handled, err, stopOut.String())
	}
	stopOut.Reset()
	exit, handled, err = beforeFrameworkVerb(ctx, "stop", []string{"broken"}, false, &stopOut, &stopErr)
	if !handled || err != nil || exit != 4 || strings.Contains(stopOut.String(), "is stopped") ||
		!strings.Contains(stopErr.String(), "cannot stop broken: its session is busy") {
		t.Fatalf("a failed stop of broken: exit %d, handled %v, %v: %q %q", exit, handled, err, stopOut.String(), stopErr.String())
	}
	if _, handled, err := beforeFrameworkVerb(ctx, "stop", []string{"perm-1"}, false, &discard, &discard); handled || err != nil {
		t.Fatalf("stop of perm-1 is the framework's: handled %v, %v", handled, err)
	}
}
