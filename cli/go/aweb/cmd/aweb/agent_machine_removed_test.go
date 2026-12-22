//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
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

// What status, start and stop tell people to run works: once the machine is
// removed, retiring an agent started on it ends its membership (Protocol
// 326e09d1, point 3). The agent is a real seat, started and retired by the
// aweb.messaging capability against a real stack.
func TestRetireAfterMachineRemoveEndsTheMembership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	founder := newFoundedWorld(t, ctx)
	resolver := founder.stack.TXTResolver()
	selection, _ := selectedFounder(t, founder)
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, person, selection.Registry, resolver); err != nil {
		t.Fatal(err)
	}
	team := awid.BuildTeamID(founder.domain, orgcreate.MainTeam)
	authority := founderTeamAuthority(founder.home, resolver)
	if _, err := registerTeamWithService(ctx, team, founder.stack.ServerURL, resolver, authority); err != nil {
		t.Fatal(err)
	}
	if _, err := setTeamServer(ctx, orgcreate.MainTeam, founder.domain, founder.stack.ServerURL, resolver, authority); err != nil {
		t.Fatal(err)
	}
	holderCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); newTeamKeyHolder(resolver, t.Logf).run(holderCtx) }()
	defer func() { stop(); <-done }()

	started := founderSeatStart(t, ctx, founder, team, nil)("on-removed", "false")
	if !started.Result.OK || started.Receipt.Steps["connect"].State != "done" {
		t.Fatalf("the agent's start: %+v", started)
	}
	certificate := admittedCertificate(t, started)
	// The seat's settings as its start had them: the kernel hands retire the
	// settings it recorded, and reading them again needs an added machine.
	settings := nodeAnswer(t, ctx, founder, `
const [pair, team] = process.argv.slice(1);
const { enterFrameworkPair } = await import("file://" + pair + "/lib/framework-pair.mjs");
const { seatSettings } = await import("file://" + pair + "/lib/seat-settings.mjs");
enterFrameworkPair();
console.log(JSON.stringify(seatSettings({ slots: { messaging: "aweb.messaging" }, defaultTeam: { team } }).settings));
`, team)

	pkg, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if out, err := executeMachineRemove(ctx, machineRemover{Terminal: func() error { return nil }, Confirm: func(string) (bool, error) { return true, nil }}, resolver); err != nil || out.Status != "removed" {
		t.Fatalf("remove: %+v, %v", out, err)
	}
	t.Chdir(pkg) // the capability's modules are found from the package

	module, err := filepath.Abs("../../../../../framework/oats-package/capabilities/aweb-messaging/lib/seat-retire.mjs")
	if err != nil {
		t.Fatal(err)
	}
	var retired founderRetired
	if err := json.Unmarshal(nodeAnswer(t, ctx, founder, `
const [pair, module, settings, home, receipt] = process.argv.slice(1);
const { enterFrameworkPair } = await import("file://" + pair + "/lib/framework-pair.mjs");
const { retireSeat } = await import(module);
enterFrameworkPair();
console.log(JSON.stringify(retireSeat({ OATS_SETTINGS: settings, OATS_INSTANCE_HOME: home, OATS_META: receipt })));
`, "file://"+module, string(settings), started.Home, string(started.Raw)), &retired); err != nil {
		t.Fatal(err)
	}
	if !retired.Meta.Retired {
		t.Fatalf("retire after the machine was removed: %+v", retired)
	}
	registry, err := registrysel.Client(resolver, founder.stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	status, err := registry.GetTeamCertificateStatus(ctx, founder.stack.RegistryURL, founder.domain, orgcreate.MainTeam, certificate)
	if err != nil || status.Status != "revoked" {
		t.Fatalf("the membership after retire: %+v, %v", status, err)
	}
}

// admittedCertificate is the team certificate the seat start's admit step
// recorded, read from the result file its receipt pins.
func admittedCertificate(t *testing.T, start firstFounderStart) string {
	t.Helper()
	var receipt struct {
		Steps struct {
			Admit struct {
				Result struct{ Path string }
			}
		}
	}
	if err := json.Unmarshal(start.Raw, &receipt); err != nil || receipt.Steps.Admit.Result.Path == "" {
		t.Fatalf("the receipt pins no admit result: %v", err)
	}
	raw, err := os.ReadFile(receipt.Steps.Admit.Result.Path)
	var result struct {
		Admission struct {
			CertificateID string `json:"certificate_id"`
		}
	}
	if err != nil || json.Unmarshal(raw, &result) != nil || result.Admission.CertificateID == "" {
		t.Fatalf("admit result %s: %v", raw, err)
	}
	return result.Admission.CertificateID
}

// nodeAnswer runs script as founderSeatStart runs its own, with the
// framework pair's directory first among its arguments, and returns what it
// printed.
func nodeAnswer(t *testing.T, ctx context.Context, founder foundedWorld, script string, args ...string) []byte {
	t.Helper()
	framework := filepath.Join(fixtureFrameworkPair(t), "framework")
	node := exec.CommandContext(ctx, "node", append([]string{"--input-type=module", "-e", script, framework}, args...)...)
	node.Dir = founder.directory
	node.Env = append(os.Environ(), clientZoneEnv+"="+founder.stack.zoneAddress())
	node.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var stderr bytes.Buffer
	node.Stderr = &stderr
	raw, err := node.Output()
	if err != nil {
		t.Fatalf("node: %v\n%s\n%s", err, raw, stderr.String())
	}
	return raw
}
