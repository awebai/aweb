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
	"regexp"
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
// fails as the framework does. A stop with a flag prints only its arguments.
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
		"  [ $# -gt 2 ] && { echo \"$*\"; exit 0; }\n"+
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
	// A restart is refused as a start is, before anything is stopped.
	for _, verb := range []string{"start", "restart"} {
		_, _, err = beforeFrameworkVerb(ctx, verb, []string{"agent-1"}, false, &discard, &discard)
		var refused *refusal
		if !errors.As(err, &refused) || refused.code != "agent_machine_removed" ||
			refused.message != "agent-1 cannot start: its machine was removed. Retire it with `aweb retire agent-1`, then spawn a new one." {
			t.Fatalf("%s of agent-1: %v", verb, err)
		}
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
	// Its flags reach the framework: a plan stops nothing, and --no-recursive
	// leaves the agents that it started.
	for _, flag := range []string{"--plan", "--no-recursive"} {
		stopOut.Reset()
		exit, handled, err = beforeFrameworkVerb(ctx, "stop", []string{"agent-1", flag}, false, &stopOut, &stopErr)
		if !handled || err != nil || exit != 0 || stopOut.String() != "stop agent-1 "+flag+"\n" {
			t.Fatalf("stop of agent-1 with %s: exit %d, handled %v, %v: %q", flag, exit, handled, err, stopOut.String())
		}
	}
	if _, handled, err := beforeFrameworkVerb(ctx, "stop", []string{"perm-1"}, false, &discard, &discard); handled || err != nil {
		t.Fatalf("stop of perm-1 is the framework's: handled %v, %v", handled, err)
	}
}

// connectedFounderAgent starts an agent called name in the main team of a
// founder on their own machine, connected to a service that runs with env:
// the founder is a member of the team, and their key holder answers.
func connectedFounderAgent(t *testing.T, ctx context.Context, name string, env ...string) (foundedWorld, string, firstFounderStart, time.Time) {
	t.Helper()
	founder := newFoundedWorld(t, ctx, env...)
	resolver := founder.stack.TXTResolver()
	previousTeam, previousIdentity := teamServiceResolver, identityPinResolver
	teamServiceResolver, identityPinResolver = resolver, resolver
	t.Cleanup(func() { teamServiceResolver, identityPinResolver = previousTeam, previousIdentity })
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
	// The founder is a live member of the team, as aweb org create leaves
	// them: the teammate who releases a removed machine's agent's workspace.
	if _, err := executePersonConnect(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), founder.stack.ServerURL, team, resolver); err != nil {
		t.Fatalf("the founder connects to %s: %v", team, err)
	}
	holderCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); newTeamKeyHolder(resolver, t.Logf).run(holderCtx) }()
	t.Cleanup(func() { stop(); <-done })

	started := founderSeatStart(t, ctx, founder, team, nil)(name, "false", routeKeyHolder)
	connected := time.Now()
	if !started.Result.OK || started.Receipt.Steps["connect"].State != "done" {
		t.Fatalf("the agent's start: %+v", started)
	}
	return founder, team, started, connected
}

// What status, start and stop tell people to run works: once the machine is
// removed, retiring an agent started on it ends its membership (Protocol
// 326e09d1, point 3). The agent is a real seat, started and retired by the
// aweb.messaging capability against a real stack.
func TestRetireAfterMachineRemoveEndsTheMembership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	const presenceTTL = 40 * time.Second
	// Member standing off, as the hosted service runs today: the team refuses
	// the removed machine's seat as revoked (walk 0.1.5).
	founder, team, started, connected := connectedFounderAgent(t, ctx, "on-removed", "AWEB_PRESENCE_TTL_SECONDS=40", "AWEB_MEMBER_STANDING=false", shortEvidenceSetting)
	resolver := founder.stack.TXTResolver()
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
	// With member standing off, the service checks a seat's chain on a
	// status cached for shortEvidence: until then the seat's own delete still
	// passes. Past it, the team refuses the seat as revoked.
	time.Sleep(shortEvidence + 2*time.Second)

	module, err := filepath.Abs("../../../../../framework/oats-package/capabilities/aweb-messaging/lib/seat-retire.mjs")
	if err != nil {
		t.Fatal(err)
	}
	retire := func() founderRetired {
		t.Helper()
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
		return retired
	}
	teamRegistry, err := registrysel.DomainRegistry(ctx, resolver, founder.domain, "")
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registrysel.Client(resolver, teamRegistry)
	if err != nil {
		t.Fatal(err)
	}
	membership := func() string {
		t.Helper()
		status, err := registry.GetTeamCertificateStatus(ctx, teamRegistry, founder.domain, orgcreate.MainTeam, certificate)
		if err != nil {
			t.Fatal(err)
		}
		return status.Status
	}

	// Within the presence TTL of its last activity: the membership ends, and
	// retire says when the workspace can be released; it is not retired yet.
	early := retire()
	if early.Meta.Retired || membership() != "revoked" ||
		!regexp.MustCompile(`on-removed's membership has ended\. Its machine was removed, so its workspace can be released after \d\d:\d\d\. Run aweb retire on-removed again then\.`).MatchString(early.Warning) {
		t.Fatalf("retire within the TTL: %+v (membership %s)", early, membership())
	}
	time.Sleep(time.Until(connected.Add(presenceTTL + 3*time.Second)))
	// Past it, the rerun releases the workspace as the founder, a live
	// teammate; the capability's identity_deleted and alias_released check
	// passes unchanged.
	if retired := retire(); !retired.Meta.Retired {
		t.Fatalf("retire after the machine was removed, past the TTL: %+v", retired)
	}
	if membership() != "revoked" {
		t.Fatalf("the membership after retire: %s", membership())
	}
}

// An agent whose own key is lost is retired without it: the founder here
// ends its membership, and releases its workspace once it is stale, and
// retire says so. Its name is then free: the founder starts an agent under
// it again.
func TestRetireAnAgentWhoseKeyIsGone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	const presenceTTL = 60 * time.Second
	founder, team, started, connected := connectedFounderAgent(t, ctx, "keyless", "AWEB_PRESENCE_TTL_SECONDS=60")
	certificate := admittedCertificate(t, started)
	seat, _ := started.Receipt.Binding["seat_home"].(string)
	if err := os.Remove(filepath.Join(seat, "signing.key")); err != nil {
		t.Fatal(err)
	}
	teamRegistry, err := registrysel.DomainRegistry(ctx, founder.stack.TXTResolver(), founder.domain, "")
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registrysel.Client(founder.stack.TXTResolver(), teamRegistry)
	if err != nil {
		t.Fatal(err)
	}
	membership := func() string {
		t.Helper()
		status, err := registry.GetTeamCertificateStatus(ctx, teamRegistry, founder.domain, orgcreate.MainTeam, certificate)
		if err != nil {
			t.Fatal(err)
		}
		return status.Status
	}
	if held := membership(); held != "active" {
		t.Fatalf("the membership before retire: %s", held)
	}

	early := founderSeatRetire(t, ctx, founder, team, started)
	if early.Meta.Retired || membership() != "revoked" ||
		!regexp.MustCompile(`keyless's membership has ended\. Its key is gone, so its workspace can be released after \d\d:\d\d\. Run aweb retire keyless again then\.`).MatchString(early.Warning) {
		t.Fatalf("retire within the TTL: %+v (membership %s)", early, membership())
	}
	time.Sleep(time.Until(connected.Add(presenceTTL + 3*time.Second)))
	if retired := founderSeatRetire(t, ctx, founder, team, started); !retired.Meta.Retired ||
		retired.Warning != "aweb.messaging: this agent's key was gone, so it was removed from the team with your authority" {
		t.Fatalf("retire past the TTL: %+v", retired)
	}

	again := founderSeatStart(t, ctx, founder, team, nil)("keyless", "false", routeKeyHolder)
	if !again.Result.OK || again.Receipt.Steps["connect"].State != "done" || admittedCertificate(t, again) == certificate {
		t.Fatalf("start an agent under the same name again: %+v", again)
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

// The words of a retire whose workspace is not yet releasable: membership
// ended first, then when it can be released, from the service's stale_after
// in the person's zone as HH:MM, with the date when it is not today; from a
// service that names no time, the presence window instead (Protocol
// 5c68e09f).
func TestTheWordsOfAWorkspaceNotYetReleasable(t *testing.T) {
	zone := time.FixedZone("here", 2*60*60)
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, zone)
	refusal := func(detail string) error {
		return &awid.APIError{StatusCode: 409, Body: `{"detail":{"code":"local_workspace_still_active","workspace_id":"w"` + detail + `}}`}
	}
	for _, c := range []struct{ detail, want string }{
		{`,"stale_after":"2026-12-22T07:35:30+00:00"`, "on-removed's membership has ended. Its machine was removed, so its workspace can be released after 09:36. Run aweb retire on-removed again then."},
		{`,"stale_after":"2026-12-22T22:10:00+00:00"`, "on-removed's membership has ended. Its machine was removed, so its workspace can be released after 00:10 on 23 December. Run aweb retire on-removed again then."},
		{``, "on-removed's membership has ended. Its machine was removed, so its workspace is released once it has been idle for the team service's presence window (30 minutes by default). Run aweb retire on-removed again then."},
	} {
		got, ok := workspaceNotYetReleasable(refusal(c.detail), "on-removed", "aweb retire", false, now)
		if !ok || got != c.want {
			t.Errorf("detail %q: %q, %v\nwant %q", c.detail, got, ok, c.want)
		}
	}
	if _, ok := workspaceNotYetReleasable(&awid.APIError{StatusCode: 409, Body: `{"detail":{"code":"other"}}`}, "on-removed", "aweb retire", false, now); ok {
		t.Error("another refusal is not a workspace not yet releasable")
	}
}
