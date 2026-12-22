//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// founderHomeStartScript starts a seat whose team's key the operator's own
// founder home holds (team_founder_home), with the real client. The hook's
// limit ends the run of its admission before the client starts: the step
// stays `intended`, and the founder home has kept nothing.
const founderHomeStartScript = `
import { spawnSync } from "node:child_process";
const [pair, module, team, home, name, founderHome] = process.argv.slice(1);
const { enterFrameworkPair } = await import("file://" + pair + "/lib/framework-pair.mjs");
const { seatSettings } = await import("file://" + pair + "/lib/seat-settings.mjs");
const { startSeat } = await import(module);
enterFrameworkPair();
const { settings } = seatSettings({ slots: { messaging: "aweb.messaging" }, defaultTeam: { team } });
delete settings.team_key_holder;
settings.team_founder_home = founderHome;
const env = {
  OATS_SETTINGS: JSON.stringify(settings),
  OATS_SETTINGS_ORIGINS: JSON.stringify(Object.fromEntries(Object.keys(settings).map((key) => ["/" + key, { kind: "host" }]))),
  OATS_HARNESS: "claude", OATS_DEFAULT_TEAM_ID: team, OATS_INSTANCE: name, OATS_INSTANCE_HOME: home, OATS_SOUL_ID: "aweb/agent",
};
const commands = [];
let receipt;
const result = startSeat({ env, publish: (current) => { receipt = current; }, run: ([client, ...args], { timeoutMs }) => {
  commands.push(args);
  if (args.includes("add-member")) return { status: -1, json: null, stdout: "" };
  const done = spawnSync(client, args, { encoding: "utf8", timeout: timeoutMs });
  if (done.error) throw done.error;
  return { status: done.status, json: JSON.parse(done.stdout), stdout: done.stdout };
} });
console.log(JSON.stringify({ result, receipt, raw: receipt, commands, settings }));
`

// founderHomeRetireScript retires that seat as the kernel does, with the
// start's settings and the real client for every command.
const founderHomeRetireScript = `
const [module, home, receipt, settings] = process.argv.slice(1);
const { retireSeat } = await import(module);
console.log(JSON.stringify(retireSeat({ OATS_SETTINGS: settings, OATS_INSTANCE_HOME: home, OATS_META: receipt })));
`

// A start through the operator's own founder home that stopped before its
// admission ran is settled by retire with the real client: retire runs the
// start's own request (`aweb id team add-member --founder-home`), which
// admits the seat now, and removes the member it names. Before, only canned
// answers stood for that command (aweb-aegn.18).
func TestRetireSettlesAFounderHomeAdmissionThatDidNotStart(t *testing.T) {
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
	if machine, err := executeMachineAdd(ctx, person, selection.Registry, resolver); err != nil || machine.Status != "added" {
		t.Fatalf("founder's enrollment: %+v, %v", machine, err)
	}
	team := awid.BuildTeamID(founder.domain, orgcreate.MainTeam)
	authority := founderTeamAuthority(founder.home, resolver)
	if _, err := registerTeamWithService(ctx, team, founder.stack.ServerURL, resolver, authority); err != nil {
		t.Fatal(err)
	}
	if _, err := setTeamServer(ctx, orgcreate.MainTeam, founder.domain, founder.stack.ServerURL, resolver, authority); err != nil {
		t.Fatal(err)
	}

	framework := filepath.Join(fixtureFrameworkPair(t), "framework")
	lib, err := filepath.Abs("../../../../../framework/oats-package/capabilities/aweb-messaging/lib")
	if err != nil {
		t.Fatal(err)
	}
	node := func(what string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, "node", append([]string{"--input-type=module", "-e"}, args...)...)
		cmd.Dir = founder.directory
		cmd.Env = append(os.Environ(), clientZoneEnv+"="+founder.stack.zoneAddress())
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		raw, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v\n%s\n%s", what, err, raw, stderr.String())
		}
		return raw
	}
	home := canonicalDir(t)
	if err := os.WriteFile(filepath.Join(home, "instance.json"), []byte(`{"resolutionRevision":"rev-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var start struct {
		firstFounderStart
		Settings json.RawMessage
	}
	if raw := node("start", founderHomeStartScript, framework, "file://"+lib+"/seat-start.mjs", team, home, "founder-home-seat", founder.home); json.Unmarshal(raw, &start) != nil {
		t.Fatalf("start answered %s", raw)
	}
	if start.Result.OK || start.Receipt.Steps["admit"].State != "intended" {
		t.Fatalf("the start whose admission never ran: %+v", start.firstFounderStart)
	}
	bindingID, _ := start.Receipt.Binding["binding_id"].(string)
	if kept, err := readAdmissionRecord(founder.home, bindingID); err != nil || kept != nil {
		t.Fatalf("the founder home kept %+v, %v before any admission ran", kept, err)
	}

	var retired founderRetired
	if raw := node("retire", founderHomeRetireScript, "file://"+lib+"/seat-retire.mjs", home, string(start.Raw), string(start.Settings)); json.Unmarshal(raw, &retired) != nil {
		t.Fatalf("retire answered %s", raw)
	}
	if !retired.Meta.Retired {
		t.Fatalf("retire of a start whose admission never ran: %+v", retired)
	}
	// The real command admitted the seat, and the same retire released it:
	// the founder home's record is registered, and the team's registry shows
	// that exact certificate revoked.
	record, err := readAdmissionRecord(founder.home, bindingID)
	if err != nil || record == nil || record.State != admissionRegistered {
		t.Fatalf("the founder home's admission after retire: %+v, %v", record, err)
	}
	cert, err := record.certificate()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := currentCertificateRegistry(ctx, resolver, founder.domain, record.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if got := classifyRegistration(registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: record.RegistryURL, Certificate: cert})); got != registrationRevoked {
		t.Fatalf("the seat's certificate at the registry is %s; want revoked", got)
	}
}
