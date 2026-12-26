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
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wakeservice"
)

const founderFirstStartScript = `
import { spawnSync } from "node:child_process";
const [pair, module, team, home, name, shortenWait] = process.argv.slice(1);
const { enterFrameworkPair } = await import("file://" + pair + "/lib/framework-pair.mjs");
const { seatSettings } = await import("file://" + pair + "/lib/seat-settings.mjs");
const { HOOK_BUDGET_MS, startSeat } = await import(module);
enterFrameworkPair();
const { settings } = seatSettings({ slots: { messaging: "aweb.messaging" }, defaultTeam: { team } });
const env = {
  OATS_SETTINGS: JSON.stringify(settings),
  OATS_SETTINGS_ORIGINS: JSON.stringify(Object.fromEntries(Object.keys(settings).map((key) => ["/" + key, { kind: "host" }]))),
  OATS_HARNESS: "claude", OATS_DEFAULT_TEAM_ID: team, OATS_INSTANCE: name, OATS_INSTANCE_HOME: home, OATS_SOUL_ID: "aweb/agent",
};
let elapsed = 0;
const commands = [];
let receipt;
const result = startSeat({ env, now: () => Date.now() + elapsed, publish: (current) => { receipt = current; }, run: ([client, ...args], { timeoutMs }) => {
  commands.push(args);
  const done = spawnSync(client, args, { encoding: "utf8", timeout: timeoutMs });
  if (done.error) throw done.error;
  const json = JSON.parse(done.stdout);
  // Check a genuine waiting response from the service, then exhaust the hook's budget without waiting out the clock.
  if (shortenWait === "true" && json.error?.code === "key_holder_waiting") elapsed = HOOK_BUDGET_MS;
  return { status: done.status, json, stdout: done.stdout };
} });
console.log(JSON.stringify({ result, receipt, raw: receipt, commands }));
`

// founderRetireScript retires the seat a start left in home, as the kernel
// does: the receipt as OATS_META and the start's settings, with the real client.
const founderRetireScript = `
const [pair, module, team, home, receipt] = process.argv.slice(1);
const { enterFrameworkPair } = await import("file://" + pair + "/lib/framework-pair.mjs");
const { seatSettings } = await import("file://" + pair + "/lib/seat-settings.mjs");
const { retireSeat } = await import(module);
enterFrameworkPair();
const { settings } = seatSettings({ slots: { messaging: "aweb.messaging" }, defaultTeam: { team } });
console.log(JSON.stringify(retireSeat({ OATS_SETTINGS: JSON.stringify(settings), OATS_INSTANCE_HOME: home, OATS_META: receipt })));
`

func TestFoundersFirstOrganisationStartUsesTheHolder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	founder := newFoundedWorld(t, ctx)
	resolver := founder.stack.TXTResolver()
	selection, _ := selectedFounder(t, founder)
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	confirmations := 0
	person.Confirm = func(string) (bool, error) { confirmations++; return true, nil }
	machine, err := executeMachineAdd(ctx, person, selection.Registry, resolver)
	if err != nil || machine.Status != "added" || machine.HumanID != selection.ID || confirmations != 1 {
		t.Fatalf("founder's enrollment: %+v, %v, %d confirmations", machine, err, confirmations)
	}
	team := awid.BuildTeamID(founder.domain, orgcreate.MainTeam)
	authority := founderTeamAuthority(founder.home, resolver)
	if _, err := registerTeamWithService(ctx, team, founder.stack.ServerURL, resolver, authority); err != nil {
		t.Fatal(err)
	}
	if _, err := setTeamServer(ctx, orgcreate.MainTeam, founder.domain, founder.stack.ServerURL, resolver, authority); err != nil {
		t.Fatal(err)
	}
	start := founderSeatStart(t, ctx, founder, team, nil)

	// Keep the person's signer open across the holder's exclusive founder-home
	// operation, as a long-running mail command would.
	signer, err := orgcreate.OpenFounderPerson(ctx, selection.Home, selection.Domain)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()

	// The holder signs through the published service. The fixture exercises the
	// protocol with the founder, enrolled machine and holder under one test account.
	holderCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); newTeamKeyHolder(resolver, t.Logf).run(holderCtx) }()
	defer func() { stop(); <-done }()
	first := start("founder-first", "false")
	if !first.Result.OK || first.Receipt.Steps["connect"].State != "done" || first.Receipt.Binding["person"] != selection.ID {
		t.Fatalf("first seat: %+v", first)
	}
	if did, _, err := signer.Sign([]byte("after the holder admitted the seat"), "check the retained founder signer"); err != nil || did != signer.DIDKey {
		t.Fatalf("founder signer after admission: %s, %v", did, err)
	}
	refused := start("founder-first", "false")
	refused.requireUnconnected(t, nameTaken)
	stop()
	<-done
	waiting := start("founder-next", "true")
	waiting.requireUnconnected(t, codeKeyHolderWaiting)
	if !strings.Contains(waiting.Result.Message, "Waiting for") {
		t.Fatalf("waiting diagnostic: %s", waiting.Result.Message)
	}

	// Retire, with the real client, asks the holder the same request again.
	// Unanswered, no client result settles it: the home is kept, so that a
	// certificate the holder signs later is not left without its seat.
	kept := founderSeatRetire(t, ctx, founder, team, waiting)
	if kept.Meta.Retired || kept.Meta.Reason != "seat_admission_unsettled" || !strings.Contains(kept.Warning, "Waiting for") {
		t.Fatalf("retire of an unanswered start: %+v", kept)
	}
	if _, err := os.Stat(filepath.Join(waiting.Home, ".aweb-seat-binding-v1")); err != nil {
		t.Fatalf("retire of an unanswered start kept no receipt: %v", err)
	}
	// Once the holder answers the same request, while it lasts, retire
	// settles: the admitted seat leaves through the holder.
	holderCtx, stop = context.WithCancel(ctx)
	done = make(chan struct{})
	go func() { defer close(done); newTeamKeyHolder(resolver, t.Logf).run(holderCtx) }()
	defer func() { stop(); <-done }()
	var retired founderRetired
	for until := time.Now().Add(40 * time.Second); time.Now().Before(until); time.Sleep(time.Second) {
		if retired = founderSeatRetire(t, ctx, founder, team, waiting); retired.Meta.Retired || retired.Meta.Reason != "seat_admission_unsettled" {
			break
		}
	}
	if !retired.Meta.Retired {
		t.Fatalf("retire once the holder answers: %+v", retired)
	}
}

func founderSeatStart(t *testing.T, ctx context.Context, founder foundedWorld, team string, prepare func(*exec.Cmd, ...string)) func(string, string) firstFounderStart {
	t.Helper()
	framework := filepath.Join(fixtureFrameworkPair(t), "framework")
	module, err := filepath.Abs("../../../../../framework/oats-package/capabilities/aweb-messaging/lib/seat-start.mjs")
	if err != nil {
		t.Fatal(err)
	}
	return func(name, shortenWait string) firstFounderStart {
		t.Helper()
		home := canonicalDir(t)
		if err := os.WriteFile(filepath.Join(home, "instance.json"), []byte(`{"resolutionRevision":"rev-1"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		node := exec.CommandContext(ctx, "node", "--input-type=module", "-e", founderFirstStartScript,
			framework, "file://"+module, team, home, name, shortenWait)
		node.Dir = founder.directory
		node.Env = append(os.Environ(), clientZoneEnv+"="+founder.stack.zoneAddress())
		node.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if prepare != nil {
			prepare(node, framework, founder.directory, home)
		}
		var stderr bytes.Buffer
		node.Stderr = &stderr
		raw, err := node.Output()
		var answer firstFounderStart
		if err != nil || json.Unmarshal(raw, &answer) != nil {
			t.Fatalf("spawn %s: %v\n%s\n%s", name, err, raw, stderr.String())
		}
		for _, command := range answer.Commands {
			if slices.Contains(command, "--founder-home") || (slices.Contains(command, "add-member") && !slices.Contains(command, "--key-holder")) {
				t.Fatalf("unexpected admission route: %v", command)
			}
		}
		answer.Home = home
		return answer
	}

}

// founderSeatRetire retires the seat that start left, with the real client.
func founderSeatRetire(t *testing.T, ctx context.Context, founder foundedWorld, team string, start firstFounderStart) founderRetired {
	t.Helper()
	framework := filepath.Join(fixtureFrameworkPair(t), "framework")
	module, err := filepath.Abs("../../../../../framework/oats-package/capabilities/aweb-messaging/lib/seat-retire.mjs")
	if err != nil {
		t.Fatal(err)
	}
	node := exec.CommandContext(ctx, "node", "--input-type=module", "-e", founderRetireScript,
		framework, "file://"+module, team, start.Home, string(start.Raw))
	node.Dir = founder.directory
	node.Env = append(os.Environ(), clientZoneEnv+"="+founder.stack.zoneAddress())
	node.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var stderr bytes.Buffer
	node.Stderr = &stderr
	raw, err := node.Output()
	var answer founderRetired
	if err != nil || json.Unmarshal(raw, &answer) != nil {
		t.Fatalf("retire %s: %v\n%s\n%s", start.Home, err, raw, stderr.String())
	}
	return answer
}

type founderRetired struct {
	Meta struct {
		Retired bool
		Reason  string
	}
	Warning string
}

type firstFounderStart struct {
	Result struct {
		OK            bool
		Code, Message string
	}
	Receipt struct {
		Binding map[string]any
		Steps   map[string]struct{ State string }
	}
	Commands [][]string
	Raw      json.RawMessage
	Home     string `json:"-"`
}

func (s firstFounderStart) requireUnconnected(t *testing.T, code string) {
	t.Helper()
	if s.Result.OK || s.Result.Code != code || s.Receipt.Steps["admit"].State != "intended" || s.Receipt.Steps["connect"].State != "unstarted" {
		t.Fatalf("expected %s without connection: %+v", code, s)
	}
}

func TestFounderHolderSetupDiagnostic(t *testing.T) {
	const byHand = "aweb wake run --framework-node NODE"
	for _, c := range []struct {
		cannot      error
		says, never []string
	}{
		{errors.New("the service could not start"), []string{"including yours", "aweb wake service install", "aweb machine add"}, []string{"aweb wake run"}},
		// No service can be installed: only what the refusal itself says works.
		{refuse(wakeservice.CodeUnsupported, "no service manager, so run %s", byHand), []string{"including yours", byHand}, []string{"aweb wake service install", "aweb machine add"}},
	} {
		var said bytes.Buffer
		startKeyHolder(context.Background(), func() (wakeservice.Service, error) { return wakeservice.Service{}, c.cannot }, &said)
		for _, expected := range c.says {
			if !strings.Contains(said.String(), expected) {
				t.Fatalf("missing %q in %q", expected, said.String())
			}
		}
		for _, wrong := range c.never {
			if strings.Contains(said.String(), wrong) {
				t.Fatalf("%q does not work here: %q", wrong, said.String())
			}
		}
	}
}
