//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/creack/pty"
)

// machineActTmuxEnv names the directory of a real tmux. With it, the test
// below runs its agents' sessions on a tmux server of its own, and expects
// them started; without it this module's tests run no tmux
// (internal/testhome), and each start is expected to stop at the session.
const machineActTmuxEnv = "AWEB_MACHINE_ACT_TMUX"

// standInHarness is the harness the framework starts in a real tmux: what it
// shows is what the framework's own stand-in shows
// (framework/test/launch-prompt-integration.test.mjs), the confirmation of
// the channel it was started with and, after the Enter the framework sends,
// a session. A harness that shows nothing is one the framework reports as
// not ready.
// scripts/e2e/own_servers/lost_computer.py starts the same one.
//
//go:embed testdata/stand-in-claude.js
var standInHarness string

// standInPi is pi as the framework starts it in a real tmux: it loads, as pi
// does (default export, called with pi's API;
// server/tests/pi_extension_host.mjs), the extensions its settings install
// (the files PI_PRESENTED.installed lists, one a line) and then those its
// launch names, recording how many handlers each registered
// (PI_PRESENTED.loaded), starts its session, shows a prompt, and appends each
// message an extension gives the session to the file PI_PRESENTED names, as
// one JSON line.
const standInPi = `const { appendFileSync, existsSync, readFileSync } = require('node:fs');
const { pathToFileURL } = require('node:url');
const handlers = [];
const pi = { on(event, handler) { handlers.push([event, handler]); }, sendMessage(message) { appendFileSync(PI_PRESENTED, JSON.stringify(message) + '\n'); } };
appendFileSync(PI_PRESENTED + '.argv', JSON.stringify(process.argv.slice(2)) + '\n');
(async () => {
  const installed = existsSync(PI_PRESENTED + '.installed') ? readFileSync(PI_PRESENTED + '.installed', 'utf8').split('\n').filter(Boolean) : [];
  const named = process.argv.flatMap((a, i) => process.argv[i - 1] === '--extension' ? [a] : []);
  for (const file of [...installed, ...named]) {
    const before = handlers.length;
    (await import(pathToFileURL(file).href)).default(pi);
    appendFileSync(PI_PRESENTED + '.loaded', JSON.stringify({ file, handlers: handlers.length - before }) + '\n');
  }
  for (const [event, handler] of handlers) if (event === 'session_start') await handler({}, { cwd: process.cwd(), hasUI: false });
  process.stdout.write('pi session ready\n> ');
  process.stdin.resume();
})().catch((error) => appendFileSync(PI_PRESENTED + '.argv', String(error && error.stack || error) + '\n'));
`

// frameworkActs is a machine really added in a real organisation, with the
// repository's own framework, the team's key holder answering a seat's
// admission, and a stand-in for the service that holds a team's key.
type frameworkActs struct {
	ctx       context.Context
	w         foundedWorld
	a         *actWorld
	service   *hostedSeatService
	framework frameworkbundle.Framework
	ownerKey  ed25519.PrivateKey
	// harness is the directory of the soul's harness, a stand-in that stays
	// up; tmux that of a real tmux, or empty (machineActTmuxEnv).
	harness, tmux string
	// selection is the machine's person, who is not signed in on it.
	selection personlocal.Selection
	// pair is the directory of the client and framework the machine runs;
	// presented the file the soul's pi says what it was given in (standInPi).
	pair, presented string

	start     func(name, soul, harness string) awid.MachineActAnswer
	stopAgent func(name string) awid.MachineActAnswer
	is        func(what string, answer awid.MachineActAnswer, outcome, code string)
	// agents is the instances the framework's status lists, by name.
	agents func() map[string]bool
	// hostedStart is a start of name in the team whose key the service
	// holds, with the service's invitation.
	hostedStart func(name string) signedMachineAct
}

// spawnOn is the framework's spawn of name on a hosted start's act, as the
// machine hands it, up to the session: what it printed, its exit and what
// the seat's accept left beside the act.
func (f frameworkActs) spawnOn(name string) (out []byte, exit int, left string) {
	t, a := f.a.t, f.a
	t.Helper()
	signed := f.hostedStart(name)
	act, err := awid.ReadMachineAct([]byte(awid.MachineActPrefix + signed.Act))
	if err != nil {
		t.Fatal(err)
	}
	if _, fresh, err := a.acts.see(act); err != nil || !fresh {
		t.Fatalf("see the act: %v %v", fresh, err)
	}
	file, err := a.acts.hand(act, signed)
	if err != nil {
		t.Fatal(err)
	}
	out, errOut, exit, err := captureFramework(f.ctx, f.framework, f.w.directory, nil, "spawn", "reviewer", "--name", name, "--harness", "claude", "--team", "product", "--no-launch", "--idempotency-key", act.RequestID, "--owner-act", file, "--json")
	if err != nil {
		t.Fatalf("spawn %s: %v %s", name, err, errOut)
	}
	code, err := os.ReadFile(seatRefusalPath(file))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return out, exit, string(code)
}

func newFrameworkActs(t *testing.T) frameworkActs {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	pair := fixtureFrameworkPair(t)
	devPairCatalog(t, filepath.Join(pair, "framework"), source)
	// The team's server is reached through a stand-in for the service that
	// holds a team's key, which answers a seat's admission and nothing else.
	service := newHostedSeatService(t)
	useFramework(t, newOrgClient(t).framework)
	founded := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+service.origin)
	if founded.stack.ServerURL != service.base {
		t.Fatalf("the stack's server is at %s, not at the stand-in service %s", founded.stack.ServerURL, service.base)
	}
	service.inFrontOf(founded.stack.ServerListenerURL)
	world := scheduleIn(t, ctx, founded, source, filepath.Join(pair, "framework"))
	w := world.w
	resolver := w.stack.TXTResolver()
	previousTeam, previousIdentity := teamServiceResolver, identityPinResolver
	teamServiceResolver, identityPinResolver = resolver, resolver
	t.Cleanup(func() { teamServiceResolver, identityPinResolver = previousTeam, previousIdentity })

	// The machine is the founder's, as aweb machine add makes it, and the
	// founder's key signs the acts.
	selection, _ := selectedFounder(t, w)
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	added, err := executeMachineAdd(ctx, person, selection.Registry, resolver)
	if err != nil {
		t.Fatalf("add the machine: %+v, %v", added, err)
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	ownerKey, err := orgcreate.LoadProtectedKey(filepath.Join(w.home, "founder.key"))
	if err != nil {
		t.Fatal(err)
	}
	if awid.ComputeStableID(ownerKey.Public().(ed25519.PublicKey)) != selection.ID {
		t.Fatal("the founding's founder key is not the selected person's")
	}

	// The soul's harness, a stand-in that stays up.
	harness := canonicalDir(t)
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(harness, "claude"), "#!"+node+"\n"+standInHarness, 0o755)
	presented := filepath.Join(harness, "pi-presented.jsonl")
	writeFileMode(t, filepath.Join(harness, "pi"), "#!"+node+"\nconst PI_PRESENTED = "+fmt.Sprintf("%q", presented)+";\n"+standInPi, 0o755)
	path := harness + ":" + os.Getenv("PATH")
	tmux := os.Getenv(machineActTmuxEnv)
	if tmux != "" {
		sockets, err := os.MkdirTemp("/tmp", "aein5-")
		if err != nil {
			t.Fatal(err)
		}
		path = harness + ":" + tmux + ":" + os.Getenv("PATH")
		t.Setenv("TMUX_TMPDIR", sockets)
		t.Cleanup(func() {
			// Every tmux server under the directory this test made, and no
			// other.
			found, _ := os.ReadDir(sockets)
			for _, dir := range found {
				servers, _ := os.ReadDir(filepath.Join(sockets, dir.Name()))
				for _, server := range servers {
					socket := []string{"-S", filepath.Join(sockets, dir.Name(), server.Name())}
					panes, _ := exec.Command(filepath.Join(tmux, "tmux"), append(socket, "list-panes", "-a", "-F", "#{pane_pid}")...).Output()
					_ = exec.Command(filepath.Join(tmux, "tmux"), append(socket, "kill-server")...).Run()
					// The shell of a pane whose harness ended writes its history
					// into the test's HOME as it closes.
					for _, pane := range strings.Fields(string(panes)) {
						pid, err := strconv.Atoi(pane)
						if err != nil {
							continue
						}
						for until := time.Now().Add(10 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(20 * time.Millisecond) {
							if time.Now().After(until) {
								t.Errorf("the pane process %d lives on after its tmux server", pid)
								break
							}
						}
					}
				}
			}
			_ = os.RemoveAll(sockets)
		})
	}
	t.Setenv("PATH", path)
	t.Setenv(clientZoneEnv, w.stack.zoneAddress())
	t.Setenv("OATS_HOME_DIR", canonicalDir(t))
	for _, entry := range world.mirror {
		name, value, _ := strings.Cut(entry, "=")
		t.Setenv(name, value)
	}
	// The pair's framework, whose aweb is this test binary and so reads the
	// test's DNS zone, behind a bound launcher that hands it every command.
	shim := filepath.Join(canonicalDir(t), "oats")
	writeFileMode(t, shim, "#!/bin/sh\nexec node '"+filepath.Join(pair, "framework", frameworkbundle.LauncherName)+"' \"$@\"\n", 0o755)
	framework := frameworktest.Write(t, shim)

	// The founder's computer holds the team's key: its wake service answers
	// the seat's admission.
	holderCtx, stop := context.WithCancel(ctx)
	held := make(chan struct{})
	go func() { defer close(held); newTeamKeyHolder(resolver, t.Logf).run(holderCtx) }()
	t.Cleanup(func() { stop(); <-held })

	self, err := loadStandingIdentity(resolvedHome(t, root), resolver)
	if err != nil {
		t.Fatal(err)
	}
	founder := *w.person.Person
	founder.StableID = selection.ID
	a := &actWorld{t: t, ownerKey: ownerKey, machineID: added.ID, machineKeyDID: self.record.DID, teamID: "product:" + w.domain}
	// The founder's certificate in the team, as its registry serves it to
	// them: what a service gives with a start.
	registry, err := registrysel.Client(resolver, selection.Registry)
	if err != nil {
		t.Fatal(err)
	}
	members, err := registry.ListCertificates(ctx, selection.Registry, w.domain, "product", true, ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range members {
		if member.MemberDIDAW != selection.ID {
			continue
		}
		_, a.membership, err = registry.FetchTeamCertificateHeaderWithSigner(ctx, selection.Registry, w.domain, "product", member.CertificateID, member.MemberDIDKey,
			func(payload []byte, _ string) (string, []byte, error) { return awid.KeySigner(ownerKey)(payload) })
		if err != nil {
			t.Fatal(err)
		}
	}
	if a.membership == "" {
		t.Fatalf("the founder holds no certificate of product among %+v", members)
	}
	a.person.Person, a.person.Domain = &founder, w.domain
	// The machine's wake service keeps the acts it has seen in its store,
	// where the client a start runs looks for the act it was handed.
	store, err := wakeStore("", true)
	if err != nil {
		t.Fatal(err)
	}
	a.acts = &machineActs{home: resolvedHome(t, root), directory: w.directory, seen: filepath.Join(store.Dir(), "machine-acts"),
		resolver: resolver, framework: framework, now: time.Now, logf: t.Logf}
	// Nobody is signed in on the machine from here on: its owner's acts are
	// all it has of them (aweb-aein.27).
	selected, err := awconfig.PathInUserState("selected-person")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(selected, "selected.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := personlocal.Selected(); !errors.Is(err, personlocal.ErrNoSelection) {
		t.Fatalf("somebody is still signed in: %v", err)
	}
	start := func(name, soul, harness string) awid.MachineActAnswer {
		t.Helper()
		return a.asks(ctx, a.signed(ownerKey, a.act("agent.start", map[string]any{"team_id": a.team(), "soul": soul, "harness": harness, "name": name}, nil)))
	}
	stopAgent := func(name string) awid.MachineActAnswer {
		t.Helper()
		return a.asks(ctx, a.signed(ownerKey, a.act("agent.stop", map[string]any{"team_id": a.team(), "name": name}, nil)))
	}
	is := func(what string, answer awid.MachineActAnswer, outcome, code string) {
		t.Helper()
		if answer.Outcome != outcome || answer.Code != code {
			t.Fatalf("%s: answered %s %s, want %s %s", what, answer.Outcome, answer.Code, outcome, code)
		}
	}
	agents := func() map[string]bool {
		t.Helper()
		out, _, _, err := captureFramework(ctx, framework, w.directory, nil, "status", "--json")
		var status struct {
			Agents []struct {
				Instances []struct {
					Instance string `json:"instance"`
					Running  bool   `json:"running"`
				} `json:"instances"`
			} `json:"agents"`
		}
		if err != nil || json.Unmarshal(out, &status) != nil {
			t.Fatalf("the framework's status: %v %s", err, out)
		}
		running := map[string]bool{}
		for _, agent := range status.Agents {
			for _, instance := range agent.Instances {
				running[instance.Instance] = instance.Running
			}
		}
		return running
	}

	// A team whose key a service holds: the service gives an invitation with
	// the start, and admits the seat the machine states it is for, with the
	// team's key, as that service does.
	founderTeam := founderTeamController(w.home, resolver)
	service.holds(a.team(), added.ID, self.record.DID, selection.ID, func(ctx context.Context, seatKey, name string) (*awid.TeamCertificate, error) {
		controller, _, done, err := founderTeam(ctx, w.domain, "product")
		if err != nil {
			return nil, err
		}
		defer done()
		return teamMembershipIssuer{TeamID: a.team(), Key: controller.key, Registry: controller.registry, RegistryURL: controller.pin}.issue(ctx,
			awid.TeamCertificateFields{MemberDIDKey: seatKey, Alias: name, IdentityScope: awid.IdentityModeLocal})
	}, func(ctx context.Context, certificateID string) error {
		controller, _, done, err := founderTeam(ctx, w.domain, "product")
		if err != nil {
			return err
		}
		defer done()
		return controller.registry.RevokeCertificate(ctx, controller.pin, w.domain, "product", certificateID, controller.key)
	})
	hostedStart := func(name string) signedMachineAct {
		t.Helper()
		act := a.act("agent.start", map[string]any{"team_id": a.team(), "soul": "reviewer", "harness": "claude", "name": name}, nil)
		signed := a.signed(ownerKey, act)
		signed.Invitation = service.invite(act["request_id"].(string), name)
		return signed
	}
	return frameworkActs{ctx: ctx, w: w, a: a, service: service, framework: framework, ownerKey: ownerKey, selection: selection, harness: harness, tmux: tmux, pair: pair, presented: presented,
		start: start, stopAgent: stopAgent, is: is, agents: agents, hostedStart: hostedStart}
}

// TestAnOwnersActsRunTheRealFramework: the acts of a machine's owner, through
// the repository's own framework in a real organisation, on a machine really
// added, with the team's key holder answering the seat's admission. What the
// framework's own spawn, start, stop and status say is what the machine
// answers.
func TestAnOwnersActsRunTheRealFramework(t *testing.T) {
	f := newFrameworkActs(t)
	ctx, w, a, service, framework, ownerKey, harness, tmux := f.ctx, f.w, f.a, f.service, f.framework, f.ownerKey, f.harness, f.tmux
	pair, presented := f.pair, f.presented
	start, stopAgent, is, agents, hostedStart := f.start, f.stopAgent, f.is, f.agents, f.hostedStart
	// admittedSeat is that the service admitted name's seat, once, and its
	// home holds the team's certificate.
	admittedSeat := func(name string) {
		t.Helper()
		if seats := service.seats(); !reflect.DeepEqual(seats, []string{name}) {
			t.Fatalf("the service admitted %v, want %s once", seats, name)
		}
		if _, err := os.Stat(filepath.Join(w.directory, "agents", "reviewer", "instances", name, ".aweb-standing-seat", "team-certs", "product__"+w.domain+".pem")); err != nil {
			t.Fatalf("the seat the service admitted holds no certificate of its team: %v", err)
		}
		releasedClientsOpenSeat(t, w.directory, name)
	}

	// What the framework itself refuses before it makes anything.
	is("a soul the organisation does not offer", start("rev-1", "nobody", "claude"), awid.MachineActRefused, awid.MachineActSoulUnknown)
	is("a harness the framework does not know", start("rev-1", "reviewer", "nosuch"), awid.MachineActRefused, awid.MachineActHarnessUnsupported)
	is("an agent that is not there", stopAgent("rev-1"), awid.MachineActRefused, awid.MachineActNotRunning)
	if len(agents()) != 0 {
		t.Fatalf("refused starts left %v", agents())
	}

	if tmux == "" {
		// The spawn is the framework's own up to its session, which this
		// module's tests refuse; the framework's code is the failure's.
		is("a start with no tmux", start("rev-1", "reviewer", "claude"), awid.MachineActFailed, "E_RUNTIME_ENDPOINT_UNKNOWN")
		if len(agents()) != 0 {
			t.Fatalf("a start that failed at its session left %v", agents())
		}
		// A stopped agent this machine started, as the framework makes one.
		// With nobody signed in the framework's spawn has no person, and
		// starts nothing.
		spawn := []string{"spawn", "reviewer", "--name", "rev-2", "--harness", "claude", "--team", "product", "--no-launch", "--json"}
		out, _, exit, err := captureFramework(ctx, framework, w.directory, nil, spawn...)
		if err != nil || exit == 0 || !strings.Contains(string(out), `"E_TEAM_MEMBERSHIP"`) || len(agents()) != 0 {
			t.Fatalf("a spawn with nobody signed in: %d %v %s, leaving %v", exit, err, out, agents())
		}
		// With an act its machine is running, handed over as a start hands
		// it, the person is the act's owner: the seat is made and admitted
		// by the team's key holder, to the session.
		// An act that came with an invitation is a start in a team whose key
		// a service holds: the framework has the client write that
		// invitation for the seat, naming the act's team. One for another
		// service than the team's is refused as that, and the spawn leaves
		// no home behind for the name.
		elsewhereInvited := a.signed(ownerKey, a.act("agent.start", map[string]any{"team_id": a.team(), "soul": "reviewer", "harness": "claude", "name": "rev-9"}, nil))
		elsewhereInvited.Invitation = hostedAcceptToken(t)
		invited, err := awid.ReadMachineAct([]byte(awid.MachineActPrefix + elsewhereInvited.Act))
		if err != nil {
			t.Fatal(err)
		}
		if _, fresh, err := a.acts.see(invited); err != nil || !fresh {
			t.Fatalf("see the act: %v %v", fresh, err)
		}
		invitedFile, err := a.acts.hand(invited, elsewhereInvited)
		if err != nil {
			t.Fatal(err)
		}
		out, _, exit, err = captureFramework(ctx, framework, w.directory, nil, "spawn", "reviewer", "--name", "rev-9", "--harness", "claude", "--team", "product", "--no-launch", "--owner-act", invitedFile, "--json")
		if err != nil || exit == 0 || !strings.Contains(string(out), `"E_REQUIRED_HOOK_FAILED"`) || !strings.Contains(string(out), codeOwnerActNoInvitation+": ") ||
			!strings.Contains(string(out), "came with no invitation to "+a.team()+" at ") || len(agents()) != 0 {
			t.Fatalf("a spawn whose act's invitation is for another service: %d %v %s, leaving %v", exit, err, out, agents())
		}
		signed := a.signed(ownerKey, a.act("agent.start", map[string]any{"team_id": a.team(), "soul": "reviewer", "harness": "claude", "name": "rev-2"}, nil))
		running, err := awid.ReadMachineAct([]byte(awid.MachineActPrefix + signed.Act))
		if err != nil {
			t.Fatal(err)
		}
		if _, fresh, err := a.acts.see(running); err != nil || !fresh {
			t.Fatalf("see the act: %v %v", fresh, err)
		}
		handed, err := a.acts.hand(running, signed)
		if err != nil {
			t.Fatal(err)
		}
		// The same file, when the machine is not running its act, is nothing.
		elsewhere := filepath.Join(canonicalDir(t), filepath.Base(handed))
		data, err := os.ReadFile(handed)
		if err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, elsewhere, string(data), 0o600)
		out, _, exit, err = captureFramework(ctx, framework, w.directory, nil, append(spawn, "--owner-act", elsewhere)...)
		if err != nil || exit == 0 || !strings.Contains(string(out), "is not an act this machine handed to a start") || len(agents()) != 0 {
			t.Fatalf("a spawn with a copy of the act: %d %v %s, leaving %v", exit, err, out, agents())
		}
		out, errOut, exit, err := captureFramework(ctx, framework, w.directory, nil, append(spawn, "--owner-act", handed)...)
		if err != nil || exit != 0 {
			t.Fatalf("make a stopped agent: %d %v %s %s", exit, err, out, errOut)
		}
		// The seat is a member of the team: admitted, with nobody signed in.
		if _, err := os.Stat(filepath.Join(w.directory, "agents", "reviewer", "instances", "rev-2", ".aweb-standing-seat", "team-certs", "product__"+w.domain+".pem")); err != nil {
			t.Fatalf("the seat holds no certificate of its team: %v", err)
		}
		releasedClientsOpenSeat(t, w.directory, "rev-2")
		if running, there := agents()["rev-2"]; !there || running {
			t.Fatalf("the stopped agent: %v", agents())
		}
		// The same soul, harness and team under this machine: the framework's
		// start, which also stops at its session.
		is("a start of the stopped agent", start("rev-2", "reviewer", "claude"), awid.MachineActFailed, "E_RUNTIME_ENDPOINT_UNKNOWN")
		is("its name for another harness", start("rev-2", "reviewer", "codex"), awid.MachineActRefused, awid.MachineActNameTaken)
		is("a stop of a stopped agent", stopAgent("rev-2"), awid.MachineActRefused, awid.MachineActNotRunning)

		// A describe reads the framework and changes nothing: every file of
		// every home is as it was.
		homes := func() map[string]string {
			t.Helper()
			files := map[string]string{}
			err := filepath.WalkDir(filepath.Join(w.directory, "agents"), func(path string, entry os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				info, err := entry.Info()
				if err != nil {
					return err
				}
				files[path] = fmt.Sprintf("%s %d %s", info.Mode(), info.Size(), info.ModTime().Format(time.RFC3339Nano))
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			return files
		}
		// This machine's own launch configurations decide what a start runs:
		// codex's default names a command that is not there, and
		// antigravity's names one that is, whatever is on the PATH.
		configs := filepath.Join(os.Getenv("OATS_HOME_DIR"), "config")
		if err := os.MkdirAll(configs, 0o700); err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, filepath.Join(configs, "launch-configs.yaml"), "launch-configs:\n"+
			"  codex-gone: { harness: codex, executable: "+filepath.Join(harness, "no-such-codex")+", default: true }\n"+
			"  agy-wrapped: { harness: antigravity, executable: "+filepath.Join(harness, "claude")+", default: true }\n", 0o600)
		before := homes()
		answer, described := a.describes(ctx)
		is("a describe", answer, awid.MachineActAnswered, "")
		held := []any{map[string]any{"name": "rev-2", "soul": "reviewer", "harness": "claude", "team_id": a.team(), "running": false}}
		if !reflect.DeepEqual(described["agents"], held) {
			t.Fatalf("described the agents %v, want %v", described["agents"], held)
		}
		// The organisation's own soul, in the team that offers it, among the
		// souls the framework's packages bring.
		offered := false
		for _, soul := range described["souls"].([]any) {
			// The framework's own harnesses, the soul's first, that a start
			// would run here: claude's stand-in, pi where this computer has
			// it, and antigravity by its configuration; not codex, whose
			// configured command is missing wherever a codex may be.
			want := []any{"claude"}
			if _, err := exec.LookPath("pi"); err == nil {
				want = append(want, "pi")
			}
			want = append(want, "antigravity")
			offered = offered || reflect.DeepEqual(soul, map[string]any{"soul": "reviewer", "harnesses": want, "team_ids": []any{a.team()}})
		}
		if !offered {
			t.Fatalf("described the souls %v, without reviewer in %s", described["souls"], a.team())
		}
		if after := homes(); !reflect.DeepEqual(after, before) {
			for path, was := range before {
				if after[path] != was {
					t.Errorf("%s was %s and is %s", path, was, after[path])
				}
			}
			t.Fatalf("a describe changed the homes: %d files before, %d after", len(before), len(after))
		}

		// The whole start in a team whose key a service holds, to the
		// session: the framework's spawn on the handed act has the client
		// write the act's invitation and accept it with the machine's
		// statement, the service admits the seat, and the home is a member's.
		invitedStart := hostedStart("rev-3")
		hostedAct, err := awid.ReadMachineAct([]byte(awid.MachineActPrefix + invitedStart.Act))
		if err != nil {
			t.Fatal(err)
		}
		if _, fresh, err := a.acts.see(hostedAct); err != nil || !fresh {
			t.Fatalf("see the act: %v %v", fresh, err)
		}
		hostedFile, err := a.acts.hand(hostedAct, invitedStart)
		if err != nil {
			t.Fatal(err)
		}
		out, errOut, exit, err = captureFramework(ctx, framework, w.directory, nil, "spawn", "reviewer", "--name", "rev-3", "--harness", "claude", "--team", "product", "--no-launch", "--owner-act", hostedFile, "--json")
		if err != nil || exit != 0 {
			t.Fatalf("a spawn in a team whose key a service holds: %d %v %s %s", exit, err, out, errOut)
		}
		admittedSeat("rev-3")
		if running, there := agents()["rev-3"]; !there || running {
			t.Fatalf("the stopped agent the service admitted: %v", agents())
		}
		return
	}

	began := time.Now()
	is("a start", start("rev-1", "reviewer", "claude"), awid.MachineActStarted, "")
	t.Logf("agent.start by spawn answered started after %s", time.Since(began).Round(time.Millisecond))
	if running, there := agents()["rev-1"]; !there || !running {
		t.Fatalf("after a start the framework lists %v", agents())
	}
	is("a start of a running agent", start("rev-1", "reviewer", "claude"), awid.MachineActRefused, awid.MachineActAlreadyRunning)
	is("a stop", stopAgent("rev-1"), awid.MachineActStopped, "")
	if running, there := agents()["rev-1"]; !there || running {
		t.Fatalf("after a stop the framework lists %v", agents())
	}
	is("a stop of a stopped agent", stopAgent("rev-1"), awid.MachineActRefused, awid.MachineActNotRunning)
	is("its name for another harness", start("rev-1", "reviewer", "codex"), awid.MachineActRefused, awid.MachineActNameTaken)
	began = time.Now()
	is("a start of the stopped agent", start("rev-1", "reviewer", "claude"), awid.MachineActStarted, "")
	t.Logf("agent.start of a stopped agent answered started after %s", time.Since(began).Round(time.Millisecond))
	if running := agents()["rev-1"]; !running {
		t.Fatalf("after a second start the framework lists %v", agents())
	}
	is("a last stop", stopAgent("rev-1"), awid.MachineActStopped, "")

	// A pi agent: its launch loads aweb's pi extension, which holds the
	// seat's stream, so a mail to it, sent by another agent's seat, wakes it
	// with no wake service registered for it.
	is("a start of a pi agent", start("rev-pi", "reviewer", "pi"), awid.MachineActStarted, "")
	seatOf := func(name string) string {
		return filepath.Join(w.directory, "agents", "reviewer", "instances", name, ".aweb-standing-seat")
	}
	send := exec.CommandContext(ctx, filepath.Join(pair, "aweb"), "--identity-home", seatOf("rev-1"), "mail", "send", "--to", "rev-pi", "--subject", "pi wake", "--body", "Are you awake?", "--json")
	send.Dir = canonicalDir(t)
	if out, err := send.CombinedOutput(); err != nil {
		t.Fatalf("rev-1 mails rev-pi: %v %s", err, out)
	}
	woken := time.Now().Add(60 * time.Second)
	for {
		got, _ := os.ReadFile(presented)
		if bytes.Contains(got, []byte("Are you awake?")) {
			break
		}
		if time.Now().After(woken) {
			started, _ := os.ReadFile(presented + ".argv")
			t.Fatalf("the pi agent was not woken by the mail; its session was given: %s (it was started with, and failed with: %s)", got, started)
		}
		time.Sleep(200 * time.Millisecond)
	}
	is("a stop of the pi agent", stopAgent("rev-pi"), awid.MachineActStopped, "")

	// A pi whose settings already install aweb's extension (its README's
	// pi install) loads that copy too: only the copy the launch names serves
	// the seat, so each mail is given to the session once.
	installedCopy := filepath.Join(harness, "installed-pi-standing.js")
	shipped, err := os.ReadFile(filepath.Join(w.directory, "agents", "reviewer", "instances", "rev-pi", ".oats", "modules", "aweb.messaging", "pi-extension", "index.js"))
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, installedCopy, string(shipped), 0o644)
	writeFileMode(t, presented+".installed", installedCopy+"\n", 0o644)
	is("a start of a pi agent whose pi installs aweb's extension", start("rev-pi2", "reviewer", "pi"), awid.MachineActStarted, "")
	for _, body := range []string{"First, once.", "Second, once."} {
		send := exec.CommandContext(ctx, filepath.Join(pair, "aweb"), "--identity-home", seatOf("rev-1"), "mail", "send", "--to", "rev-pi2", "--subject", "pi wake", "--body", body, "--json")
		send.Dir = canonicalDir(t)
		if out, err := send.CombinedOutput(); err != nil {
			t.Fatalf("rev-1 mails rev-pi2: %v %s", err, out)
		}
	}
	// The installed copy registered nothing with pi, so it opened no stream.
	loadedBy := time.Now().Add(60 * time.Second)
	for {
		loaded, _ := os.ReadFile(presented + ".loaded")
		if bytes.Contains(loaded, []byte(fmt.Sprintf(`{"file":%q,`, installedCopy))) {
			if !bytes.Contains(loaded, []byte(fmt.Sprintf(`{"file":%q,"handlers":0}`, installedCopy))) {
				t.Fatalf("the installed copy of aweb's extension served the seat as well: %s", loaded)
			}
			break
		}
		if time.Now().After(loadedBy) {
			t.Fatalf("pi did not load the installed copy: %s", loaded)
		}
		time.Sleep(200 * time.Millisecond)
	}
	woken = time.Now().Add(60 * time.Second)
	for {
		got, _ := os.ReadFile(presented)
		if bytes.Contains(got, []byte("Second, once.")) {
			if n := bytes.Count(got, []byte("First, once.")); n != 1 {
				t.Fatalf("the first mail was given to the session %d times: %s", n, got)
			}
			break
		}
		if time.Now().After(woken) {
			t.Fatalf("the pi agent whose pi installs aweb's extension was not woken: %s", got)
		}
		time.Sleep(200 * time.Millisecond)
	}
	is("a stop of that pi agent", stopAgent("rev-pi2"), awid.MachineActStopped, "")

	// The whole start in a team whose key a service holds: the machine runs
	// its owner's act, the service admits the seat the machine states, and
	// the machine answers started.
	invitedStart := hostedStart("rev-3")
	began = time.Now()
	is("a start in a team whose key a service holds", a.asks(ctx, invitedStart), awid.MachineActStarted, "")
	t.Logf("agent.start in a team whose key a service holds answered started after %s", time.Since(began).Round(time.Millisecond))
	admittedSeat("rev-3")
	if running, there := agents()["rev-3"]; !there || !running {
		t.Fatalf("after a start in a team whose key a service holds the framework lists %v", agents())
	}
	is("a stop of the agent the service admitted", stopAgent("rev-3"), awid.MachineActStopped, "")
}

// TestAStartWhoseSeatIsNotAdmittedLeavesItsNameFree: a start in a team whose
// key a service holds, whose seat that service does not admit. The seat's
// accept leaves the service's code for the machine, which answers refused
// with it; the start leaves no home, and the owner's next start of that name
// is a new one, which the service admits. A seat whose request has no final
// answer keeps its home, and the machine says that. In a world of its own: a
// start reads the registry some eight times, and the registry counts an
// address's reads by the minute.
func TestAStartWhoseSeatIsNotAdmittedLeavesItsNameFree(t *testing.T) {
	f := newFrameworkActs(t)
	ctx, w, a, service, agents := f.ctx, f.w, f.a, f.service, f.agents
	home := func(name string) string {
		return filepath.Join(w.directory, "agents", "reviewer", "instances", name)
	}
	spawnOn := f.spawnOn
	for _, refused := range []struct {
		name string
		hostedSeatRefusal
	}{
		{"rev-4", hostedSeatRefusal{http.StatusConflict, "name_taken"}},
		{"rev-5", hostedSeatRefusal{http.StatusGone, "invitation_expired"}},
	} {
		name, code := refused.name, refused.code
		admitted := service.seats()
		service.refuses(refused.status, code)
		if f.tmux == "" {
			// With no tmux the machine's own start stops at its session
			// before any hook: the framework's spawn, to the session.
			out, exit, left := spawnOn(name)
			if exit == 0 || !strings.Contains(string(out), `"E_REQUIRED_HOOK_FAILED"`) || left != code+"\n" {
				t.Fatalf("a seat refused %s: exit %d, left %q, %s", code, exit, left, out)
			}
		} else {
			f.is("a start whose seat is refused "+code, a.asks(ctx, f.hostedStart(name)), awid.MachineActRefused, code)
		}
		if _, err := os.Stat(home(name)); !os.IsNotExist(err) {
			t.Fatalf("a seat refused %s left its home (%v)", code, err)
		}
		if _, there := agents()[name]; there || !reflect.DeepEqual(service.seats(), admitted) {
			t.Fatalf("a seat refused %s: the framework lists %v and the service admitted %v", code, agents(), service.seats())
		}
		if handed, err := os.ReadDir(a.acts.handedDir()); err != nil || (f.tmux != "" && len(handed) != 0) {
			t.Fatalf("a seat refused %s: the machine still holds %v (%v)", code, handed, err)
		}
		// The invitation the start wrote for the seat, outside its home, went
		// with the home.
		if written, err := os.ReadDir(filepath.Join(filepath.Dir(a.acts.home.Root), "invitations")); err != nil || len(written) != 0 {
			t.Fatalf("a seat refused %s: the invitations written for seats are %v (%v)", code, written, err)
		}

		// The owner's next start of that name.
		if f.tmux == "" {
			out, exit, left := spawnOn(name)
			if exit != 0 || left != "" {
				t.Fatalf("the next start of %s, refused %s before: exit %d, left %q, %s", name, code, exit, left, out)
			}
		} else {
			began := time.Now()
			f.is("the next start of "+name+", refused "+code+" before", a.asks(ctx, f.hostedStart(name)), awid.MachineActStarted, "")
			t.Logf("agent.start of a name refused %s before answered started after %s", code, time.Since(began).Round(time.Millisecond))
		}
		if seats := service.seats(); !reflect.DeepEqual(seats, append(admitted, name)) {
			t.Fatalf("the next start of %s: the service admitted %v", name, seats)
		}
		if _, err := os.Stat(filepath.Join(home(name), ".aweb-standing-seat", "team-certs", "product__"+w.domain+".pem")); err != nil {
			t.Fatalf("the seat the service admitted holds no certificate of its team: %v", err)
		}
		releasedClientsReadTheAcceptOf(t, w.directory, name)
		if running, there := agents()[name]; !there || running != (f.tmux != "") {
			t.Fatalf("the next start of %s: the framework lists %v", name, agents())
		}
		if f.tmux != "" {
			f.is("a stop of "+name, f.stopAgent(name), awid.MachineActStopped, "")
		}
	}

	// A seat whose accept the service answered with a wait, and then, the
	// same request sent again, with a refusal. A refusal of a later send is
	// no word on what the first did, so the seat's record cannot say whether
	// it was admitted: the home is kept, as the framework keeps it, and the
	// machine says so. It never says the code: that would promise a name
	// that is free.
	const name = "rev-6"
	admitted := service.seats()
	service.refuses(http.StatusServiceUnavailable, "evidence_unavailable")
	service.refuses(http.StatusGone, "invitation_expired")
	if f.tmux == "" {
		out, exit, left := spawnOn(name)
		if exit == 0 || !strings.Contains(string(out), `"E_REQUIRED_HOOK_FAILED"`) || left != machineActSeatUnsettled+"\n" {
			t.Fatalf("a seat refused after a wait: exit %d, left %q, %s", exit, left, out)
		}
	} else {
		f.is("a start whose seat is refused after a wait", a.asks(ctx, f.hostedStart(name)), awid.MachineActFailed, machineActSeatUnsettled)
	}
	if _, err := os.Stat(home(name)); err != nil {
		t.Fatalf("a seat refused after a wait: its home is not kept (%v)", err)
	}
	if !reflect.DeepEqual(service.seats(), admitted) {
		t.Fatalf("a seat refused after a wait: the service admitted %v", service.seats())
	}
}

// TestAStartThatFailedAfterItsSeatWasAdmitted: a start in a team whose key a
// service holds, whose seat the service admits and whose connect to the
// team's server then fails. The framework takes the start back, and the
// seat leaves the team at the service. When the service completes the leave
// nothing is left, the machine says so, and the next start of that name is
// admitted. When the service answers the leave pending the framework keeps
// the home: the machine says what holds the name, a Start of that name runs
// the framework's retire and says the same while the leave is pending, and
// once the service has completed it the retire clears the home and the
// start goes on.
func TestAStartThatFailedAfterItsSeatWasAdmitted(t *testing.T) {
	f := newFrameworkActs(t)
	ctx, w, a, service, agents := f.ctx, f.w, f.a, f.service, f.agents
	home := func(name string) string {
		return filepath.Join(w.directory, "agents", "reviewer", "instances", name)
	}
	// fails is a start of name whose seat is admitted and cannot connect.
	// With no tmux the machine's own start stops at its session before any
	// hook: the framework's spawn, to the session.
	fails := func(name, code string) {
		t.Helper()
		admitted := service.seats()
		service.connectDown.Store(true)
		defer service.connectDown.Store(false)
		if f.tmux == "" {
			if out, exit, left := f.spawnOn(name); exit == 0 || !strings.Contains(string(out), `"E_REQUIRED_HOOK_FAILED"`) || left != "" {
				t.Fatalf("a start of %s that could not connect: exit %d, left %q, %s", name, exit, left, out)
			}
		} else {
			f.is("a start of "+name+" that could not connect", a.asks(ctx, f.hostedStart(name)), awid.MachineActFailed, code)
		}
		if seats := service.seats(); !reflect.DeepEqual(seats, append(admitted, name)) {
			t.Fatalf("a start of %s that could not connect: the service admitted %v", name, seats)
		}
	}

	// The service completes the leave: nothing is left.
	fails("rev-4", machineActStartLeftNothing)
	if _, err := os.Stat(home("rev-4")); !os.IsNotExist(err) {
		t.Fatalf("a start taken back whole left its home (%v)", err)
	}
	if left, ok := a.acts.agent(ctx, "rev-4"); !ok || left != nil {
		t.Fatalf("a start taken back whole: the framework lists %+v (%v)", left, ok)
	}
	if f.tmux == "" {
		if out, exit, left := f.spawnOn("rev-4"); exit != 0 || left != "" {
			t.Fatalf("the next start of a name taken back whole: exit %d, left %q, %s", exit, left, out)
		}
	} else {
		f.is("the next start of a name taken back whole", a.asks(ctx, f.hostedStart("rev-4")), awid.MachineActStarted, "")
		f.is("a stop of rev-4", f.stopAgent("rev-4"), awid.MachineActStopped, "")
	}

	// The service answers the leave pending and completes it when asked
	// again, as the hosted service does: the framework's rollback asks
	// again, and nothing is left.
	service.leavePending(1)
	fails("rev-6", machineActStartLeftNothing)
	if left, ok := a.acts.agent(ctx, "rev-6"); !ok || left != nil {
		t.Fatalf("a start whose seat's leave completed when asked again: the framework lists %+v (%v)", left, ok)
	}
	if _, err := os.Stat(home("rev-6")); !os.IsNotExist(err) {
		t.Fatalf("a start whose seat's leave completed when asked again left its home (%v)", err)
	}

	// The service answers the leave pending for longer than the rollback
	// asks: the framework keeps the home.
	const name = "rev-5"
	record := a.acts.keptPath(name)
	service.leavePending(-1)
	fails(name, machineActSeatNotReleased)
	kept, ok := a.acts.agent(ctx, name)
	if !ok || kept == nil || kept.Kept == nil || heldBy(kept.Kept) != machineActSeatNotReleased {
		t.Fatalf("a start whose seat's leave is pending: the framework lists %+v (%v)", kept, ok)
	}
	// The framework's marker names the start that left the home, by the
	// key the start was given, and says that it sent no launch.
	if said := kept.Kept.Spawn; said == nil || said.IdempotencyKey == nil || *said.IdempotencyKey == "" || said.LaunchDispatched == nil || *said.LaunchDispatched {
		t.Fatalf("the marker of a home a failed start left says of its start %+v", said)
	}
	if f.tmux == "" {
		// What the machine's start does with what the framework's left.
		if err := a.acts.keepHome(*kept.Kept.Spawn.IdempotencyKey, name, kept.Kept); err != nil {
			t.Fatal(err)
		}
	}
	// The framework's plan of a retire of the home shows the marker the
	// status shows, which the machine checks its record against.
	revision, marker, planned := a.acts.retirePlan(ctx, name)
	if !planned || marker == nil || !reflect.DeepEqual(marker, kept.Kept) || !a.acts.ownFailedStart(name, marker, a.machineID) {
		t.Fatalf("the home a failed start of the machine's left is not its own: plan %q %+v (%v), status %+v, record %s", revision, marker, planned, kept.Kept, record)
	}
	// A Start of that name while the leave is pending: the framework's
	// retire, which cannot complete, and nothing else.
	admitted := service.seats()
	f.is("a start over a home whose seat's leave is pending", a.asks(ctx, f.hostedStart(name)), awid.MachineActFailed, machineActSeatNotReleased)
	if _, err := os.Stat(home(name)); err != nil {
		t.Fatalf("a home whose seat's leave is pending is not kept: %v", err)
	}
	if _, err := os.Lstat(record); err != nil || !reflect.DeepEqual(service.seats(), admitted) {
		t.Fatalf("a start over a home whose seat's leave is pending: record %v, the service admitted %v", err, service.seats())
	}
	// The service completes the leave: a retire of the home would now
	// complete.
	service.leavePending(0)

	// Another home takes the name between the machine's plan and its retire:
	// here the same directory under the marker of another start's seat. The
	// retire the machine applies, under the plan it read, removes nothing.
	revision, marker, planned = a.acts.retirePlan(ctx, name)
	if !planned || marker == nil || !a.acts.ownFailedStart(name, marker, a.machineID) {
		t.Fatalf("the plan of the kept home: %q %+v (%v)", revision, marker, planned)
	}
	markerFile := filepath.Join(home(name), ".oats-rollback-incomplete.json")
	own, err := os.ReadFile(markerFile)
	if err != nil {
		t.Fatal(err)
	}
	var another map[string]any
	if err := json.Unmarshal(own, &another); err != nil {
		t.Fatal(err)
	}
	another["cleanup"].(map[string]any)["capabilityMeta"].(map[string]any)["aweb.messaging"].(map[string]any)["binding"].(map[string]any)["binding_id"] = hostedSeatUUID(t)
	swapped, err := json.Marshal(another)
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, markerFile, string(swapped), 0o600)
	if a.acts.retireKept(ctx, name, revision, hostedSeatUUID(t)) {
		t.Fatal("a retire under the plan of a home that was replaced says it removed the home")
	}
	if now, err := os.ReadFile(markerFile); err != nil || !bytes.Equal(now, swapped) {
		t.Fatalf("a retire under the plan of a home that was replaced touched the home that replaced it: %v\n%s", err, now)
	}
	if _, err := os.Lstat(record); err != nil || !reflect.DeepEqual(service.seats(), admitted) {
		t.Fatalf("a retire under the plan of a home that was replaced: record %v, the service admitted %v", err, service.seats())
	}
	// And a Start of the name over that other home is refused, and runs
	// nothing: it is not the home the machine recorded.
	f.is("a start over a home that replaced the machine's own", a.asks(ctx, f.hostedStart(name)), awid.MachineActRefused, awid.MachineActNameTaken)
	if now, err := os.ReadFile(markerFile); err != nil || !bytes.Equal(now, swapped) {
		t.Fatalf("a start over a home that replaced the machine's own touched it: %v\n%s", err, now)
	}
	writeFileMode(t, markerFile, string(own), 0o600)

	// The machine's own kept home again: the retire clears it, and the start
	// goes on as new.
	answer := a.asks(ctx, f.hostedStart(name))
	if f.tmux == "" {
		// With no tmux the start that follows stops at its session.
		if _, err := os.Lstat(record); !os.IsNotExist(err) || answer.Code == machineActSeatNotReleased || answer.Code == awid.MachineActNameTaken {
			t.Fatalf("a start over a home whose seat has left: answered %+v, record %v", answer, err)
		}
		if left, ok := a.acts.agent(ctx, name); !ok || (left != nil && left.Kept != nil) {
			t.Fatalf("a start over a home whose seat has left: the framework lists %+v (%v)", left, ok)
		}
		t.Logf("with no tmux the start that followed the retire answered %s %s", answer.Outcome, answer.Code)
		return
	}
	f.is("a start over a home whose seat has left", answer, awid.MachineActStarted, "")
	if running, there := agents()[name]; !there || !running {
		t.Fatalf("a start over a home whose seat has left: the framework lists %v", agents())
	}
	if _, err := os.Lstat(record); !os.IsNotExist(err) {
		t.Fatalf("the record of a home that is gone remains (%v)", err)
	}
	f.is("a stop of "+name, f.stopAgent(name), awid.MachineActStopped, "")
}

// A permanent agent is made only where its program can start. The program is
// the one that the start itself would run, on its launch configuration's PATH
// and not on the caller's, so a person whose own pi is too old is asked, and
// one whose configuration's pi is too old, or is not there, is told so, is not
// asked, and nothing is made. The command is typed at a real terminal, and the
// real framework says which.
func TestAPermanentAgentsProgramIsLookedForBeforeItIsMade(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	f := newFrameworkActs(t)
	t.Chdir(f.w.directory)
	pi := func(version string) string {
		t.Helper()
		dir := canonicalDir(t)
		of := filepath.Join(dir, "node_modules", "@earendil-works", "pi-coding-agent")
		if err := os.MkdirAll(of, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, filepath.Join(of, "package.json"), `{"name":"@earendil-works/pi-coding-agent","version":"`+version+`"}`, 0o644)
		writeFileMode(t, filepath.Join(of, "pi"), "#!/bin/sh\nexit 1\n", 0o755)
		if err := os.Symlink(filepath.Join(of, "pi"), filepath.Join(dir, "pi")); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	old, supported, nowhere := pi("0.80.3"), pi("0.85.1"), canonicalDir(t)
	configs := filepath.Join(os.Getenv("OATS_HOME_DIR"), "config")
	if err := os.MkdirAll(configs, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, filepath.Join(configs, "launch-configs.yaml"), "launch-configs:\n"+
		"  old: { harness: pi, default: true, env: { PATH: "+old+" } }\n"+
		"  supported: { harness: pi, env: { PATH: "+supported+" } }\n"+
		"  nowhere: { harness: pi, env: { PATH: "+nowhere+" } }\n", 0o600)

	// The founder is signed in at this computer again.
	if _, err := personlocal.SelectForCompletion(f.selection); err != nil {
		t.Fatal(err)
	}
	framework, err := json.Marshal(f.framework)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile("aweb-org.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for words, c := range map[string]struct{ callers, says string }{
		// Past the program, to what is looked at next: here no service runs.
		"--launch-config supported": {old, "background service"},
		"--launch-config old":       {supported, "the pi here is 0.80.3, and agents need 0.85.1 or newer"},
		"--launch-config nowhere":   {supported, "pi is not available to its pane"},
		"--harness pi":              {supported, "the pi here is 0.80.3, and agents need 0.85.1 or newer"},
		"--runtime pi":              {supported, "the pi here is 0.80.3, and agents need 0.85.1 or newer"},
	} {
		cmd := exec.CommandContext(f.ctx, filepath.Join(f.pair, "aweb"), append(strings.Fields("spawn reviewer --team product --permanent librarian"), strings.Fields(words)...)...)
		cmd.Env = append(callerEnvironment(), clientZoneEnv+"="+f.w.stack.zoneAddress(), clientFrameworkEnv+"="+string(framework), "PATH="+c.callers+":"+os.Getenv("PATH"))
		terminal, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 50, Cols: 1000})
		if err != nil {
			t.Fatal(err)
		}
		// It ends when the command does (EIO on Linux). Nobody answers, so a
		// question would hold it to the test's end.
		screen, _ := io.ReadAll(terminal)
		_ = terminal.Close()
		if err := cmd.Wait(); err == nil || !strings.Contains(string(screen), c.says) || strings.Contains(string(screen), "[y/N]") || strings.Contains(string(screen), "0.80.3") != strings.Contains(c.says, "0.80.3") {
			t.Errorf("aweb spawn … %s: %v\n%s", words, err, screen)
		}
		if now, err := os.ReadFile("aweb-org.yaml"); err != nil || !bytes.Equal(now, before) {
			t.Errorf("%s: aweb-org.yaml is changed: %v\n%s", words, err, now)
		}
	}
	if homes, err := awconfig.PathInUserState("permanent-agents"); err != nil {
		t.Fatal(err)
	} else if _, err := os.Lstat(homes); !os.IsNotExist(err) {
		t.Errorf("something was made in %s: %v", homes, err)
	}
	if _, err := os.Lstat("agents"); !os.IsNotExist(err) {
		t.Errorf("a look at a program made agents/: %v", err)
	}
}
