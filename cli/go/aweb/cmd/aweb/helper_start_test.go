//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// helperStartScript is what a spawn run from inside an agent's session does
// for the helper's messaging: bin/oats.mjs's settings and team names, then the
// seat start as bin/aweb-messaging.mjs runs it, through runNative. The
// starting agent's session names its seat in AWEB_STANDING_IDENTITY_HOME.
const helperStartScript = `
const [pair, module, team, home, name] = process.argv.slice(1);
const { enterFrameworkPair } = await import("file://" + pair + "/lib/framework-pair.mjs");
const { namesIn, seatSettings } = await import("file://" + pair + "/lib/seat-settings.mjs");
const { startSeat } = await import(module);
const { runNative } = await import(new URL("./native.mjs", module));
enterFrameworkPair();
let seat, names;
try {
  seat = seatSettings({ slots: { messaging: "aweb.messaging" }, defaultTeam: { team } });
  names = namesIn(team, seat.reader);
} catch (e) {
  console.log(JSON.stringify({ thrown: { code: e.code, message: e.message } }));
  process.exit(0);
}
const env = {
  OATS_SETTINGS: JSON.stringify(seat.settings),
  OATS_SETTINGS_ORIGINS: JSON.stringify(Object.fromEntries(Object.keys(seat.settings).map((key) => ["/" + key, { kind: "host" }]))),
  OATS_HARNESS: "claude", OATS_DEFAULT_TEAM_ID: team, OATS_INSTANCE: name, OATS_INSTANCE_HOME: home, OATS_SOUL_ID: "aweb/agent",
};
const commands = [];
let receipt;
const result = startSeat({ env, publish: (current) => { receipt = current; }, run: (argv, options) => { commands.push(argv.slice(1)); return runNative(argv, options); } });
console.log(JSON.stringify({ result, receipt, raw: receipt, commands, names }));
`

// helperStart is one start from inside a seat's session.
type helperStart struct {
	firstFounderStart
	Names  []string
	Thrown *struct{ Code, Message string }
}

func (s helperStart) String() string {
	if s.Thrown != nil {
		return "thrown " + s.Thrown.Code + ": " + s.Thrown.Message
	}
	raw, _ := json.Marshal(s.firstFounderStart)
	return string(raw)
}

// helperStartWorld is a founder whose machine runs one seat, the starter, admitted
// through the team key's holder, which keeps answering.
type helperStartWorld struct {
	founder   foundedWorld
	selection personlocal.Selection
	team      string
	starter   firstFounderStart
	machine   string
}

func newHelperStartWorld(t *testing.T, ctx context.Context) helperStartWorld {
	t.Helper()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	founder := newFoundedWorld(t, ctx)
	resolver := founder.stack.TXTResolver()
	selection, _ := selectedFounder(t, founder)
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	machine, err := executeMachineAdd(ctx, person, selection.Registry, resolver)
	if err != nil || machine.Status != "added" {
		t.Fatalf("the founder's machine: %+v, %v", machine, err)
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
	t.Cleanup(func() { stop(); <-done })
	starter := founderSeatStart(t, ctx, founder, team, nil)("starter", "false")
	if !starter.Result.OK || starter.Receipt.Steps["connect"].State != "done" {
		t.Fatalf("the starter: %+v", starter)
	}
	home, _ := os.UserHomeDir()
	return helperStartWorld{founder: founder, selection: selection, team: team, starter: starter, machine: filepath.Join(home, ".config", "aw", "machine")}
}

// seatHome is the starter's seat: what its session's AWEB_STANDING_IDENTITY_HOME names.
func (w helperStartWorld) seatHome() string {
	return filepath.Join(w.starter.Home, ".aweb-standing-seat")
}

// withoutThePersonsKeys runs f with every key of the person's own unreadable:
// what a start needs of the person then, it cannot have. The team key's
// holder keeps its own key.
func (w helperStartWorld) withoutThePersonsKeys(t *testing.T, f func()) {
	t.Helper()
	keys := []string{"founder.key", "admin.key", "controller.key"}
	for _, k := range keys {
		if err := os.Chmod(filepath.Join(w.selection.Home, k), 0); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for _, k := range keys {
			os.Chmod(filepath.Join(w.selection.Home, k), 0o600)
		}
	}()
	f()
}

// start starts name from inside the session whose seat is session, with no terminal.
func (w helperStartWorld) start(t *testing.T, ctx context.Context, session, name string) helperStart {
	t.Helper()
	framework := filepath.Join(fixtureFrameworkPair(t), "framework")
	module, err := filepath.Abs("../../../../../framework/oats-package/capabilities/aweb-messaging/lib/seat-start.mjs")
	if err != nil {
		t.Fatal(err)
	}
	home := canonicalDir(t)
	if err := os.WriteFile(filepath.Join(home, "instance.json"), []byte(`{"resolutionRevision":"rev-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	node := exec.CommandContext(ctx, "node", "--input-type=module", "-e", helperStartScript, framework, "file://"+module, w.team, home, name)
	node.Dir = w.starter.Home
	node.Env = append(os.Environ(), clientZoneEnv+"="+w.founder.stack.zoneAddress(), "AWEB_STANDING_IDENTITY_HOME="+session, "OATS_INSTANCE_HOME="+w.starter.Home)
	node.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var stderr bytes.Buffer
	node.Stderr = &stderr
	raw, err := node.Output()
	var answer helperStart
	if err != nil || json.Unmarshal(raw, &answer) != nil {
		t.Fatalf("start %s: %v\n%s\n%s", name, err, raw, stderr.String())
	}
	answer.Home = home
	return answer
}

func seatDIDKey(t *testing.T, seat string) string {
	t.Helper()
	home, err := standinghome.Resolve("", &seat)
	if err != nil {
		t.Fatal(err)
	}
	self, err := loadStandingIdentity(home, nil)
	if err != nil {
		t.Fatal(err)
	}
	return self.record.DID
}

// An agent's session starts a helper with no terminal and none of its person's
// keys: the machine signs its seat, it joins the starter's team as the
// person's, and its binding names the agent that asked for it
// (product spec sections 13 and 14).
func TestAnAgentsSessionStartsAHelperAsItsPersons(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newHelperStartWorld(t, ctx)
	var helper helperStart
	w.withoutThePersonsKeys(t, func() { helper = w.start(t, ctx, w.seatHome(), "helper") })
	if helper.Thrown != nil || !helper.Result.OK || helper.Receipt.Steps["connect"].State != "done" {
		t.Fatalf("the helper's start: %s", helper)
	}
	b := helper.Receipt.Binding
	if b["person"] != w.selection.ID {
		t.Fatalf("the helper answers to %v, not the starter's person %s", b["person"], w.selection.ID)
	}
	if issuer, _ := b["issuer"].(map[string]any); issuer["identity_home"] != w.machine {
		t.Fatalf("the helper's seat is signed by %v, not the machine %s", issuer["identity_home"], w.machine)
	}
	requested, _ := b["requested_by"].(map[string]any)
	if requested["identity_home"] != w.seatHome() || requested["did_key"] != seatDIDKey(t, w.seatHome()) {
		t.Fatalf("the helper's binding names its starter as %v", b["requested_by"])
	}
	if team, _ := b["team"].(map[string]any); team["id"] != w.team || team["reader_home"] != w.seatHome() {
		t.Fatalf("the helper's team: %v", b["team"])
	}
	if !slices.Contains(helper.Names, "starter") {
		t.Fatalf("the team's names, read as the starter: %v", helper.Names)
	}
	for _, command := range helper.Commands {
		if slices.Contains(command, "--human") {
			t.Fatalf("a read as the person: %v", command)
		}
	}
}

// The starter's membership proof is reused, its standing decided live: once
// the person's membership is revoked, a helper is refused before the machine
// signs anything for it.
func TestAHelperIsRefusedOnceItsPersonsMembershipIsRevoked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newHelperStartWorld(t, ctx)
	var kept struct {
		Membership struct{ Path string } `json:"membership"`
	}
	raw, err := os.ReadFile(filepath.Join(w.starter.Home, ".aweb-seat-binding-v1", "binding-before_create.json"))
	if err != nil || json.Unmarshal(raw, &kept) != nil {
		t.Fatalf("the starter's membership proof: %v", err)
	}
	handback, err := os.ReadFile(kept.Membership.Path)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := parseMembershipHandback(handback)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := orgcreate.OpenFounderTeamAuthority(w.founder.home, w.team)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registrysel.Client(w.founder.stack.TXTResolver(), authority.Registry)
	if err == nil {
		err = registry.RevokeCertificate(ctx, authority.Registry, w.founder.domain, orgcreate.MainTeam, proof.CertificateID, authority.Key)
	}
	authority.Close()
	if err != nil {
		t.Fatalf("revoke the person's membership: %v", err)
	}
	var helper helperStart
	w.withoutThePersonsKeys(t, func() { helper = w.start(t, ctx, w.seatHome(), "helper") })
	if helper.Thrown != nil || helper.Result.OK || helper.Result.Code != "seat_binding_mismatch" ||
		!strings.Contains(helper.Result.Message, "certificate "+proof.CertificateID) || !strings.Contains(helper.Result.Message, "revoked") ||
		helper.Receipt.Steps["create"].State == "done" {
		t.Fatalf("a helper of a revoked membership: %s", helper)
	}
	for _, command := range helper.Commands {
		if slices.Contains(command, "approve") {
			t.Fatalf("the machine was asked to approve: %v", command)
		}
	}
}

// Only a seat of this machine's person starts a helper here: a session whose
// seat this machine did not issue is refused before anything is read for it.
func TestAHelperIsRefusedToASeatThisMachineDidNotIssue(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newHelperStartWorld(t, ctx)
	// The person's own identity: registered, and no seat of any machine.
	helper := w.start(t, ctx, w.selection.Home, "helper")
	if helper.Thrown == nil || helper.Thrown.Code != "E_TEAM_MEMBERSHIP" || !strings.Contains(helper.Thrown.Message, "is not a seat of this machine") {
		t.Fatalf("a session that is not this machine's seat: %s", helper)
	}
}

// A permanent agent's seat holds a grant and was not issued by this machine: an
// agent started from its session is one of the person signed in here, and no
// binding says that the permanent agent asked for it.
func TestAStartFromAGrantSeatIsThePersonsOwn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newHelperStartWorld(t, ctx)
	resident := w.seatHome()
	home, err := standinghome.Resolve("", &resident)
	if err != nil {
		t.Fatal(err)
	}
	out := seatPath(t)
	if _, err := executeGrantMint(ctx, home, w.team, grantMintRequest{Scopes: []string{"mail.read"}, TTL: 5 * time.Minute, Out: out}, w.founder.stack.TXTResolver()); err != nil {
		t.Fatalf("mint: %v", err)
	}
	started := w.start(t, ctx, resolvedSeat(t, out).Root, "started")
	if started.Thrown != nil || !started.Result.OK || started.Receipt.Steps["connect"].State != "done" {
		t.Fatalf("a start from a permanent agent's session: %s", started)
	}
	b := started.Receipt.Binding
	if requested, named := b["requested_by"]; b["person"] != w.selection.ID || named && requested != nil {
		t.Fatalf("it answers to %v and was asked for by %v", b["person"], requested)
	}
}
