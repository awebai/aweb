//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/strictjson"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// actWorld is a person's machine, really added at a real registry, in an
// organisation's directory, with a framework stand-in that records every
// start and stop it is asked for.
type actWorld struct {
	t         *testing.T
	person    personWorld
	ownerKey  ed25519.PrivateKey
	machine   standinghome.Home
	machineID string
	// machineKeyDID is the machine's key, as its registry gives it.
	machineKeyDID string
	// answers holds what the stand-in answers; ran is each start or stop it
	// was asked for, one line of arguments each.
	answers, ran string
	acts         *machineActs
	// world is the real team the person is a member of, and membership their
	// certificate in it as its registry serves it, which the service gives
	// with a start.
	world              seatBindingMembershipWorld
	teamID, membership string
}

// actFramework is a framework stand-in for the commands an act runs. It
// answers org-definition and status from files, and for spawn, start and
// stop it records its arguments and working directory, prints that verb's
// file and exits with the status in its .exit file, if any.
func actFramework(t *testing.T, answers, ran string) string {
	t.Helper()
	oats := filepath.Join(t.TempDir(), "oats")
	writeFileMode(t, oats, "#!/bin/sh\n"+
		// A preview of a spawn makes nothing: it answers that soul's and
		// harness's file, or that the start would be taken.
		"case \" $* \" in *\" --preview \"*)\n"+
		"  echo \"$2 $4\" >> '"+answers+"/previews'\n"+
		"  if [ -f \""+answers+"/preview-$2-$4.json\" ]; then /bin/cat \""+answers+"/preview-$2-$4.json\"; else echo '{\"schemaVersion\":1,\"ok\":true,\"result\":{}}'; fi\n"+
		"  exit 0 ;;\n"+
		"esac\n"+
		// A plan of a retire changes nothing: it answers the test's plan.
		"case \"$1 $* \" in retire*\" --plan \"*)\n"+
		"  echo \"$(pwd -P): plan $2\" >> '"+ran+"'\n"+
		"  [ -f '"+answers+"/retire-plan.json' ] && /bin/cat '"+answers+"/retire-plan.json'\n"+
		"  exit 0 ;;\n"+
		"esac\n"+
		"case \"$1\" in\n"+
		"org-definition) /bin/cat > /dev/null; /bin/cat '"+answers+"/org.json' ;;\n"+
		"status) echo status >> '"+answers+"/reads'; /bin/cat '"+answers+"/status.json' ;;\n"+
		"souls) echo souls >> '"+answers+"/reads'; /bin/cat '"+answers+"/souls.json' ;;\n"+
		"org-runs) echo runs >> '"+answers+"/reads'; /bin/cat '"+answers+"/runs.json' ;;\n"+
		"--version) /bin/cat '"+answers+"/version.json' ;;\n"+
		"spawn|start|stop|retire)\n"+
		"  line=\"$(pwd -P):\"; handed=\n"+
		"  for arg in \"$@\"; do\n"+
		"    if [ -n \"$handed\" ]; then /bin/cp \"$arg\" '"+answers+"/handed.json'; /bin/ls -l \"$arg\" | /usr/bin/cut -c1-10 > '"+answers+"/handed.mode'\n"+
		// What a seat's accept leaves beside the act it was handed, when
		// the test has it refused: answers/seat-refusal, as it is, whatever
		// kind of entry it is.
		"      if [ -e '"+answers+"/seat-refusal' ] || [ -L '"+answers+"/seat-refusal' ]; then /bin/cp -R -P -p '"+answers+"/seat-refusal' \"${arg%.json}.refused\"; fi\n"+
		"      arg=HANDED; handed=; fi\n"+
		"    [ \"$arg\" = --owner-act ] && handed=1\n"+
		"    line=\"$line $arg\"\n"+
		"  done\n"+
		"  echo \"$line\" >> '"+ran+"'\n"+
		// What the status lists once the verb has run, when the test says.
		"  [ -f \""+answers+"/$1.then-status.json\" ] && /bin/cp \""+answers+"/$1.then-status.json\" '"+answers+"/status.json'\n"+
		"  [ -f \""+answers+"/$1.json\" ] && /bin/cat \""+answers+"/$1.json\"\n"+
		"  [ -f \""+answers+"/$1.exit\" ] && exit \"$(/bin/cat \""+answers+"/$1.exit\")\"\n"+
		"  exit 0 ;;\n"+
		"*) exit 9 ;;\n"+
		"esac\n", 0o755)
	return oats
}

func newActWorld(t *testing.T, ctx context.Context) *actWorld {
	t.Helper()
	world := newSeatBindingMembershipWorld(t, ctx)
	person, machine, machineID := world.person, world.machine, world.binding.Issuer.ID
	blob, err := person.Keychain.LoadHumanKey(person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	ownerKey, err := awid.ImportHumanKeyBackup(blob, []byte(personPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	self, err := loadStandingIdentity(machine, person.Resolver)
	if err != nil {
		t.Fatal(err)
	}
	w := &actWorld{t: t, person: person, ownerKey: ownerKey, machine: machine, machineID: machineID, machineKeyDID: self.record.DID,
		world: world, teamID: world.op.teamID, membership: world.handback.Certificate,
		answers: canonicalDir(t), ran: filepath.Join(canonicalDir(t), "ran")}
	directory := canonicalDir(t)
	writeFileMode(t, filepath.Join(directory, orgDefinitionFile), "organization: "+person.Domain+"\n", 0o644)
	w.answer("org.json", map[string]any{"valid": true, "problems": []any{}, "definition": map[string]any{
		"organization": person.Domain,
		"teams":        []any{map[string]any{"name": "crew", "teamId": world.op.teamID}},
	}})
	w.status()
	w.answer("souls.json", map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{"souls": []any{
		map[string]any{"name": "developer", "launch": map[string]any{"effective": map[string]any{"harness": "codex"}},
			"teams": []any{map[string]any{"label": "crew", "team": world.op.teamID}, map[string]any{"label": "main", "team": "main:" + person.Domain}}},
		map[string]any{"name": "reviewer", "launch": map[string]any{"effective": map[string]any{"harness": "claude"}}, "teams": []any{map[string]any{"label": "crew", "team": world.op.teamID}}},
		map[string]any{"name": "oddity", "launch": map[string]any{"effective": map[string]any{"harness": "abacus"}}, "teams": []any{map[string]any{"label": "crew", "team": world.op.teamID}}},
		map[string]any{"name": "pinned", "launch": map[string]any{"effective": map[string]any{"harness": "claude", "launchConfig": "work"}}, "teams": []any{map[string]any{"label": "crew", "team": world.op.teamID}}},
		map[string]any{"name": "nobodys", "launch": map[string]any{"effective": map[string]any{"harness": "codex"}}, "teams": []any{}},
	}}})
	w.answer("version.json", map[string]any{"schemaVersion": 1, "harnesses": []any{"pi", "claude", "codex", "antigravity"}})
	// What the framework's preview of a start refuses here: antigravity,
	// whose command is not on this machine, and for the soul that names a
	// launch configuration every harness but that one's.
	refuse := func(soul, harness, code string) {
		w.answer("preview-"+soul+"-"+harness+".json", map[string]any{"schemaVersion": 1, "ok": false, "error": map[string]any{"code": code, "message": "refused"}})
	}
	for _, soul := range []string{"developer", "reviewer"} {
		refuse(soul, "antigravity", "E_HARNESS_UNAVAILABLE")
	}
	for _, harness := range []string{"pi", "codex", "antigravity"} {
		refuse("pinned", harness, "E_LAUNCH_CONFIG_MISMATCH")
	}
	w.answer("spawn.json", map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{"instance": "dev-1", "launched": true}})
	// A start's answer as the framework gives it: when the session started,
	// and no word of a launch, which is a spawn's.
	w.answer("start.json", map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{"instance": "dev-1", "startedAt": "2026-12-24T10:00:00.000Z", "reused": "new"}})
	w.stopped("dev-1", true)
	w.acts = &machineActs{
		home: machine, directory: directory, seen: filepath.Join(canonicalDir(t), "machine-acts"), resolver: world.op.stack.TXTResolver(),
		framework: frameworktest.Write(t, actFramework(t, w.answers, w.ran)), now: time.Now,
		logf: func(format string, args ...any) { t.Logf(format, args...) },
	}
	return w
}

func (w *actWorld) answer(name string, value any) {
	w.t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		w.t.Fatal(err)
	}
	writeFileMode(w.t, filepath.Join(w.answers, name), string(data)+"\n", 0o644)
}

// refuses makes the stand-in's verb answer the framework's refusal code.
func (w *actWorld) refuses(verb, code string) {
	w.t.Helper()
	w.answer(verb+".json", map[string]any{"schemaVersion": 1, "ok": false, "error": map[string]any{"code": code, "message": code}})
	writeFileMode(w.t, filepath.Join(w.answers, verb+".exit"), "1\n", 0o644)
	w.t.Cleanup(func() { _ = os.Remove(filepath.Join(w.answers, verb+".exit")) })
}

// status makes the framework's status list instances.
func (w *actWorld) status(instances ...map[string]any) {
	w.t.Helper()
	w.answer("status.json", listing(instances...))
}

// then makes the framework's status list instances once verb has run.
func (w *actWorld) then(verb string, instances ...map[string]any) {
	w.t.Helper()
	w.answer(verb+".then-status.json", listing(instances...))
	w.t.Cleanup(func() { _ = os.Remove(filepath.Join(w.answers, verb+".then-status.json")) })
}

func listing(instances ...map[string]any) map[string]any {
	if instances == nil {
		instances = []map[string]any{}
	}
	return map[string]any{"agents": []any{map[string]any{"name": "developer", "instances": instances}}}
}

// keptMarker is the framework's marker of a home it kept when a start or a
// retire of it did not complete: its seat is machine's, under binding, the
// seat's retire said reason, and launched is whether it ever ran.
func keptMarker(machine, name, binding, reason, start string, dispatched bool) map[string]any {
	// spawn is the framework's word of the start that left the home: the
	// idempotency key it was given, and whether it had sent a launch.
	left := map[string]any{"instance": name, "spawn": map[string]any{"idempotencyKey": start, "launchDispatched": dispatched},
		"cleanup": map[string]any{"version": 1, "launched": false,
			"capabilityMeta": map[string]any{"aweb.messaging": map[string]any{"v": 1, "binding": map[string]any{
				"binding_id": binding, "issuer": map[string]any{"id": machine}}}}}}
	if reason != "" {
		left["compensationReported"] = map[string]any{"aweb.messaging": map[string]any{"retired": false, "reason": reason}}
	}
	return left
}

// kept is the status row of such a home.
func kept(machine, name, binding, reason, start string, dispatched bool) map[string]any {
	return map[string]any{"instance": name, "running": false, "liveState": "failed", "rollbackIncomplete": keptMarker(machine, name, binding, reason, start, dispatched)}
}

// plans makes the framework's plan of a retire carry revision and marker,
// nil for a home the framework did not keep.
func (w *actWorld) plans(revision string, marker map[string]any) {
	w.t.Helper()
	w.answer("retire-plan.json", map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{
		"lifecycleApi": 1, "action": "retire", "planRevision": revision, "facts": map[string]any{"rollbackIncomplete": marker}}})
}

// stopped is the framework's stop receipt for name.
func (w *actWorld) stopped(name string, stopped bool) {
	w.t.Helper()
	w.answer("stop.json", map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{"ok": true,
		"results": []any{map[string]any{"instance": name, "ok": true, "stopped": stopped, "alreadyIdle": !stopped}}}})
}

// here is the status row of an agent this machine started in team.
func (w *actWorld) here(name, soul, harness, team string, running any) map[string]any {
	return w.heldBy(w.machineID, name, soul, harness, team, running)
}

func (w *actWorld) heldBy(machine, name, soul, harness, team string, running any) map[string]any {
	return map[string]any{"instance": name, "agent": soul, "harness": harness, "running": running,
		"capabilityMeta": map[string]any{"aweb.messaging": map[string]any{"v": 1, "binding": map[string]any{
			"issuer": map[string]any{"id": machine}, "team": map[string]any{"id": team}}}}}
}

func (w *actWorld) team() string { return w.teamID }

// start and stop are acts of the machine's owner, made now.
func (w *actWorld) start(change func(map[string]any)) map[string]any {
	return w.act("agent.start", map[string]any{"team_id": w.team(), "soul": "developer", "harness": "codex", "name": "dev-1"}, change)
}

func (w *actWorld) stop(change func(map[string]any)) map[string]any {
	return w.act("agent.stop", map[string]any{"team_id": w.team(), "name": "dev-1"}, change)
}

func (w *actWorld) act(name string, own map[string]any, change func(map[string]any)) map[string]any {
	now := w.acts.now().UTC()
	act := map[string]any{"v": int64(1), "type": "aweb.machine-act", "act": name, "machine": w.machineID, "owner": w.person.Person.StableID,
		"request_id": newActID(w.t), "issued_at": now.Format("2006-01-02T15:04:05Z"), "expires_at": now.Add(2 * time.Minute).Format("2006-01-02T15:04:05Z")}
	for key, value := range own {
		act[key] = value
	}
	if change != nil {
		change(act)
	}
	return act
}

func newActID(t *testing.T) string {
	t.Helper()
	id, err := awid.GenerateUUID4()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// signed is act as the service carries it, signed by key.
func (w *actWorld) signed(key ed25519.PrivateKey, act map[string]any) signedMachineAct {
	w.t.Helper()
	signing, signature, err := awid.SignMachineAct(key, act)
	if err != nil {
		w.t.Fatal(err)
	}
	signed := signedMachineAct{Act: strings.TrimPrefix(string(signing), awid.MachineActPrefix), Signature: signature}
	if act["act"] == "agent.start" {
		signed.Membership = w.membership
	}
	return signed
}

// asks gives the machine an act, and reads its answer under the machine's
// key, which must name the act by its request_id and by its digest.
func (w *actWorld) asks(ctx context.Context, signed signedMachineAct) awid.MachineActAnswer {
	w.t.Helper()
	given, _, err := w.acts.answer(ctx, signed)
	if err != nil {
		w.t.Fatalf("the machine could not answer: %v", err)
	}
	answer, err := awid.VerifyMachineActAnswer(given.Answer, given.Signature, w.machineKeyDID)
	if err != nil {
		w.t.Fatalf("the answer is not the machine's: %v", err)
	}
	if answer.Machine != w.machineID || answer.ActSHA256 != awid.MachineActSHA256([]byte(awid.MachineActPrefix+signed.Act)) {
		w.t.Fatalf("the answer names %+v", answer)
	}
	var act struct {
		RequestID string `json:"request_id"`
	}
	if json.Unmarshal([]byte(signed.Act), &act) == nil && answer.Code != awid.MachineActMalformed && answer.RequestID != act.RequestID {
		w.t.Fatalf("the answer to %s names %s", act.RequestID, answer.RequestID)
	}
	return *answer
}

// runs is what the framework was asked to start or stop since the last
// call, and where.
func (w *actWorld) runs() []string {
	w.t.Helper()
	data, err := os.ReadFile(w.ran)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.Remove(w.ran); err != nil {
		w.t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

// refused requires the answer refused with code, and nothing run.
func (w *actWorld) refused(answer awid.MachineActAnswer, code string) {
	w.t.Helper()
	if answer.Outcome != awid.MachineActRefused || answer.Code != code {
		w.t.Fatalf("answered %s %s, want refused %s", answer.Outcome, answer.Code, code)
	}
	if ran := w.runs(); ran != nil {
		w.t.Fatalf("refused %s, and yet ran %q", code, ran)
	}
}

func (w *actWorld) did(answer awid.MachineActAnswer, outcome string, ran ...string) {
	w.t.Helper()
	if answer.Outcome != outcome || answer.Code != "" {
		w.t.Fatalf("answered %s %s, want %s", answer.Outcome, answer.Code, outcome)
	}
	got := w.runs()
	if len(got) != len(ran) {
		w.t.Fatalf("ran %q, want %q", got, ran)
	}
	for i, line := range ran {
		if got[i] != w.acts.directory+": "+line {
			w.t.Fatalf("ran %q, want %q in %s", got[i], line, w.acts.directory)
		}
	}
}

// TestAMachineRunsItsOwnersActs: the owner of a machine starts and stops an
// agent on it with a signed act, and the machine answers with its own
// signature; an act that fails any check is refused with its code and the
// framework is never run.
func TestAMachineRunsItsOwnersActs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	other, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	another := awid.ComputeStableID(other)

	t.Run("a start runs spawn in the organisation's directory", func(t *testing.T) {
		act := w.start(nil)
		w.did(w.asks(ctx, w.signed(w.ownerKey, act)), awid.MachineActStarted,
			"spawn developer --name dev-1 --harness codex --team crew --idempotency-key "+act["request_id"].(string)+" --owner-act HANDED --json")
	})
	t.Run("a stop runs the framework's stop", func(t *testing.T) {
		w.status(w.here("dev-1", "developer", "codex", w.team(), true))
		defer w.status()
		w.did(w.asks(ctx, w.signed(w.ownerKey, w.stop(nil))), awid.MachineActStopped, "stop dev-1 --json")
	})
	t.Run("a stopped agent is started again, not spawned", func(t *testing.T) {
		w.status(w.here("dev-1", "developer", "codex", w.team(), false))
		defer w.status()
		w.did(w.asks(ctx, w.signed(w.ownerKey, w.start(nil))), awid.MachineActStarted, "start dev-1 --json")
		// An answer that does not say the session started is no start.
		started := map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{"instance": "dev-1", "startedAt": "2026-12-24T10:00:00.000Z", "reused": "new"}}
		w.answer("start.json", map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{"instance": "dev-1"}})
		defer w.answer("start.json", started)
		if answer := w.asks(ctx, w.signed(w.ownerKey, w.start(nil))); answer.Outcome != awid.MachineActFailed || answer.Code != machineActUnanswered {
			t.Fatalf("a start whose answer does not say it started answered %+v", answer)
		}
		w.runs()
	})

	t.Run("act_malformed", func(t *testing.T) {
		w.refused(w.asks(ctx, signedMachineAct{Act: `{"act":"agent.start"}`, Signature: "x"}), awid.MachineActMalformed)
		// An act outside the closed list, though its owner signed it.
		unknown := w.signed(w.ownerKey, w.start(nil))
		unknown.Act = strings.Replace(unknown.Act, `"agent.start"`, `"agent.restart"`, 1)
		w.refused(w.asks(ctx, unknown), awid.MachineActMalformed)
		// A field that is not this act's.
		extra := w.signed(w.ownerKey, w.stop(nil))
		extra.Act = strings.Replace(extra.Act, `"name":"dev-1"`, `"name":"dev-1","soul":"developer"`, 1)
		w.refused(w.asks(ctx, extra), awid.MachineActMalformed)
	})
	t.Run("not_this_machine", func(t *testing.T) {
		w.refused(w.asks(ctx, w.signed(w.ownerKey, w.start(func(act map[string]any) { act["machine"] = another }))), awid.MachineActNotThisMachine)
	})
	t.Run("not_the_owner", func(t *testing.T) {
		w.refused(w.asks(ctx, w.signed(otherKey, w.start(func(act map[string]any) { act["owner"] = another }))), awid.MachineActNotTheOwner)
		// The machine itself is not its owner.
		w.refused(w.asks(ctx, w.signed(otherKey, w.start(func(act map[string]any) { act["owner"] = w.machineID }))), awid.MachineActNotTheOwner)
	})
	t.Run("signature_invalid", func(t *testing.T) {
		w.refused(w.asks(ctx, w.signed(otherKey, w.start(nil))), awid.MachineActSignatureInvalid)
		// The owner's signature of other bytes.
		changed := w.signed(w.ownerKey, w.start(nil))
		changed.Act = strings.Replace(changed.Act, `"dev-1"`, `"dev-2"`, 1)
		w.refused(w.asks(ctx, changed), awid.MachineActSignatureInvalid)
	})
	t.Run("owner_key_unavailable", func(t *testing.T) {
		// The registry cannot be read: the request for the owner's key is
		// cancelled before it is made.
		gone, cancel := context.WithCancel(ctx)
		cancel()
		fresh := *w.acts
		fresh.keys = nil
		given, _, err := fresh.answer(gone, w.signed(w.ownerKey, w.start(nil)))
		if err != nil {
			t.Fatal(err)
		}
		answer, err := awid.VerifyMachineActAnswer(given.Answer, given.Signature, w.machineKeyDID)
		if err != nil {
			t.Fatal(err)
		}
		w.refused(*answer, awid.MachineActOwnerKeyUnavailable)
	})
	t.Run("expired", func(t *testing.T) {
		signed := w.signed(w.ownerKey, w.start(nil))
		defer func() { w.acts.now = time.Now }()
		w.acts.now = func() time.Time { return time.Now().Add(2*time.Minute + awid.MachineActClockSkew) }
		w.refused(w.asks(ctx, signed), awid.MachineActExpired)
		// Made by a clock further ahead than the skew allows.
		w.acts.now = func() time.Time { return time.Now().Add(-awid.MachineActClockSkew - 2*time.Second) }
		w.refused(w.asks(ctx, signed), awid.MachineActExpired)
	})
	t.Run("team_not_allowed", func(t *testing.T) {
		w.refused(w.asks(ctx, w.signed(w.ownerKey, w.start(func(act map[string]any) { act["team_id"] = "sales:" + w.person.Domain }))), awid.MachineActTeamNotAllowed)
		w.refused(w.asks(ctx, w.signed(w.ownerKey, w.start(func(act map[string]any) { act["team_id"] = "crew:elsewhere.example" }))), awid.MachineActTeamNotAllowed)
		w.refused(w.asks(ctx, w.signed(w.ownerKey, w.stop(func(act map[string]any) { act["team_id"] = "sales:" + w.person.Domain }))), awid.MachineActTeamNotAllowed)
	})
	t.Run("already_running", func(t *testing.T) {
		w.status(w.here("dev-1", "developer", "codex", w.team(), true))
		defer w.status()
		w.refused(w.asks(ctx, w.signed(w.ownerKey, w.start(nil))), awid.MachineActAlreadyRunning)
	})
	t.Run("name_taken", func(t *testing.T) {
		defer w.status()
		for name, row := range map[string]map[string]any{
			"another soul":           w.here("dev-1", "reviewer", "codex", w.team(), false),
			"another harness":        w.here("dev-1", "developer", "claude", w.team(), false),
			"another team":           w.here("dev-1", "developer", "codex", "sales:"+w.person.Domain, false),
			"another machine's home": w.heldBy(another, "dev-1", "developer", "codex", w.team(), false),
			"another machine's run":  w.heldBy(another, "dev-1", "developer", "codex", w.team(), true),
		} {
			w.status(row)
			if answer := w.asks(ctx, w.signed(w.ownerKey, w.start(nil))); answer.Outcome != awid.MachineActRefused || answer.Code != awid.MachineActNameTaken || w.runs() != nil {
				t.Fatalf("%s: answered %+v", name, answer)
			}
		}
	})
	t.Run("not_running", func(t *testing.T) {
		defer w.status()
		w.refused(w.asks(ctx, w.signed(w.ownerKey, w.stop(nil))), awid.MachineActNotRunning)
		// One that is down is stopped all the same, so that it stays so.
		w.status(w.here("dev-1", "developer", "codex", w.team(), false))
		w.stopped("dev-1", false)
		if answer := w.asks(ctx, w.signed(w.ownerKey, w.stop(nil))); answer.Outcome != awid.MachineActRefused || answer.Code != awid.MachineActNotRunning {
			t.Fatalf("an agent that is down: %+v", answer)
		}
		if ran := w.runs(); len(ran) != 1 || !strings.HasSuffix(ran[0], ": stop dev-1 --json") {
			t.Fatalf("the framework was not told of the stop: %q", ran)
		}
		// Another machine's agent of that name is not this machine's to stop.
		w.status(w.heldBy(another, "dev-1", "developer", "codex", w.team(), true))
		w.refused(w.asks(ctx, w.signed(w.ownerKey, w.stop(nil))), awid.MachineActNotRunning)
	})

	// What the framework itself refuses before it creates anything is the
	// act's refusal, by the framework's own code.
	for code, refusal := range map[string]string{
		"E_SOUL_UNKNOWN": awid.MachineActSoulUnknown, "E_UNKNOWN_AGENT": awid.MachineActSoulUnknown, "E_SOUL_AMBIGUOUS": awid.MachineActSoulUnknown,
		"E_UNSUPPORTED_HARNESS": awid.MachineActHarnessUnsupported, "E_HARNESS_UNAVAILABLE": awid.MachineActHarnessUnsupported,
		"E_TEAM_UNKNOWN": awid.MachineActTeamNotAllowed, "E_TEAM_NOT_ELIGIBLE": awid.MachineActTeamNotAllowed, "E_TEAM_MEMBERSHIP": awid.MachineActTeamNotAllowed,
		"E_INSTANCE_NAME_TAKEN": awid.MachineActNameTaken,
	} {
		t.Run(code, func(t *testing.T) {
			w.refuses("spawn", code)
			answer := w.asks(ctx, w.signed(w.ownerKey, w.start(nil)))
			if answer.Outcome != awid.MachineActRefused || answer.Code != refusal || len(w.runs()) != 1 {
				t.Fatalf("answered %+v", answer)
			}
		})
	}
	t.Run("a start the framework fails is failed, by its code", func(t *testing.T) {
		w.refuses("spawn", "E_SPAWN_INCOMPLETE")
		if answer := w.asks(ctx, w.signed(w.ownerKey, w.start(nil))); answer.Outcome != awid.MachineActFailed || answer.Code != "E_SPAWN_INCOMPLETE" || len(w.runs()) != 1 {
			t.Fatalf("answered %+v", answer)
		}
		w.answer("spawn.json", map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{"instance": "dev-1", "launched": false}})
		if answer := w.asks(ctx, w.signed(w.ownerKey, w.start(nil))); answer.Outcome != awid.MachineActFailed || answer.Code != machineActNotLaunched {
			t.Fatalf("a spawn that launched nothing answered %+v", answer)
		}
		w.runs()
		w.answer("spawn.json", map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{"instance": "dev-1", "launched": true}})
	})
}

// TestAStartSaysWhyItsSeatWasNotAdmitted: when a start fails and the seat's
// accept left, beside the act the machine handed it, the code of why the
// team's service did not admit it, the machine's answer is refused with that
// code, from a closed list. Anything else it left is a failure in the
// machine's own code, never passed on, and what it left is removed with the
// act.
func TestAStartSaysWhyItsSeatWasNotAdmitted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	w.refuses("spawn", "E_REQUIRED_HOOK_FAILED")
	entry := filepath.Join(w.answers, "seat-refusal")
	// started is a start whose seat's accept left what put puts at entry.
	started := func(put func()) awid.MachineActAnswer {
		t.Helper()
		if err := os.RemoveAll(entry); err != nil {
			t.Fatal(err)
		}
		put()
		done := make(chan awid.MachineActAnswer, 1)
		go func() { done <- w.asks(ctx, w.signed(w.ownerKey, w.start(nil))) }()
		var answer awid.MachineActAnswer
		select {
		case answer = <-done:
		case <-time.After(time.Minute):
			t.Fatal("the machine's answer waits on what the start left")
		}
		if remaining, err := os.ReadDir(w.acts.handedDir()); err != nil || len(remaining) != 0 {
			t.Fatalf("after the start the machine's handed acts hold %v (%v)", remaining, err)
		}
		return answer
	}
	left := func(what string) awid.MachineActAnswer {
		t.Helper()
		return started(func() { writeFileMode(t, entry, what, 0o600) })
	}
	for _, code := range []string{
		"malformed", "possession_unproved", "statement_stale", "not_the_bound_machine", "invitation_unknown", "commitment_mismatch", "invitation_already_accepted",
		"human_condition_mismatch", "team_not_in_service_custody", "name_taken", "seat_key_already_a_member", "invitation_expired", "invitation_revoked", seatAdmissionRefused,
	} {
		if answer := left(code + "\n"); answer.Outcome != awid.MachineActRefused || answer.Code != code {
			t.Fatalf("a seat refused %s: answered %+v", code, answer)
		}
	}
	// A seat whose request has no final answer: the machine's own code,
	// whose home is kept.
	if answer := left(machineActSeatUnsettled + "\n"); answer.Outcome != awid.MachineActFailed || answer.Code != machineActSeatUnsettled {
		t.Fatalf("a seat left unsettled: answered %+v", answer)
	}
	unexplained := func(what string, answer awid.MachineActAnswer) {
		t.Helper()
		if answer.Outcome != awid.MachineActFailed || answer.Code != machineActStartUnexplained {
			t.Fatalf("a start that left %s: answered %+v", what, answer)
		}
	}
	for _, other := range []string{"", "\n", "some_new_code\n", "name_taken\ninvitation_expired\n", "name_taken and more\n", " name_taken\n", "NAME_TAKEN\n", "name_taken\n\n", strings.Repeat("a", 4096)} {
		unexplained(fmt.Sprintf("%q", other), left(other))
	}
	// What is not the machine's own private regular file is not read: a
	// code anyone else can write, a link to one, a directory, and a pipe
	// nobody writes to, which holds nothing up.
	valid := filepath.Join(canonicalDir(t), "code")
	writeFileMode(t, valid, "name_taken\n", 0o600)
	unexplained("a code others can write", started(func() { writeFileMode(t, entry, "name_taken\n", 0o644) }))
	unexplained("a link to a code", started(func() {
		if err := os.Symlink(valid, entry); err != nil {
			t.Fatal(err)
		}
	}))
	unexplained("a directory", started(func() {
		if err := os.Mkdir(entry, 0o700); err != nil {
			t.Fatal(err)
		}
	}))
	unexplained("a pipe", started(func() {
		if err := syscall.Mkfifo(entry, 0o600); err != nil {
			t.Fatal(err)
		}
	}))
	if err := os.RemoveAll(entry); err != nil {
		t.Fatal(err)
	}
	// A start that left nothing, no home either, says so.
	if answer := w.asks(ctx, w.signed(w.ownerKey, w.start(nil))); answer.Outcome != awid.MachineActFailed || answer.Code != machineActStartLeftNothing {
		t.Fatalf("a start that left nothing: answered %+v", answer)
	}
	// What a start that worked left is nothing to the machine.
	w.answer("spawn.json", map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{"instance": "dev-1", "launched": true}})
	if err := os.Remove(filepath.Join(w.answers, "spawn.exit")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if answer := left("name_taken\n"); answer.Outcome != awid.MachineActStarted {
		t.Fatalf("a start that worked: answered %+v", answer)
	}
}

// TestAMachineRunsAnActOnce: the same act again is given the answer the
// machine kept, and nothing runs; other bytes under a request_id it has seen
// are refused replayed, by their own digest, and the first answer stays. What
// it has seen is on disk until the act has ended, so a restart changes none
// of it, and an answer is given again until the service has it.
func TestAMachineRunsAnActOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)

	act := w.start(nil)
	first := w.signed(w.ownerKey, act)
	started := w.asks(ctx, first)
	w.did(started, awid.MachineActStarted, "spawn developer --name dev-1 --harness codex --team crew --idempotency-key "+act["request_id"].(string)+" --owner-act HANDED --json")

	again := w.asks(ctx, first)
	if again != started || w.runs() != nil {
		t.Fatalf("the same act again answered %+v, first %+v", again, started)
	}
	// After a restart: another service, the same disk.
	restarted := *w.acts
	restarted.keys = nil
	kept, _, err := restarted.answer(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if answer, err := awid.VerifyMachineActAnswer(kept.Answer, kept.Signature, w.machineKeyDID); err != nil || *answer != started || w.runs() != nil {
		t.Fatalf("after a restart the same act answered %+v, %v", answer, err)
	}

	// The owner's own signature of other bytes under that request_id.
	other := w.start(func(a map[string]any) { a["request_id"] = act["request_id"]; a["name"] = "dev-2" })
	replayed := w.asks(ctx, w.signed(w.ownerKey, other))
	w.refused(replayed, awid.MachineActReplayed)
	if replayed.ActSHA256 == started.ActSHA256 {
		t.Fatal("the replay's answer names the first act's bytes")
	}
	if still := w.asks(ctx, first); still != started {
		t.Fatalf("the first answer became %+v", still)
	}

	// A forged act under a request_id nobody has used does not use it up.
	_, forger, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	next := w.start(nil)
	w.refused(w.asks(ctx, w.signed(forger, next)), awid.MachineActSignatureInvalid)
	w.did(w.asks(ctx, w.signed(w.ownerKey, next)), awid.MachineActStarted,
		"spawn developer --name dev-1 --harness codex --team crew --idempotency-key "+next["request_id"].(string)+" --owner-act HANDED --json")

	// Both answers wait for the service, and one it confirms waits no more.
	waiting, err := w.acts.unconfirmed()
	if err != nil || len(waiting) != 2 {
		t.Fatalf("%d answers wait, %v", len(waiting), err)
	}
	if err := w.acts.confirm([]string{act["request_id"].(string), newActID(w.t), "../escape"}); err != nil {
		t.Fatal(err)
	}
	if waiting, err = w.acts.unconfirmed(); err != nil || len(waiting) != 1 {
		t.Fatalf("after one was confirmed %d answers wait, %v", len(waiting), err)
	}
	if only, err := awid.VerifyMachineActAnswer(waiting[0].Answer, waiting[0].Signature, w.machineKeyDID); err != nil || only.RequestID != next["request_id"] {
		t.Fatalf("the answer that waits is %+v, %v", only, err)
	}
	// A confirmed act is still one the machine has seen.
	if still := w.asks(ctx, first); still != started || w.runs() != nil {
		t.Fatalf("a confirmed act again answered %+v", still)
	}

	// Once an act has ended, with its skew and the minute the service may
	// still ask for its answer, the machine forgets it.
	files := func() int {
		entries, err := os.ReadDir(w.acts.seen)
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	if err := w.acts.forget(); err != nil || files() != 2 {
		t.Fatalf("forgot acts that have not ended: %d kept, %v", files(), err)
	}
	w.acts.now = func() time.Time {
		return time.Now().Add(2*time.Minute + awid.MachineActClockSkew + machineActAnswerKept + time.Second)
	}
	if err := w.acts.forget(); err != nil || files() != 0 {
		t.Fatalf("kept %d acts that have ended, %v", files(), err)
	}
	if waiting, err = w.acts.unconfirmed(); err != nil || len(waiting) != 0 {
		t.Fatalf("%d answers of ended acts wait, %v", len(waiting), err)
	}
}

// An act interrupted between the machine's record of it and its answer is
// not run again: the machine answers that it was interrupted.
func TestAMachineDoesNotRunAnInterruptedActAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	act := w.start(nil)
	signed := w.signed(w.ownerKey, act)
	read, err := awid.ReadMachineAct([]byte(awid.MachineActPrefix + signed.Act))
	if err != nil {
		t.Fatal(err)
	}
	if _, fresh, err := w.acts.see(read); err != nil || !fresh {
		t.Fatalf("see: %v, %v", fresh, err)
	}
	answer := w.asks(ctx, signed)
	if answer.Outcome != awid.MachineActFailed || answer.Code != machineActInterrupted || w.runs() != nil {
		t.Fatalf("answered %+v", answer)
	}
	if again := w.asks(ctx, signed); again != answer {
		t.Fatalf("answered %+v, then %+v", answer, again)
	}
}

// reads is how many times the framework's status was read since the last
// call.
func (w *actWorld) reads() int {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.answers, "reads"))
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(w.answers, "reads")); err != nil {
		w.t.Fatal(err)
	}
	return strings.Count(string(data), "status")
}

// describes asks the machine what it runs and offers, with a key of the
// page's own, and opens the answer's sealed body with it.
func (w *actWorld) describes(ctx context.Context) (awid.MachineActAnswer, map[string]any) {
	w.t.Helper()
	page, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		w.t.Fatal(err)
	}
	act := w.act("machine.describe", map[string]any{"reply_key": base64.RawStdEncoding.EncodeToString(page.PublicKey().Bytes())}, nil)
	answer := w.asks(ctx, w.signed(w.ownerKey, act))
	if answer.Sealed == "" {
		return answer, nil
	}
	binding := awid.MachineActSeal{ToPage: true, Machine: w.machineID, Owner: w.person.Person.StableID, Act: "machine.describe", RequestID: act["request_id"].(string)}
	body, err := awid.OpenMachineAct(page, binding, answer.Sealed)
	if err != nil {
		w.t.Fatalf("the sealed body does not open for its act: %v", err)
	}
	// Sealed to this act alone: not to another request_id.
	binding.RequestID = newActID(w.t)
	if _, err := awid.OpenMachineAct(page, binding, answer.Sealed); err == nil {
		w.t.Fatal("the sealed body opens for another act")
	}
	described, err := strictjson.ParseCanonicalObject(body)
	if err != nil {
		w.t.Fatalf("the body is not canonical JSON: %v\n%s", err, body)
	}
	return answer, described
}

// TestAMachineDescribesWhatItRunsAndOffers: its owner's page asks, and the
// machine answers, sealed to the page's key, with the agents it started and
// the souls it can start; it reads, and never runs, the framework, at most
// once a second for one owner.
func TestAMachineDescribesWhatItRunsAndOffers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	other, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	w.acts.now = func() time.Time { return clock }
	w.reads()

	w.status(w.here("dev-1", "developer", "codex", w.team(), true), w.here("dev-2", "developer", "codex", w.team(), false),
		w.heldBy(awid.ComputeStableID(other), "theirs", "developer", "codex", w.team(), true))
	answer, described := w.describes(ctx)
	if answer.Outcome != awid.MachineActAnswered || answer.Code != "" {
		t.Fatalf("answered %+v", answer)
	}
	want := map[string]any{
		"agents": []any{
			map[string]any{"name": "dev-1", "soul": "developer", "harness": "codex", "team_id": w.team(), "running": true},
			map[string]any{"name": "dev-2", "soul": "developer", "harness": "codex", "team_id": w.team(), "running": false},
		},
		// A soul's harness the framework here does not know is not offered,
		// and a soul no team offers is not listed.
		"souls": []any{
			// Every harness a start of the soul takes here: the soul's own
			// first, then the framework's others in its order, each only if
			// the framework's preview of that start takes it. A soul whose
			// own harness the framework does not know takes none, and is
			// not asked about.
			map[string]any{"soul": "developer", "harnesses": []any{"codex", "pi", "claude"}, "team_ids": []any{w.team(), "main:" + w.person.Domain}},
			map[string]any{"soul": "oddity", "harnesses": []any{}, "team_ids": []any{w.team()}},
			map[string]any{"soul": "pinned", "harnesses": []any{"claude"}, "team_ids": []any{w.team()}},
			map[string]any{"soul": "reviewer", "harnesses": []any{"claude", "pi", "codex"}, "team_ids": []any{w.team()}},
		},
	}
	if !reflect.DeepEqual(described, want) {
		t.Fatalf("described %v, want %v", described, want)
	}
	if ran := w.runs(); ran != nil || w.reads() != 1 {
		t.Fatalf("a describe ran %q", ran)
	}
	// It asked the framework about each harness of each soul a start could
	// name, the soul's own first, and about no other soul.
	asked, err := os.ReadFile(filepath.Join(w.answers, "previews"))
	if want := "developer codex\ndeveloper pi\ndeveloper claude\ndeveloper antigravity\n" +
		"pinned claude\npinned pi\npinned codex\npinned antigravity\n" +
		"reviewer claude\nreviewer pi\nreviewer codex\nreviewer antigravity\n"; err != nil || string(asked) != want {
		t.Fatalf("a describe asked for the previews %q (%v), want %q", asked, err, want)
	}

	// Within the second the framework is not read again, and each act gets
	// what was last read, sealed to its own key.
	w.status()
	if _, again := w.describes(ctx); !reflect.DeepEqual(again, want) || w.reads() != 0 {
		t.Fatalf("within the second described %v", again)
	}
	clock = clock.Add(time.Second + time.Millisecond)
	if _, later := w.describes(ctx); len(later["agents"].([]any)) != 0 || w.reads() != 1 {
		t.Fatalf("after the second described %v", later)
	}

	// A preview the framework did not answer is not a harness it refuses:
	// nothing is described, no further preview is started, and nothing is
	// kept for the next describe. So is a refusal that is not about the
	// launch.
	asks := func() string {
		t.Helper()
		asked, err := os.ReadFile(filepath.Join(w.answers, "previews"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(w.answers, "previews")); err != nil {
			t.Fatal(err)
		}
		return string(asked)
	}
	asks()
	for name, unanswered := range map[string]string{
		"gave no answer":                 "not JSON\n",
		"refused for another reason":     `{"schemaVersion":1,"ok":false,"error":{"code":"E_WORKSPACE_SCHEMA","message":"broken"}}` + "\n",
		"said neither taken nor why not": `{"schemaVersion":1,"ok":false}` + "\n",
	} {
		clock = clock.Add(2 * time.Second)
		writeFileMode(t, filepath.Join(w.answers, "preview-developer-pi.json"), unanswered, 0o644)
		if answer, _ := w.describes(ctx); answer.Outcome != awid.MachineActFailed || answer.Code != awid.MachineActStatusUnavailable || answer.Sealed != "" {
			t.Fatalf("with a preview that %s answered %+v", name, answer)
		}
		if asked := asks(); asked != "developer codex\ndeveloper pi\n" {
			t.Fatalf("after a preview that %s the machine asked %q", name, asked)
		}
	}
	if err := os.Remove(filepath.Join(w.answers, "preview-developer-pi.json")); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(2 * time.Second)
	if _, whole := w.describes(ctx); !reflect.DeepEqual(whole["souls"], want["souls"]) {
		t.Fatalf("once every preview answers described the souls %v", whole["souls"])
	}

	// A status that cannot be read is not "no agents".
	clock = clock.Add(2 * time.Second)
	writeFileMode(t, filepath.Join(w.answers, "status.json"), "not JSON\n", 0o644)
	if answer, _ := w.describes(ctx); answer.Outcome != awid.MachineActFailed || answer.Code != awid.MachineActStatusUnavailable || answer.Sealed != "" {
		t.Fatalf("with no readable status answered %+v", answer)
	}
	// More than a body holds is not given in part.
	clock = clock.Add(2 * time.Second)
	many := make([]map[string]any, 0, 700)
	for i := 0; i < 700; i++ {
		many = append(many, w.here(fmt.Sprintf("dev-%03d-%s", i, strings.Repeat("x", 40)), "developer", "codex", w.team(), true))
	}
	w.status(many...)
	if answer, _ := w.describes(ctx); answer.Outcome != awid.MachineActFailed || answer.Code != awid.MachineActTooLarge || answer.Sealed != "" {
		t.Fatalf("with more than a body holds answered %+v", answer)
	}
	if ran := w.runs(); ran != nil {
		t.Fatalf("describes ran %q", ran)
	}
}

// A machine whose record names no organisation's directory yet has no agent:
// a stop is refused once every other check has passed, and kept as any act
// is, and a describe says why it lists nothing. (A start makes the directory:
// TestAMachineMakesTheDirectoryItsOwnersFirstStartRunsIn.)
func TestAMachineWithNoOrganisationDirectoryRunsNoAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	w.acts.directory = ""
	w.reads()

	stop := w.signed(w.ownerKey, w.stop(nil))
	refused := w.asks(ctx, stop)
	w.refused(refused, awid.MachineActNoOrganizationDirectory)
	if again := w.asks(ctx, stop); again != refused {
		t.Fatalf("the same act again answered %+v, first %+v", again, refused)
	}
	// Every other check comes first.
	_, forger, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	w.refused(w.asks(ctx, w.signed(forger, w.stop(nil))), awid.MachineActSignatureInvalid)

	answer, described := w.describes(ctx)
	if answer.Outcome != awid.MachineActAnswered || !reflect.DeepEqual(described, map[string]any{"agents": []any{}, "souls": []any{}, "reason": awid.MachineActNoOrganizationDirectory}) {
		t.Fatalf("described %+v %v", answer, described)
	}
	if w.reads() != 0 || w.runs() != nil {
		t.Fatal("a machine with no directory ran its framework")
	}
}

// TestAMachineStartsOnlyForAMemberOfTheTeam: a start is its owner's, and the
// machine starts nothing until it has itself proved the owner a member of
// the team now, from the certificate the service gave with the act: read
// against the team's registry and the owner's, never believed.
func TestAMachineStartsOnlyForAMemberOfTheTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	notAllowed := func(name string, signed signedMachineAct, check string) {
		t.Helper()
		answer := w.asks(ctx, signed)
		if answer.Outcome != awid.MachineActRefused || answer.Code != awid.MachineActTeamNotAllowed || answer.Check != check {
			t.Fatalf("%s: answered %s %s (%s), want refused team_not_allowed (%s)", name, answer.Outcome, answer.Code, answer.Check, check)
		}
		if ran := w.runs(); ran != nil {
			t.Fatalf("%s: ran %q", name, ran)
		}
	}
	with := func(membership string) signedMachineAct {
		signed := w.signed(w.ownerKey, w.start(nil))
		signed.Membership = membership
		return signed
	}

	notAllowed("no membership", with(""), "membership_missing")
	notAllowed("bytes that are no certificate", with("bm90IGEgY2VydGlmaWNhdGU"), "handback_invalid")
	// Another member's certificate of the same team: the team's own reader.
	path, err := awconfig.TeamCertificatePathFromIdentityHome(w.world.binding.Team.ReaderHome, w.team())
	if err != nil {
		t.Fatal(err)
	}
	reader, err := awid.LoadTeamCertificate(path)
	if err != nil {
		t.Fatal(err)
	}
	other, err := awid.EncodeTeamCertificateHeader(reader)
	if err != nil {
		t.Fatal(err)
	}
	notAllowed("another member's certificate", with(other), "member_mismatch")
	// The owner's certificate, for a start in another team.
	sales := w.signed(w.ownerKey, w.start(func(act map[string]any) { act["team_id"] = "sales:" + w.world.op.domain }))
	notAllowed("a certificate of another team", sales, "handback_mismatch")

	// The owner's own certificate starts the agent.
	started := w.start(nil)
	w.did(w.asks(ctx, w.signed(w.ownerKey, started)), awid.MachineActStarted,
		"spawn developer --name dev-1 --harness codex --team crew --idempotency-key "+started["request_id"].(string)+" --owner-act HANDED --json")

	// Once the team removes the owner, the same certificate starts nothing.
	if _, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.world.op.home), teamRemoveMemberRequest{
		Team: "crew", Namespace: w.world.op.domain, CertificateID: w.world.handback.CertificateID, Registry: w.world.op.pin(t),
	}, w.world.op.stack.TXTResolver()); err != nil {
		t.Fatalf("remove the owner from the team: %v", err)
	}
	notAllowed("a revoked certificate", with(w.membership), "certificate_revoked")
}

// An owner whose ID is revoked starts nothing, though their certificate in
// the team still reads active at its registry: an ID's revocation ends the
// standing of what it holds and leaves each certificate's own status as it
// was (aweb-adyx.51).
func TestAMachineStartsNothingForAnOwnerWhoseIDIsRevoked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	clock := time.Now()
	w.acts.now = func() time.Time { return clock }
	// The owner's key is read, and kept for its minute.
	w.status(w.here("dev-1", "developer", "codex", w.team(), true))
	w.did(w.asks(ctx, w.signed(w.ownerKey, w.stop(nil))), awid.MachineActStopped, "stop dev-1 --json")

	dir, err := awconfig.HumanRecordDir(w.world.op.domain, w.person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil || installed == nil {
		t.Fatalf("the person's chain: %v", err)
	}
	head := leafIDOfChain(t, installed.Bundle)
	registry := w.world.op.registry(t)
	if _, err := registry.RevokeIDCertificateAt(ctx, w.world.op.stack.RegistryURL, w.world.op.domain, w.person.Person.StableID, awid.KeySigner(w.world.op.controller), &head, nil); err != nil {
		t.Fatalf("revoke the owner: %v", err)
	}
	status, err := registry.GetTeamCertificateStatus(ctx, w.world.op.pin(t), w.world.op.domain, "crew", w.world.handback.CertificateID)
	if err != nil || status.Status != "active" {
		t.Fatalf("the certificate's own status: %+v, %v", status, err)
	}
	// Within that minute a start still reads the owner's standing anew.
	w.status()
	answer := w.asks(ctx, w.signed(w.ownerKey, w.start(nil)))
	if answer.Outcome != awid.MachineActRefused || answer.Code != awid.MachineActTeamNotAllowed || answer.Check != machineActOwnerNotCurrent {
		t.Fatalf("answered %+v", answer)
	}
	if ran := w.runs(); ran != nil {
		t.Fatalf("ran %q", ran)
	}
	// Past it, no act of a revoked owner's passes: not a stop, not a read.
	clock = clock.Add(machineActOwnerKeyKept + time.Second)
	w.status(w.here("dev-1", "developer", "codex", w.team(), true))
	w.reads()
	w.refused(w.asks(ctx, w.signed(w.ownerKey, w.stop(nil))), awid.MachineActOwnerKeyUnavailable)
	if answer, _ := w.describes(ctx); answer.Outcome != awid.MachineActRefused || answer.Code != awid.MachineActOwnerKeyUnavailable || w.reads() != 0 {
		t.Fatalf("a revoked owner's describe answered %+v", answer)
	}
	w.refused(w.asks(ctx, w.signed(w.ownerKey, w.start(nil))), awid.MachineActOwnerKeyUnavailable)
}

// A machine nobody has sat at has no organisation's directory. Its owner's
// first start for a team makes one, in the home, with the definition a join
// leaves a person, and the agent starts there; the machine's record of it is
// written. A definition that is there and is the person's own is never
// changed: a team it does not list is refused, and nothing runs.
func TestAMachineMakesTheDirectoryItsOwnersFirstStartRunsIn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	userHome := func(t *testing.T) string {
		t.Helper()
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		return home
	}

	t.Run("no directory yet", func(t *testing.T) {
		w := newActWorld(t, ctx)
		home := userHome(t)
		label, _, _ := strings.Cut(w.world.op.domain, ".")
		made := filepath.Join(home, label)
		var recorded []string
		w.acts.directory, w.acts.record = "", func(directory string) error { recorded = append(recorded, directory); return nil }
		// A stop has nothing to stop, and makes nothing.
		w.refused(w.asks(ctx, w.signed(w.ownerKey, w.stop(nil))), awid.MachineActNoOrganizationDirectory)
		if _, err := os.Stat(made); !os.IsNotExist(err) {
			t.Fatalf("a stop made %s: %v", made, err)
		}
		// Nor does a start whose owner is not proved a member.
		unproved := w.signed(w.ownerKey, w.start(nil))
		unproved.Membership = ""
		w.refused(w.asks(ctx, unproved), awid.MachineActTeamNotAllowed)
		if _, err := os.Stat(made); !os.IsNotExist(err) {
			t.Fatalf("an unproved start made %s: %v", made, err)
		}

		act := w.start(nil)
		w.did(w.asks(ctx, w.signed(w.ownerKey, act)), awid.MachineActStarted,
			"spawn developer --name dev-1 --harness codex --team crew --idempotency-key "+act["request_id"].(string)+" --owner-act HANDED --json")
		if w.acts.directory != made || len(recorded) != 1 || recorded[0] != made {
			t.Fatalf("it runs in %s and recorded %q, want %s", w.acts.directory, recorded, made)
		}
		definition, err := os.ReadFile(filepath.Join(made, orgDefinitionFile))
		if err != nil || !bytes.Equal(definition, orgcreate.TeamsDefinition(label, w.world.op.domain, "crew")) || !machineMadeDefinition(made) {
			t.Fatalf("its definition: %v\n%s", err, definition)
		}
		// The next start runs in the same place, and records nothing new.
		w.status(w.here("dev-1", "developer", "codex", w.team(), false))
		w.did(w.asks(ctx, w.signed(w.ownerKey, w.start(nil))), awid.MachineActStarted, "start dev-1 --json")
		if len(recorded) != 1 {
			t.Fatalf("recorded %q", recorded)
		}
	})

	t.Run("the person's own definition there", func(t *testing.T) {
		w := newActWorld(t, ctx)
		home := userHome(t)
		label, _, _ := strings.Cut(w.world.op.domain, ".")
		own := filepath.Join(home, label)
		theirs := "organization: " + w.world.op.domain + "\nteams:\n  sales: {souls: [seller]}\n"
		if err := os.MkdirAll(own, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, filepath.Join(own, orgDefinitionFile), theirs, 0o644)
		w.acts.directory, w.acts.record = "", func(string) error { t.Fatal("recorded a directory"); return nil }
		w.refused(w.asks(ctx, w.signed(w.ownerKey, w.start(nil))), codeDefinitionTeamUnlisted)
		if held, err := os.ReadFile(filepath.Join(own, orgDefinitionFile)); err != nil || string(held) != theirs || machineMadeDefinition(own) {
			t.Fatalf("the person's definition is now %q, %v", held, err)
		}
	})
}

// TestAFailedStartSaysWhatItLeft: after a start that failed the machine
// looks at what is there. Nothing left answers that pressing Start again can
// work; a home the framework kept, on the framework's word that this start
// left it, answers what holds its name, and the machine records that the
// home is its own failed start's. A home of that name another start kept is
// never recorded.
func TestAFailedStartSaysWhatItLeft(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	is := func(what, outcome, code string, answer awid.MachineActAnswer) {
		t.Helper()
		if answer.Outcome != outcome || answer.Code != code {
			t.Fatalf("a start that left %s: answered %+v, want %s %s", what, answer, outcome, code)
		}
	}
	failed := func(what, code string, answer awid.MachineActAnswer) {
		t.Helper()
		is(what, awid.MachineActFailed, code, answer)
	}
	records := func() []string {
		t.Helper()
		entries, err := os.ReadDir(w.acts.keptDir())
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return names
	}
	w.refuses("spawn", "E_REQUIRED_HOOK_FAILED")
	failed("nothing", machineActStartLeftNothing, w.asks(ctx, w.signed(w.ownerKey, w.start(nil))))
	if held := records(); held != nil {
		t.Fatalf("a start that left nothing is recorded as %v", held)
	}
	// Another code of the framework's with nothing left is given as it is.
	w.refuses("spawn", "E_SOUL_UNREADABLE")
	failed("nothing, by the framework's own code", "E_SOUL_UNREADABLE", w.asks(ctx, w.signed(w.ownerKey, w.start(nil))))

	// A home of that name kept by another start, which took the name while
	// this one ran: the framework says this run made nothing, and the
	// machine records nothing as its own.
	another := kept(w.machineID, "dev-1", "binding-of-another", "seat_member", "another-start", false)
	w.status()
	w.refuses("spawn", "E_INSTANCE_NAME_TAKEN")
	w.then("spawn", another)
	is("another start's home, which took the name", awid.MachineActRefused, awid.MachineActNameTaken, w.asks(ctx, w.signed(w.ownerKey, w.start(nil))))
	// A failure of this start that did leave something the framework could
	// not take back, where the home then listed under the name is of
	// another start, by the key in its marker: a replacement's home is not
	// this start's.
	w.status()
	w.refuses("spawn", "E_REQUIRED_HOOK_FAILED")
	w.then("spawn", another)
	failed("something, where another start's home has the name", "E_REQUIRED_HOOK_FAILED", w.asks(ctx, w.signed(w.ownerKey, w.start(nil))))
	// A home whose marker names no start: one the framework kept on a
	// retire, or by a version that does not say.
	for what, change := range map[string]func(map[string]any){
		"no start":            func(marker map[string]any) { delete(marker, "spawn") },
		"a start with no key": func(marker map[string]any) { marker["spawn"].(map[string]any)["idempotencyKey"] = nil },
		"another instance":    func(marker map[string]any) { marker["instance"] = "dev-2" },
	} {
		act := w.start(nil)
		row := kept(w.machineID, "dev-1", "binding-1", "seat_member", act["request_id"].(string), false)
		change(row["rollbackIncomplete"].(map[string]any))
		w.status()
		w.refuses("spawn", "E_REQUIRED_HOOK_FAILED")
		w.then("spawn", row)
		failed("a home whose marker names "+what, "E_REQUIRED_HOOK_FAILED", w.asks(ctx, w.signed(w.ownerKey, act)))
	}
	if held := records(); held != nil {
		t.Fatalf("a home another start kept is recorded as %v", held)
	}

	for reason, code := range map[string]string{
		"seat_member":              machineActSeatNotReleased,
		"seat_admission_unsettled": machineActSeatUnsettled,
		"something-new":            machineActStartHomeKept,
		"":                         machineActStartHomeKept,
	} {
		w.status()
		w.refuses("spawn", "E_REQUIRED_HOOK_FAILED")
		act := w.start(nil)
		w.then("spawn", kept(w.machineID, "dev-1", "binding-1", reason, act["request_id"].(string), false))
		failed("a home kept for "+reason, code, w.asks(ctx, w.signed(w.ownerKey, act)))
		path := filepath.Join(w.acts.keptDir(), "dev-1.json")
		data, err := readSeatBindingPrivateFileBytes(path, 4096)
		var record keptStart
		if err != nil || json.Unmarshal(data, &record) != nil || record.RequestID != act["request_id"] || record.Name != "dev-1" || record.BindingID != "binding-1" {
			t.Fatalf("the record of a home kept for %q is %s (%v)", reason, data, err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	// The seat's own word, where it left one, is still the answer, and the
	// home it names kept is recorded all the same.
	w.status()
	unsettled := w.start(nil)
	w.then("spawn", kept(w.machineID, "dev-1", "binding-1", "seat_admission_unsettled", unsettled["request_id"].(string), false))
	writeFileMode(t, filepath.Join(w.answers, "seat-refusal"), machineActSeatUnsettled+"\n", 0o600)
	failed("its seat unsettled", machineActSeatUnsettled, w.asks(ctx, w.signed(w.ownerKey, unsettled)))
	if held := records(); !reflect.DeepEqual(held, []string{"dev-1.json"}) {
		t.Fatalf("a start whose seat is unsettled is recorded as %v", held)
	}
}

// TestAStartClearsOnlyTheHomeItsOwnFailedStartLeft: a Start of a name held by
// the home of a start of this machine's that did not complete retires that
// home first, with the framework's own retire applied under the plan the
// machine checked the home in, and goes on as new on the receipt of that
// retire. Anything but that receipt leaves the home, runs no start and
// answers what holds the name. A home that ever ran, one of another start,
// one a person stopped and one the machine has no record for are left alone.
func TestAStartClearsOnlyTheHomeItsOwnFailedStartLeft(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	record := filepath.Join(w.acts.keptDir(), "dev-1.json")
	// fails is a start of dev-1 that failed and left its home kept.
	// It answers the start's request id, which the framework's marker of
	// the home carries.
	fails := func(binding string) string {
		t.Helper()
		w.status()
		w.refuses("spawn", "E_REQUIRED_HOOK_FAILED")
		act := w.start(nil)
		start := act["request_id"].(string)
		w.then("spawn", kept(w.machineID, "dev-1", binding, "seat_member", start, false))
		if answer := w.asks(ctx, w.signed(w.ownerKey, act)); answer.Outcome != awid.MachineActFailed || answer.Code != machineActSeatNotReleased {
			t.Fatalf("a start that left its home: answered %+v", answer)
		}
		for _, name := range []string{"spawn.exit", "spawn.then-status.json"} {
			if err := os.Remove(filepath.Join(w.answers, name)); err != nil {
				t.Fatal(err)
			}
		}
		w.answer("spawn.json", map[string]any{"schemaVersion": 1, "ok": true, "result": map[string]any{"launched": true}})
		w.runs()
		return start
	}
	// ran is the framework's runs since the last look: each verb with its
	// first argument, and the whole line of the retire that was applied.
	ran := func() (verbs []string, retire string) {
		t.Helper()
		for _, line := range w.runs() {
			_, args, _ := strings.Cut(line, ": ")
			words := strings.SplitN(args, " ", 3)
			verbs = append(verbs, words[0]+" "+words[1])
			if words[0] == "retire" {
				retire = args
			}
		}
		return verbs, retire
	}
	// receipt is the framework's receipt of a retire of dev-1 that removed
	// its home, applied under revision and key.
	receipt := func(revision, key string) map[string]any {
		return map[string]any{"retired": "dev-1", "agent": "developer", "removedDir": true, "planRevision": revision, "idempotencyKey": key, "replayed": false}
	}
	retires := func(answer map[string]any, exit string) {
		t.Helper()
		w.answer("retire.json", answer)
		writeFileMode(t, filepath.Join(w.answers, "retire.exit"), exit+"\n", 0o644)
	}

	// The retire's receipt: the start goes on as new.
	first := fails("binding-1")
	w.plans("plan-1", keptMarker(w.machineID, "dev-1", "binding-1", "seat_member", first, false))
	act := w.start(nil)
	retires(receipt("plan-1", act["request_id"].(string)), "0")
	w.then("retire")
	if answer := w.asks(ctx, w.signed(w.ownerKey, act)); answer.Outcome != awid.MachineActStarted {
		t.Fatalf("a start over its own failed start's home: answered %+v", answer)
	}
	verbs, retire := ran()
	if want := "retire dev-1 --plan-revision plan-1 --idempotency-key " + act["request_id"].(string) + " --json"; !reflect.DeepEqual(verbs, []string{"plan dev-1", "retire dev-1", "spawn developer"}) || retire != want {
		t.Fatalf("a start over its own failed start's home ran %q, its retire %q, want %q", verbs, retire, want)
	}
	if _, err := os.Lstat(record); !os.IsNotExist(err) {
		t.Fatalf("the record of a home that is gone remains (%v)", err)
	}
	if err := os.Remove(filepath.Join(w.answers, "retire.then-status.json")); err != nil {
		t.Fatal(err)
	}

	// Anything but that receipt: no start is run, the record stays, and the
	// answer says what holds the name, or that the framework did not say.
	second := fails("binding-2")
	marker := keptMarker(w.machineID, "dev-1", "binding-2", "seat_member", second, false)
	w.plans("plan-2", marker)
	still := kept(w.machineID, "dev-1", "binding-2", "seat_admission_unsettled", second, false)
	refusal := func(code string) map[string]any {
		return map[string]any{"schemaVersion": 1, "ok": false, "error": map[string]any{"code": code, "message": code}}
	}
	incomplete := map[string]any{"retired": "dev-1", "removedDir": false, "rollbackIncomplete": []any{"retire hook aweb.messaging: reported incomplete cleanup (seat_member)"}, "retainedHome": "/somewhere/dev-1"}
	for _, not := range []struct {
		what   string
		answer func(key string) map[string]any
		exit   string
		after  []map[string]any
		code   string
	}{
		{"whose plan is no longer the home's", func(string) map[string]any { return refusal("E_PLAN_STALE") }, "1", []map[string]any{still}, machineActSeatUnsettled},
		{"whose retire did not complete", func(string) map[string]any { return incomplete }, "1", []map[string]any{still}, machineActSeatUnsettled},
		{"whose retire failed, with no home listed after", func(string) map[string]any { return refusal("E_LIFECYCLE_FAILED") }, "1", nil, machineActUnanswered},
		{"whose retire said nothing, with no home listed after", func(string) map[string]any { return map[string]any{} }, "0", nil, machineActUnanswered},
		{"whose retire's receipt is of another key", func(string) map[string]any { return receipt("plan-2", "another-key") }, "0", nil, machineActUnanswered},
		{"whose retire's receipt is of another plan", func(key string) map[string]any { return receipt("plan-9", key) }, "0", nil, machineActUnanswered},
		{"whose retire's receipt is of another name", func(key string) map[string]any {
			other := receipt("plan-2", key)
			other["retired"] = "dev-2"
			return other
		}, "0", nil, machineActUnanswered},
		{"whose retire's receipt exits unsuccessfully", func(key string) map[string]any { return receipt("plan-2", key) }, "1", nil, machineActUnanswered},
	} {
		w.status(kept(w.machineID, "dev-1", "binding-2", "seat_member", second, false))
		act := w.start(nil)
		retires(not.answer(act["request_id"].(string)), not.exit)
		w.then("retire", not.after...)
		if answer := w.asks(ctx, w.signed(w.ownerKey, act)); answer.Outcome != awid.MachineActFailed || answer.Code != not.code {
			t.Fatalf("a start over a home %s: answered %+v, want failed %s", not.what, answer, not.code)
		}
		if verbs, _ := ran(); !reflect.DeepEqual(verbs, []string{"plan dev-1", "retire dev-1"}) {
			t.Fatalf("a start over a home %s ran %q", not.what, verbs)
		}
		if _, err := os.Lstat(record); err != nil {
			t.Fatalf("a start over a home %s: its record: %v", not.what, err)
		}
	}
	for _, name := range []string{"retire.then-status.json", "retire.exit"} {
		if err := os.Remove(filepath.Join(w.answers, name)); err != nil {
			t.Fatal(err)
		}
	}
	retires(receipt("plan-2", "any"), "0")

	// Left alone, each with the machine's record of binding-2 in place and
	// a retire that would answer: the plan is read, and nothing is run.
	alone := func(what string, row map[string]any, plan func(), outcome, code string, want []string) {
		t.Helper()
		w.status(row)
		plan()
		if answer := w.asks(ctx, w.signed(w.ownerKey, w.start(nil))); answer.Outcome != outcome || answer.Code != code {
			t.Fatalf("a start over %s: answered %+v", what, answer)
		}
		if verbs, _ := ran(); !reflect.DeepEqual(verbs, want) {
			t.Fatalf("a start over %s ran %q", what, verbs)
		}
	}
	own := kept(w.machineID, "dev-1", "binding-2", "seat_member", second, false)
	planned := func(marker map[string]any) func() { return func() { w.plans("plan-3", marker) } }
	for what, marker := range map[string]map[string]any{
		// A launch was sent, whatever came of it: the home may have run.
		"a home whose start sent a launch": keptMarker(w.machineID, "dev-1", "binding-2", "seat_member", second, true),
		// The framework does not say whether one was: not known never to
		// have run.
		"a home whose marker does not say whether a launch was sent": func() map[string]any {
			other := keptMarker(w.machineID, "dev-1", "binding-2", "seat_member", second, false)
			delete(other["spawn"].(map[string]any), "launchDispatched")
			return other
		}(),
		"a home whose marker names no start": func() map[string]any {
			other := keptMarker(w.machineID, "dev-1", "binding-2", "seat_member", second, false)
			delete(other, "spawn")
			return other
		}(),
		// The same seat, and another start's key: a replacement.
		"a home of another start":          keptMarker(w.machineID, "dev-1", "binding-2", "seat_member", "another-start", false),
		"a home of another seat":           keptMarker(w.machineID, "dev-1", "binding-3", "seat_member", second, false),
		"a home of another machine's seat": keptMarker("did:aw:another", "dev-1", "binding-2", "seat_member", second, false),
		"a home whose marker names another": func() map[string]any {
			other := keptMarker(w.machineID, "dev-1", "binding-2", "seat_member", second, false)
			other["instance"] = "dev-2"
			return other
		}(),
		// The status listed the machine's own kept home, and the home the
		// plan is of is not kept: another took the name in between.
		"a home that is no longer the kept one": nil,
	} {
		alone(what, own, planned(marker), awid.MachineActRefused, awid.MachineActNameTaken, []string{"plan dev-1"})
	}
	alone("a home whose plan cannot be read", own, func() {
		w.answer("retire-plan.json", refusal("E_LIFECYCLE_FAILED"))
	}, awid.MachineActRefused, awid.MachineActNameTaken, []string{"plan dev-1"})
	// An agent a person stopped has no kept home: it is started, never
	// retired, whatever the machine recorded of its name.
	alone("an agent a person stopped", w.here("dev-1", "developer", "codex", w.team(), false), planned(marker), awid.MachineActStarted, "", []string{"start dev-1"})
	// And a kept home the machine has no record for.
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	alone("a home it has no record for", own, planned(marker), awid.MachineActRefused, awid.MachineActNameTaken, []string{"plan dev-1"})
}

// A start or stop asked for in the browser reads the file that is there, as
// every other start does: a permanent agent with no owner, which an earlier
// version took, refuses nobody else's team. aweb org check goes on refusing it.
func TestAnActsTeamIsReadFromAFileWithAnOwnerlessPermanentAgent(t *testing.T) {
	framework, directory := newOrgClient(t).framework, canonicalDir(t)
	source := "organization: acme.test\nrules: { every-agent-answers-to-a-person: false }\nteams:\n  admin: {}\n  crew:\n    souls: [developer]\n    permanent-agents: { librarian: { soul: developer } }\n"
	writeFileMode(t, filepath.Join(directory, orgDefinitionFile), source, 0o644)
	acts := &machineActs{directory: directory, framework: framework, logf: t.Logf}
	if team, ok := acts.team(t.Context(), "crew:acme.test"); !ok || team.Name != "crew" {
		t.Fatalf("the team of an act: %q, %v", team.Name, ok)
	}
	if _, problems, err := readDefinitionBy(t.Context(), framework, []byte(source)); err != nil || len(problems) != 1 || problems[0].Pointer != "/teams/crew/permanent-agents/librarian" {
		t.Fatalf("aweb org check of that file: %+v, %v", problems, err)
	}
}

// permanentHere is the status row of a permanent agent with its home here, as
// the framework records its run.
func (w *actWorld) permanentHere(name, id, owner string, running any) map[string]any {
	return map[string]any{"instance": name, "agent": "developer", "harness": "codex", "running": running,
		"capabilityMeta": map[string]any{"aweb.messaging": map[string]any{"v": 2, "kind": "permanent-run", "binding": map[string]any{
			"team_id": w.team(), "name": name, "address": w.world.op.domain + "/" + name, "did_aw": id, "owner_did_aw": owner}}}}
}

// TestAPersonsActsReachTheirPermanentAgentHere: a permanent agent's ID is its
// person's to give, so whose it is comes from the registry, and never from
// what its home says. Its person starts and stops it, and nobody else.
func TestAPersonsActsReachTheirPermanentAgentHere(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newActWorld(t, ctx)
	owner, op := w.person.Person.StableID, w.world.op
	registry, err := registrysel.Client(w.person.Resolver, op.pin(t))
	if err != nil {
		t.Fatal(err)
	}
	addressed := func(name string, agent idHolder) string {
		t.Helper()
		if _, err := registry.RegisterAddressAt(ctx, op.pin(t), op.domain, name, agent.id, agent.didKey, op.controller); err != nil {
			t.Fatal(err)
		}
		return agent.id
	}
	mine := addressed("librarian", w.world.registeredUnder(t, ctx, w.world.personHolder(t)))
	stranger := w.world
	stranger.person = registeredPerson(t, ctx, op.stack, op.stack.RegistryURL, op.domain, op.controller)
	other := addressed("theirs", w.world.registeredUnder(t, ctx, stranger.personHolder(t)))
	below := addressed("below", w.world.registeredUnder(t, ctx, w.world.machineHolder(t)))
	key := newKey(t)
	nobodys := idHolder{id: awid.ComputeStableID(key.Public().(ed25519.PublicKey)), didKey: didOf(key), key: key}
	if _, err := registry.RegisterIdentity(ctx, op.pin(t), nobodys.didKey, nobodys.id, key); err != nil {
		t.Fatal(err)
	}
	addressed("unsigned", nobodys)

	named := func(name string) func(map[string]any) {
		return func(act map[string]any) { act["name"] = name }
	}
	starts := func(name string) awid.MachineActAnswer {
		t.Helper()
		return w.asks(ctx, w.signed(w.ownerKey, w.start(named(name))))
	}
	stops := func(name string) awid.MachineActAnswer {
		t.Helper()
		return w.asks(ctx, w.signed(w.ownerKey, w.stop(named(name))))
	}

	// Theirs, here: the framework's own start and stop, and no new agent.
	w.status(w.permanentHere("librarian", mine, owner, false))
	w.did(starts("librarian"), awid.MachineActStarted, "start librarian --json")
	w.status(w.permanentHere("librarian", mine, owner, true))
	w.refused(starts("librarian"), awid.MachineActAlreadyRunning)
	w.stopped("librarian", true)
	w.did(stops("librarian"), awid.MachineActStopped, "stop librarian --json")
	w.refused(w.asks(ctx, w.signed(w.ownerKey, w.start(func(act map[string]any) { act["name"], act["soul"] = "librarian", "reviewer" }))), awid.MachineActNameTaken)
	w.refused(w.asks(ctx, w.signed(w.ownerKey, w.start(func(act map[string]any) { act["name"], act["harness"] = "librarian", "claude" }))), awid.MachineActNameTaken)
	// What its start refuses is what the act says.
	w.status(w.permanentHere("librarian", mine, owner, false))
	w.refuses("start", "E_REQUIRED_HOOK_FAILED")
	if answer := starts("librarian"); answer.Outcome != awid.MachineActFailed || answer.Code != "E_REQUIRED_HOOK_FAILED" {
		t.Fatalf("a start that its own checks refuse: %+v", answer)
	}
	w.runs()

	// Another person's, one of an agent and not of the person, one that
	// nobody signed for, one with no address, and a home
	// whose ID is not the one at its address: whatever the home says.
	for name, id := range map[string]string{"theirs": other, "below": below, "unsigned": nobodys.id, "nowhere": mine, "librarian": other} {
		w.status(w.permanentHere(name, id, owner, true))
		w.refused(starts(name), awid.MachineActNameTaken)
		w.refused(stops(name), awid.MachineActNotRunning)
	}
	// And one whose home says another team or address than its own.
	for _, field := range []string{"team_id", "address"} {
		row := w.permanentHere("librarian", mine, owner, true)
		row["capabilityMeta"].(map[string]any)["aweb.messaging"].(map[string]any)["binding"].(map[string]any)[field] = "elsewhere"
		w.status(row)
		w.refused(stops("librarian"), awid.MachineActNotRunning)
	}

	// A describe lists what the acts reach, and no other.
	w.status(w.permanentHere("librarian", mine, owner, true), w.permanentHere("theirs", other, owner, true), w.permanentHere("unsigned", nobodys.id, owner, true))
	answer, described := w.describes(ctx)
	if want := []any{map[string]any{"name": "librarian", "soul": "developer", "harness": "codex", "team_id": w.team(), "running": true}}; answer.Code != "" || !reflect.DeepEqual(described["agents"], want) {
		t.Fatalf("described %+v %v, want %v", answer, described["agents"], want)
	}

	// A registry that does not answer says neither yes nor no: nothing is
	// started or stopped, and it can be asked again.
	resolver := w.acts.resolver
	w.acts.resolver, w.acts.permanents = silentResolver{}, nil
	unknown := func(what, code string, outcome ...string) {
		t.Helper()
		if code != awid.MachineActStatusUnavailable || (outcome != nil && outcome[0] != awid.MachineActFailed) || len(w.runs()) != 0 {
			t.Fatalf("%s with the registry away: %s %v", what, code, outcome)
		}
	}
	// The runs themselves: whose the act is was proved while the registry
	// answered.
	read := func(act map[string]any) *awid.MachineAct {
		t.Helper()
		read, err := awid.ReadMachineAct([]byte(awid.MachineActPrefix + w.signed(w.ownerKey, act).Act))
		if err != nil {
			t.Fatal(err)
		}
		return read
	}
	w.status(w.permanentHere("librarian", mine, owner, true))
	outcome, code := w.acts.stopAgent(ctx, read(w.stop(named("librarian"))))
	unknown("a stop", code, outcome)
	_, code = w.acts.description(ctx, read(w.stop(named("librarian"))))
	unknown("a describe", code)
	w.status(w.permanentHere("librarian", mine, owner, false))
	outcome, code = w.acts.startMembersAgent(ctx, read(w.start(named("librarian"))), "")
	unknown("a start", code, outcome)
	w.acts.resolver = resolver
	w.status(w.permanentHere("librarian", mine, owner, true))
	w.did(stops("librarian"), awid.MachineActStopped, "stop librarian --json")

	// Declared, with no home here: no ordinary agent is made under its name,
	// also not in place of a home that a start left.
	w.answer("org.json", map[string]any{"valid": true, "problems": []any{}, "definition": map[string]any{
		"organization": w.person.Domain,
		"teams": []any{map[string]any{"name": "crew", "teamId": w.team(), "permanentAgents": []any{
			map[string]any{"name": "librarian", "address": op.domain + "/librarian", "soul": "developer", "owner": owner}}}},
	}})
	w.status()
	w.refused(starts("librarian"), awid.MachineActNameTaken)
	w.status(kept(w.machineID, "librarian", "one", "", newActID(t), false))
	w.refused(starts("librarian"), awid.MachineActNameTaken)
}

// silentResolver is a computer whose DNS answers nothing.
type silentResolver struct{}

func (silentResolver) LookupTXT(context.Context, string) ([]string, error) {
	return nil, errors.New("no answer")
}
