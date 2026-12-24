package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// handedWorld is an act world whose machine is running a start: the act is
// seen and not answered, and handed over as a start hands it.
type handedWorld struct {
	*actWorld
	act    *awid.MachineAct
	signed signedMachineAct
	path   string
}

func newHandedWorld(t *testing.T, ctx context.Context, change func(*actWorld, *signedMachineAct)) handedWorld {
	t.Helper()
	w := newActWorld(t, ctx)
	signed := w.signed(w.ownerKey, w.start(nil))
	if change != nil {
		change(w, &signed)
	}
	act, err := awid.ReadMachineAct([]byte(awid.MachineActPrefix + signed.Act))
	if err != nil {
		t.Fatal(err)
	}
	if _, fresh, err := w.acts.see(act); err != nil || !fresh {
		t.Fatalf("see the act: %v %v", fresh, err)
	}
	path, err := w.acts.hand(act, signed)
	if err != nil {
		t.Fatal(err)
	}
	return handedWorld{actWorld: w, act: act, signed: signed, path: path}
}

func (w handedWorld) export(ctx context.Context, path, team string) (teamExportCertOutput, string, error) {
	out := filepath.Join(canonicalDir(w.t), "membership.json")
	exported, err := w.acts.exportHandedMembership(ctx, path, w.world.op.domain, team, out)
	return exported, out, err
}

// TestAStartHandsItsActToTheFrameworkAndTheClientChecksItAgain: a start runs
// spawn with the act in a file of the machine's own, which is gone when the
// run returns. The client that the framework then asks for the person makes
// every check again, and answers only for an act this machine is running
// now: so the file gives nothing to anyone who writes one.
func TestAStartHandsItsActToTheFrameworkAndTheClientChecksItAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	t.Run("a start hands the act over, and takes it back", func(t *testing.T) {
		w := newActWorld(t, ctx)
		act := w.start(nil)
		signed := w.signed(w.ownerKey, act)
		signed.Invitation = "an-invitation"
		w.did(w.asks(ctx, signed), awid.MachineActStarted,
			"spawn developer --name dev-1 --harness codex --team crew --idempotency-key "+act["request_id"].(string)+" --owner-act HANDED --json")
		var handed handedMachineAct
		data, err := os.ReadFile(filepath.Join(w.answers, "handed.json"))
		if err != nil || json.Unmarshal(data, &handed) != nil {
			t.Fatalf("what the framework was handed: %v %s", err, data)
		}
		if handed.Act != signed.Act || handed.Signature != signed.Signature || handed.Membership != w.membership || !handed.Hosted || strings.Contains(string(data), "an-invitation") {
			t.Fatalf("handed %+v", handed)
		}
		if mode, _ := os.ReadFile(filepath.Join(w.answers, "handed.mode")); string(mode) != "-rw-------\n" {
			t.Fatalf("the handed file's mode was %q", mode)
		}
		if left, err := os.ReadDir(w.acts.handedDir()); err != nil || len(left) != 0 {
			t.Fatalf("after the run the machine still holds %v, %v", left, err)
		}
	})

	t.Run("the client answers for the act the machine is running", func(t *testing.T) {
		w := newHandedWorld(t, ctx, nil)
		exported, out, err := w.export(ctx, w.path, "crew")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		handback, err := parseMembershipHandback(raw)
		if err != nil || handback.Certificate != w.membership || handback.TeamID != w.team() {
			t.Fatalf("the membership it wrote: %+v, %v", handback, err)
		}
		if exported.Status != "exported" || exported.TeamID != w.team() || exported.CertificateID != w.world.handback.CertificateID || exported.ExportPath != out ||
			exported.Person == nil || exported.Person.ID != w.person.Person.StableID || exported.Person.Domain != w.world.op.domain ||
			exported.Person.RegistryURL != w.world.op.stack.RegistryURL || exported.Person.HostedTeam || exported.Person.FounderHome != "" {
			t.Fatalf("exported %+v %+v", exported, exported.Person)
		}
	})

	t.Run("with an invitation the team is one a service holds the key of", func(t *testing.T) {
		w := newHandedWorld(t, ctx, func(_ *actWorld, signed *signedMachineAct) { signed.Invitation = "an-invitation" })
		if exported, _, err := w.export(ctx, w.path, "crew"); err != nil || exported.Person == nil || !exported.Person.HostedTeam {
			t.Fatalf("exported %+v, %v", exported, err)
		}
	})

	refused := func(t *testing.T, w handedWorld, path, team, code string) {
		t.Helper()
		exported, out, err := w.export(ctx, path, team)
		if errorCode(err) != code {
			t.Fatalf("exported %+v with %v, want %s", exported, err, code)
		}
		requireNoFile(t, out)
	}
	for name, c := range map[string]struct {
		change func(*actWorld, *signedMachineAct)
		after  func(handedWorld) (path, team string)
		code   string
	}{
		"a file of the same bytes that is not the machine's own": {nil, func(w handedWorld) (string, string) {
			data, err := os.ReadFile(w.path)
			if err != nil {
				t.Fatal(err)
			}
			elsewhere := filepath.Join(canonicalDir(t), filepath.Base(w.path))
			writeFileMode(t, elsewhere, string(data), 0o600)
			return elsewhere, "crew"
		}, codeOwnerActNotHanded},
		"an act the machine has answered": {nil, func(w handedWorld) (string, string) {
			if _, _, err := w.acts.answer(ctx, w.signed); err != nil {
				t.Fatal(err)
			}
			return w.path, "crew"
		}, codeOwnerActNotRunning},
		"an act the machine never saw": {nil, func(w handedWorld) (string, string) {
			if err := os.Remove(w.acts.recordPath(w.act.RequestID)); err != nil {
				t.Fatal(err)
			}
			return w.path, "crew"
		}, codeOwnerActNotRunning},
		"a forged act": {func(w *actWorld, signed *signedMachineAct) {
			_, forger, err := awid.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			*signed = w.signed(forger, w.start(nil))
		}, nil, awid.MachineActSignatureInvalid},
		"an act for another machine": {func(w *actWorld, signed *signedMachineAct) {
			*signed = w.signed(w.ownerKey, w.start(func(act map[string]any) { act["machine"] = w.person.Person.StableID }))
		}, nil, awid.MachineActNotThisMachine},
		"an act that has expired": {nil, func(w handedWorld) (string, string) {
			w.acts.now = func() time.Time { return time.Now().Add(10 * time.Minute) }
			return w.path, "crew"
		}, awid.MachineActExpired},
		"another team than the act's": {nil, func(w handedWorld) (string, string) { return w.path, "sales" }, awid.MachineActTeamNotAllowed},
		"an owner the team has removed": {nil, func(w handedWorld) (string, string) {
			if _, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.world.op.home), teamRemoveMemberRequest{
				Team: "crew", Namespace: w.world.op.domain, CertificateID: w.world.handback.CertificateID, Registry: w.world.op.pin(t),
			}, w.world.op.stack.TXTResolver()); err != nil {
				t.Fatal(err)
			}
			return w.path, "crew"
		}, "certificate_revoked"},
		"no certificate": {func(_ *actWorld, signed *signedMachineAct) { signed.Membership = "" }, nil, machineActMembershipMissing},
	} {
		t.Run(name, func(t *testing.T) {
			w := newHandedWorld(t, ctx, c.change)
			path, team := w.path, "crew"
			if c.after != nil {
				path, team = c.after(w)
			}
			refused(t, w, path, team, c.code)
		})
	}
}
