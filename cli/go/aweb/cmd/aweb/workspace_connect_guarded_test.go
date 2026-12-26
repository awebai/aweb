package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const connectAttempt = "0c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5"

// connectEffect is the guarded connect's file for the Admission kept in
// receipt.
func (w seatBindingMembershipWorld) connectEffect(t *testing.T, binding map[string]any, key, receipt string, answer map[string]any, apiBase string) string {
	t.Helper()
	admission := map[string]any{}
	for k, v := range answer["admission"].(map[string]any) {
		admission[k] = v
	}
	admission["owner_receipt"] = map[string]any{"path": receipt, "sha256": fileSHA256(t, receipt)}
	effect := w.exchangeEffect(t, binding, key, "connect", connectAttempt, map[string]any{"team_id": w.binding.Team.ID, "api_base": apiBase}, nil, false)
	effect["prior"] = admission
	return writeSeatBindingJSON(t, effect)
}

func (w seatBindingMembershipWorld) guardedConnect(t *testing.T, home, service, file string) commandRun {
	t.Helper()
	return runCommandLine(t, w.op.stack.TXTResolver(), home, "team", "connect", "--team", w.binding.Team.ID, "--service", service, "--expected-binding-file", file)
}

// TestGuardedConnect is the activated seat connecting to its bound team's
// service: only once its installed certificate is the Admission's, at the
// bound API base, through the existing connect owner.
func TestGuardedConnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var w seatBindingMembershipWorld
	fresh := func(t *testing.T) { w = newSeatBindingMembershipWorld(t, ctx) }
	// activated is a seat that went through the guarded fetch.
	activated := func(t *testing.T, bindingID string) (map[string]any, string, string, map[string]any) {
		t.Helper()
		binding, key, receipt, answer := w.admittedByGuard(t, bindingID)
		certificateID := answer["admission"].(map[string]any)["certificate_id"].(string)
		if run := w.guardedFetch(t, binding["seat_home"].(string), certificateID, w.fetchEffect(t, binding, key, receipt, answer)); run.exit != 0 {
			t.Fatalf("fetch: %s", run.stdout)
		}
		return binding, key, receipt, answer
	}

	t.Run("connects the activated seat at the bound service", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, answer := activated(t, "1d2e3f40-5b6c-4d7e-8f90-a1b2c3d4e5f6")
		seat := binding["seat_home"].(string)
		file := w.connectEffect(t, binding, key, receipt, answer, w.binding.Team.APIBase)
		run := w.guardedConnect(t, seat, w.binding.Team.APIBase, file)
		if run.exit != 0 {
			t.Fatalf("exit %d; %s %s", run.exit, run.stdout, run.stderr)
		}
		var out map[string]any
		if err := json.Unmarshal(run.stdout, &out); err != nil {
			t.Fatal(err)
		}
		if out["status"] != "connected" || out["team_id"] != w.binding.Team.ID || out["aweb_url"] != w.binding.Team.APIBase ||
			out["binding_id"] != binding["binding_id"] || out["attempt_key"] != connectAttempt || out["intent_sha256"] != fileSHA256(t, file) {
			t.Fatalf("answer %v", out)
		}
		again := w.guardedConnect(t, seat, w.binding.Team.APIBase, file)
		if again.exit != 0 {
			t.Fatalf("again: exit %d; %s", again.exit, again.stdout)
		}
	})

	t.Run("refuses before connecting", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, answer := activated(t, "2e3f4051-6c7d-4e8f-90a1-b2c3d4e5f607")
		seat := binding["seat_home"].(string)
		for name, c := range map[string]struct{ home, service, file string }{
			"a service that is not the effect's":       {seat, w.binding.Team.APIBase + "/other", w.connectEffect(t, binding, key, receipt, answer, w.binding.Team.APIBase)},
			"an api base that is not the bound team's": {seat, w.binding.Team.APIBase + "/other", w.connectEffect(t, binding, key, receipt, answer, w.binding.Team.APIBase+"/other")},
			"the same team at another registry": func() struct{ home, service, file string } {
				elsewhere := map[string]any{}
				for k, v := range binding {
					elsewhere[k] = v
				}
				team := map[string]any{}
				for k, v := range binding["team"].(map[string]any) {
					team[k] = v
				}
				team["registry_url"] = "https://registry.elsewhere.test"
				elsewhere["team"] = team
				return struct{ home, service, file string }{seat, w.binding.Team.APIBase, w.connectEffect(t, elsewhere, key, receipt, answer, w.binding.Team.APIBase)}
			}(),
			"a copy of the seat home": {copiedHome(t, seat).Root, w.binding.Team.APIBase, w.connectEffect(t, binding, key, receipt, answer, w.binding.Team.APIBase)},
		} {
			t.Run(name, func(t *testing.T) {
				before := treeOf(t, c.home)
				requireGuardRefusal(t, w.guardedConnect(t, c.home, c.service, c.file), codeSeatBindingMismatch, 2)
				if !reflect.DeepEqual(treeOf(t, c.home), before) {
					t.Fatal("the refusal changed the home")
				}
			})
		}
	})

	t.Run("refuses an admission that is not this seat's original current one", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, answer := activated(t, "40516273-8e9f-4a01-b2c3-d4e5f6071829")
		seat := binding["seat_home"].(string)
		elsewhere := map[string]any{"admission": map[string]any{}}
		for k, v := range answer["admission"].(map[string]any) {
			elsewhere["admission"].(map[string]any)[k] = v
		}
		elsewhere["admission"].(map[string]any)["registry_url"] = "https://registry.elsewhere.test"
		for name, file := range map[string]string{
			"an admission at another registry": w.connectEffect(t, binding, key, receipt, elsewhere, w.binding.Team.APIBase),
			"a pending receipt": w.connectEffect(t, binding, key, rewriteReceipt(t, receipt, func(a map[string]any) {
				a["status"], a["registration"] = admissionStatusPending, registrationUnknown
			}), answer, w.binding.Team.APIBase),
		} {
			t.Run(name, func(t *testing.T) {
				before := treeOf(t, seat)
				requireGuardRefusal(t, w.guardedConnect(t, seat, w.binding.Team.APIBase, file), codeSeatBindingMismatch, 2)
				if !reflect.DeepEqual(treeOf(t, seat), before) {
					t.Fatal("the refusal changed the seat")
				}
			})
		}
	})

	t.Run("a registry crossed after the connect was sent refuses as a mismatch", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, answer := activated(t, "5162738a-9fa0-4b12-83d4-e5f60718293a")
		seat := binding["seat_home"].(string)
		afterConnectSent = func() {
			afterConnectSent = nil
			crossSeatPin(t, seat, w.binding.Team.ID)
		}
		defer func() { afterConnectSent = nil }()
		requireGuardRefusal(t, w.guardedConnect(t, seat, w.binding.Team.APIBase, w.connectEffect(t, binding, key, receipt, answer, w.binding.Team.APIBase)), codeSeatBindingMismatch, 2)
		if _, err := os.Stat(filepath.Join(seat, "workspace.yaml")); !os.IsNotExist(err) {
			t.Fatalf("the refused connect recorded a workspace: %v", err)
		}
	})

	// replaceCertificate ends the seat's certificate and installs, through the
	// install owner, a new team-signed and registered one for the same seat key
	// under another alias.
	replaceCertificate := func(t *testing.T, seat, key string) {
		t.Helper()
		team := resolvedHome(t, w.op.home).Root
		teamKey, err := standinghome.LoadTeamKey(team, w.binding.Team.Namespace, w.binding.Team.Name)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{Team: w.binding.Team.ID, MemberDIDKey: key, Alias: "replacement-seat", IdentityScope: awid.IdentityModeLocal})
		if err != nil {
			t.Fatal(err)
		}
		old, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(seat, w.binding.Team.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.op.registry(t).RevokeCertificate(ctx, w.binding.Team.RegistryURL, w.binding.Team.Namespace, w.binding.Team.Name, old.CertificateID, teamKey); err != nil {
			t.Fatal(err)
		}
		if err := w.op.registry(t).RegisterCertificate(ctx, w.binding.Team.RegistryURL, w.binding.Team.Namespace, w.binding.Team.Name, cert, teamKey); err != nil {
			t.Fatal(err)
		}
		if _, err := installTeamCertificate(ctx, resolvedHome(t, seat), cert, "install-cert", allowReplacement, w.op.stack.TXTResolver()); err != nil {
			t.Fatal(err)
		}
	}
	for name, hook := range map[string]*func(){
		"another valid certificate installed before connect selects":     &afterGuardedConnectChecks,
		"another valid certificate installed after the connect was sent": &afterConnectSent,
	} {
		t.Run(name, func(t *testing.T) {
			fresh(t)
			binding, key, receipt, answer := activated(t, map[string]string{
				"another valid certificate installed before connect selects":     "6273849b-a0b1-4c23-94e5-f607182930a1",
				"another valid certificate installed after the connect was sent": "73849bac-b1c2-4d34-a5f6-0718293a4b52",
			}[name])
			seat := binding["seat_home"].(string)
			*hook = func() {
				*hook = nil
				replaceCertificate(t, seat, key)
			}
			defer func() { *hook = nil }()
			requireGuardRefusal(t, w.guardedConnect(t, seat, w.binding.Team.APIBase, w.connectEffect(t, binding, key, receipt, answer, w.binding.Team.APIBase)), codeSeatBindingMismatch, 2)
			if _, err := os.Stat(filepath.Join(seat, "workspace.yaml")); !os.IsNotExist(err) {
				t.Fatalf("the refused connect recorded a workspace: %v", err)
			}
		})
	}

	t.Run("connects a seat whose membership records its certificate under .aw/", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, answer := activated(t, "849bacbd-c2d3-4e45-b607-18293a4b5c63")
		seat := binding["seat_home"].(string)
		op := awconfig.CredentialOperation{Command: "test-aw-spelling", Intent: awconfig.CredentialIntent(map[string]any{"team_id": w.binding.Team.ID})}
		if err := awconfig.UpdateCredentials(seat, op, func(begin func() error) error {
			if err := begin(); err != nil {
				return err
			}
			state, err := awconfig.LoadTeamStateFromIdentityHome(seat)
			if err != nil {
				return err
			}
			membership := state.Membership(w.binding.Team.ID)
			membership.CertPath = ".aw/" + membership.CertPath
			return awconfig.SaveTeamStateToIdentityHome(seat, state)
		}); err != nil {
			t.Fatal(err)
		}
		if run := w.guardedConnect(t, seat, w.binding.Team.APIBase, w.connectEffect(t, binding, key, receipt, answer, w.binding.Team.APIBase)); run.exit != 0 {
			t.Fatalf("exit %d; %s", run.exit, run.stdout)
		}
	})

	t.Run("refuses a seat whose certificate step has not run", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, answer := w.admittedByGuard(t, "3f405162-7d8e-4f90-a1b2-c3d4e5f60718")
		seat := binding["seat_home"].(string)
		before := treeOf(t, seat)
		requireGuardRefusal(t, w.guardedConnect(t, seat, w.binding.Team.APIBase, w.connectEffect(t, binding, key, receipt, answer, w.binding.Team.APIBase)), codeSeatBindingMismatch, 2)
		if !reflect.DeepEqual(treeOf(t, seat), before) {
			t.Fatal("the refusal changed the seat")
		}
	})
}
