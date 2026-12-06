package main

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"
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
	return runCommandLine(t, w.op.stack.TXTResolver(), home, "workspace", "connect", "--team", w.binding.Team.ID, "--service", service, "--expected-binding-file", file)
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
