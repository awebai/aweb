package main

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const fetchAttempt = "f0e1d2c3-b4a5-4697-8879-6a5b4c3d2e1f"

// fetchEffect is the guarded fetch's file for the admission answer kept in
// receipt.
func (w seatBindingMembershipWorld) fetchEffect(t *testing.T, binding map[string]any, key, receipt string, answer map[string]any) string {
	t.Helper()
	admission := map[string]any{}
	for k, v := range answer["admission"].(map[string]any) {
		admission[k] = v
	}
	admission["owner_receipt"] = map[string]any{"path": receipt, "sha256": fileSHA256(t, receipt)}
	arguments := map[string]any{"team": w.binding.Team.Name, "namespace": w.binding.Team.Namespace, "certificate_id": admission["certificate_id"]}
	effect := w.exchangeEffect(t, binding, key, "fetch", fetchAttempt, arguments, nil, false)
	effect["prior"] = admission
	return writeSeatBindingJSON(t, effect)
}

func (w seatBindingMembershipWorld) guardedFetch(t *testing.T, home, certificateID, file string) commandRun {
	t.Helper()
	return w.guardedFetchWith(t, w.op.stack.TXTResolver(), home, certificateID, file)
}

// guardedFetchWith is guardedFetch with resolver answering its DNS reads.
func (w seatBindingMembershipWorld) guardedFetchWith(t *testing.T, resolver awid.TXTResolver, home, certificateID, file string) commandRun {
	t.Helper()
	return runCommandLine(t, resolver, home, "id", "team", "fetch-cert", "--team", w.binding.Team.Name, "--namespace", w.binding.Team.Namespace, "--cert-id", certificateID, "--expected-binding-file", file)
}

// TestGuardedFetch is the seat taking its one admitted certificate: after
// its local checks, the exact registered bytes go in through the
// existing locked install, and nothing else does.
func TestGuardedFetch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var w seatBindingMembershipWorld
	fresh := func(t *testing.T) { w = newSeatBindingMembershipWorld(t, ctx) }
	answer := func(t *testing.T, run commandRun) map[string]any {
		t.Helper()
		if run.exit != 0 {
			t.Fatalf("exit %d; stdout %s; stderr %s", run.exit, run.stdout, run.stderr)
		}
		var out map[string]any
		if err := json.Unmarshal(run.stdout, &out); err != nil {
			t.Fatalf("stdout %q: %v", run.stdout, err)
		}
		return out
	}

	t.Run("installs the admitted certificate once", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, admitted := w.admittedByGuard(t, "a0b1c2d3-e4f5-4067-8899-aabbccddeeff")
		seat := binding["seat_home"].(string)
		certificateID := admitted["admission"].(map[string]any)["certificate_id"].(string)
		file := w.fetchEffect(t, binding, key, receipt, admitted)
		first := answer(t, w.guardedFetch(t, seat, certificateID, file))
		if first["status"] != string(certificateInstalled) || first["certificate_id"] != certificateID || first["team_id"] != w.binding.Team.ID ||
			first["binding_id"] != binding["binding_id"] || first["attempt_key"] != fetchAttempt || first["intent_sha256"] != fileSHA256(t, file) {
			t.Fatalf("answer %v", first)
		}
		state, err := standinghome.AdmissionRegistry(resolvedHome(t, seat), w.binding.Team.ID)
		if err != nil || state != w.binding.Team.RegistryURL {
			t.Fatalf("the seat's admission registry %q (%v)", state, err)
		}
		before := treeOf(t, seat)
		again := answer(t, w.guardedFetch(t, seat, certificateID, file))
		if again["status"] != string(certificateAlreadyInstalled) || again["certificate_id"] != certificateID {
			t.Fatalf("again %v", again)
		}
		if !reflect.DeepEqual(treeOf(t, seat), before) {
			t.Fatal("the second run changed the seat")
		}
	})

	t.Run("refuses before installing anything", func(t *testing.T) {
		fresh(t)
		binding, key, receipt, admitted := w.admittedByGuard(t, "b1c2d3e4-f5a6-4178-99aa-bbccddeeff00")
		seat := binding["seat_home"].(string)
		certificateID := admitted["admission"].(map[string]any)["certificate_id"].(string)
		for name, c := range map[string]struct {
			home, id string
			file     func(t *testing.T) string
		}{
			"a pending receipt": {seat, certificateID, func(t *testing.T) string {
				return w.fetchEffect(t, binding, key, rewriteReceipt(t, receipt, func(a map[string]any) {
					a["status"], a["registration"] = admissionStatusPending, registrationUnknown
				}), admitted)
			}},
			"another certificate ID on the command line": {seat, "c2d3e4f5-a6b7-4289-8abb-ccddeeff0011", func(t *testing.T) string {
				return w.fetchEffect(t, binding, key, receipt, admitted)
			}},
			"a copy of the seat home": {copiedHome(t, seat).Root, certificateID, func(t *testing.T) string {
				return w.fetchEffect(t, binding, key, receipt, admitted)
			}},
		} {
			t.Run(name, func(t *testing.T) {
				before := treeOf(t, c.home)
				requireGuardRefusal(t, w.guardedFetch(t, c.home, c.id, c.file(t)), codeSeatBindingMismatch, 2)
				if !reflect.DeepEqual(treeOf(t, c.home), before) {
					t.Fatal("the refusal changed the home")
				}
			})
		}
	})
}
