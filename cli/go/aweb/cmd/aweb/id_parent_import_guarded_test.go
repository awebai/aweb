package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const importAttempt = "b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e"

// approvedForSeat is receivedFromSeat with the machine's guarded approval:
// the binding, the seat's key, the request file, the request ID and the
// response file, written as the capability keeps it: the canonical response
// without its writer's LF.
func (w seatBindingMembershipWorld) approvedForSeat(t *testing.T, bindingID string) (binding map[string]any, key, q, requestID, response string) {
	t.Helper()
	binding, key, _, q, requestID = w.receivedFromSeat(t, bindingID)
	run := w.guardedApprove(t, w.op.stack.TXTResolver(), w.machine.Root, requestID, w.approveEffect(t, binding, key, approveAttempt, requestID, q, true))
	if run.exit != 0 {
		t.Fatalf("approve: exit %d; %s", run.exit, run.stdout)
	}
	response = filepath.Join(canonicalDir(t), "response.json")
	if err := os.WriteFile(response, bytes.TrimSuffix(run.stdout, []byte("\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	return binding, key, q, requestID, response
}

func (w seatBindingMembershipWorld) importEffect(t *testing.T, binding map[string]any, key, attempt, requestID, q, response string) string {
	t.Helper()
	arguments := map[string]any{
		"response_file": map[string]any{"path": response, "sha256": fileSHA256(t, response)},
		"domain":        w.binding.Issuer.Domain, "registry_url": w.op.stack.RegistryURL,
	}
	return writeSeatBindingJSON(t, w.exchangeEffect(t, binding, key, "import", attempt, arguments, requestPrior(t, requestID, q), false))
}

func (w seatBindingMembershipWorld) guardedImport(t *testing.T, resolver awid.TXTResolver, home, response, file string) commandRun {
	t.Helper()
	return runCommandLine(t, resolver, home, "id", "parent", "import", response, "--domain", w.binding.Issuer.Domain, "--registry", w.op.stack.RegistryURL, "--expected-binding-file", file)
}

func keptOutgoing(t *testing.T, seat, requestID string) *awconfig.IDOutgoingRequest {
	t.Helper()
	request, err := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(seat)}.Request(requestID)
	if err != nil || request == nil {
		t.Fatalf("outgoing request %s: %+v, %v", requestID, request, err)
	}
	return request
}

// TestGuardedImport is the seat installing the machine's response once: the
// attempt and the exact response are kept on the outgoing request before
// the chain is installed or the identity pinned, and only that attempt
// resumes an import an interruption left unfinished.
func TestGuardedImport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	// Each group has its own world: every seat's invite and approval read
	// the registry's status, within its per-client budget.
	var w seatBindingMembershipWorld
	var resolver awid.TXTResolver
	fresh := func(t *testing.T) {
		w = newSeatBindingMembershipWorld(t, ctx)
		resolver = w.op.stack.TXTResolver()
	}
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
	// imported checks the seat installed the response once for this
	// attempt: imported, stamped, pinned and holding the response's chain.
	imported := func(t *testing.T, binding map[string]any, key, requestID, response, file string) {
		t.Helper()
		seat := binding["seat_home"].(string)
		kept := keptOutgoing(t, seat, requestID)
		raw, err := os.ReadFile(response)
		if err != nil {
			t.Fatal(err)
		}
		want := &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: importAttempt, IntentSHA256: fileSHA256(t, file)}
		if kept.State != awconfig.IDRequestImported || kept.Response != string(raw) || kept.Effects == nil || !reflect.DeepEqual(kept.Effects.Import, want) || kept.Effects.Request == nil {
			t.Fatalf("kept request %+v effects %+v", kept, kept.Effects)
		}
		identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(seat, standinghome.IdentityFile))
		if err != nil || identity.DID != key || identity.RegistryURL != w.op.stack.RegistryURL {
			t.Fatalf("seat identity %+v (%v)", identity, err)
		}
		chain, err := standinghome.LoadInstalledChain(seat)
		parsed, perr := awid.DecodeIDCertificateResponse(raw)
		if err != nil || perr != nil || !reflect.DeepEqual(chain, parsed.Chain().Bundle()) {
			t.Fatalf("the seat's chain is not the response's (%v, %v)", err, perr)
		}
	}

	t.Run("installs once and answers again for the same attempt", func(t *testing.T) {
		fresh(t)
		binding, key, q, requestID, response := w.approvedForSeat(t, "4b5c6d7e-8f90-4415-a628-021425364758")
		file := w.importEffect(t, binding, key, importAttempt, requestID, q, response)
		first := answer(t, w.guardedImport(t, resolver, binding["seat_home"].(string), response, file))
		if first["status"] != "done" || first["request_id"] != requestID || first["id"] != key || first["attempt_key"] != importAttempt || first["intent_sha256"] != fileSHA256(t, file) {
			t.Fatalf("answer %v", first)
		}
		imported(t, binding, key, requestID, response, file)
		// The five guarded operations leave the seat ready for admission.
		out := w.preflight(t, w.seatCheck(t, "before_admission", binding, key)).answer(t, "surface", "mode", "stage", "binding_id", "machine", "team", "seat", "membership")
		if seat := out["seat"].(map[string]any); seat["did_key"] != key || seat["immediate_parent"] != w.binding.Issuer.ID || seat["nearest_human"] != w.binding.Person {
			t.Fatalf("before_admission after the guarded exchange: %v", out)
		}
		again := answer(t, w.guardedImport(t, failingTXTResolver{}, binding["seat_home"].(string), response, file))
		if again["status"] != "replayed" || again["request_id"] != requestID {
			t.Fatalf("replay %v", again)
		}
		other := w.importEffect(t, binding, key, "c3d4e5f6-a7b8-4c9d-8e0f-2a3b4c5d6e7f", requestID, q, response)
		requireGuardRefusal(t, w.guardedImport(t, resolver, binding["seat_home"].(string), response, other), codeSeatBindingMismatch, 2)
	})

	interruptions := map[string]*func() error{
		"after the attempt is kept":    &afterGuardedImportRetained,
		"inside the credential update": &insideImportCredentialUpdate,
		"after the chain is installed": &afterImportChainInstalled,
		"after the identity is pinned": &afterImportIdentityPinned,
	}
	ids := map[string][2]string{
		"after the attempt is kept":    {"5c6d7e8f-9001-4526-b739-142536475869", "6d7e8f90-0112-4637-883a-25364758697a"},
		"inside the credential update": {"7e8f9001-1223-4748-994b-364758697a8b", "8f900112-2334-4859-aa5c-4758697a8b9c"},
		"after the chain is installed": {"90011223-3445-496a-bb6d-58697a8b9cad", "a1122334-4556-4a7b-8c7e-697a8b9cadbe"},
		"after the identity is pinned": {"b2233445-5667-4b8c-9d8f-7a8b9cadbecf", "c3344556-6778-4c9d-ae90-8b9cadbecfd0"},
	}
	for point, hook := range interruptions {
		t.Run("interrupted "+point+": the same attempt completes it", func(t *testing.T) {
			fresh(t)
			binding, key, q, requestID, response := w.approvedForSeat(t, ids[point][0])
			file := w.importEffect(t, binding, key, importAttempt, requestID, q, response)
			*hook = func() error { return errors.New("interrupted") }
			run := w.guardedImport(t, resolver, binding["seat_home"].(string), response, file)
			*hook = nil
			if run.exit == 0 {
				t.Fatalf("the interrupted import answered %s", run.stdout)
			}
			out := answer(t, w.guardedImport(t, resolver, binding["seat_home"].(string), response, file))
			if out["status"] != "done" || out["request_id"] != requestID {
				t.Fatalf("completion %v", out)
			}
			imported(t, binding, key, requestID, response, file)
		})
		t.Run("interrupted "+point+": another attempt refuses", func(t *testing.T) {
			fresh(t)
			binding, key, q, requestID, response := w.approvedForSeat(t, ids[point][1])
			file := w.importEffect(t, binding, key, importAttempt, requestID, q, response)
			*hook = func() error { return errors.New("interrupted") }
			run := w.guardedImport(t, resolver, binding["seat_home"].(string), response, file)
			*hook = nil
			if run.exit == 0 {
				t.Fatalf("the interrupted import answered %s", run.stdout)
			}
			before := keptOutgoing(t, binding["seat_home"].(string), requestID)
			other := w.importEffect(t, binding, key, "d4e5f607-b8c9-4dae-9f01-3b4c5d6e7f80", requestID, q, response)
			requireGuardRefusal(t, w.guardedImport(t, resolver, binding["seat_home"].(string), response, other), codeSeatBindingMismatch, 2)
			if after := keptOutgoing(t, binding["seat_home"].(string), requestID); !reflect.DeepEqual(after, before) || after.State == awconfig.IDRequestImported {
				t.Fatalf("another attempt changed the kept request: %+v", after)
			}
		})
	}

	t.Run("an attempt kept while this one was checked wins under the lock", func(t *testing.T) {
		fresh(t)
		binding, key, q, requestID, response := w.approvedForSeat(t, "29aabbcc-ddee-42f3-8456-e1f203142536")
		seat := binding["seat_home"].(string)
		file := w.importEffect(t, binding, key, importAttempt, requestID, q, response)
		raw, err := os.ReadFile(response)
		if err != nil {
			t.Fatal(err)
		}
		afterGuardedImportChecks = func() {
			store := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(seat)}
			kept, err := store.Request(requestID)
			if err != nil {
				t.Fatal(err)
			}
			kept.Response = string(raw)
			kept.Effects.Import = &awid.IDEffectStamp{BindingID: binding["binding_id"].(string), AttemptKey: "e5f60718-c9da-4ebf-a012-4c5d6e7f8091", IntentSHA256: fileSHA256(t, file)}
			if err := store.Put(kept); err != nil {
				t.Fatal(err)
			}
		}
		defer func() { afterGuardedImportChecks = nil }()
		requireGuardRefusal(t, w.guardedImport(t, resolver, seat, response, file), codeSeatBindingMismatch, 2)
		if chain, err := standinghome.LoadInstalledChain(seat); err != nil || chain != nil {
			t.Fatalf("the refused attempt installed a chain (%v)", err)
		}
		if kept := keptOutgoing(t, seat, requestID); kept.State != awconfig.IDRequestOutstanding {
			t.Fatalf("the refused attempt imported: %+v", kept)
		}
	})

	t.Run("an import completed by another run while this one was checked refuses", func(t *testing.T) {
		for name, compete := range map[string]func(t *testing.T, binding map[string]any, key, q, requestID, response string){
			"another attempt": func(t *testing.T, binding map[string]any, key, q, requestID, response string) {
				other := w.importEffect(t, binding, key, "f6a7b8c9-d0e1-4f20-8132-a4b5c6d7e8f9", requestID, q, response)
				if run := w.guardedImport(t, resolver, binding["seat_home"].(string), response, other); run.exit != 0 {
					t.Fatalf("competing attempt: %s", run.stdout)
				}
			},
			"an import without the guard": func(t *testing.T, binding map[string]any, key, q, requestID, response string) {
				raw, err := os.ReadFile(response)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := executeIDParentImport(ctx, resolvedHome(t, binding["seat_home"].(string)), raw, idParentImportInput{Domain: w.binding.Issuer.Domain, Registry: w.op.stack.RegistryURL, Resolver: resolver}); err != nil {
					t.Fatal(err)
				}
			},
		} {
			t.Run(name, func(t *testing.T) {
				fresh(t)
				binding, key, q, requestID, response := w.approvedForSeat(t, map[string]string{"another attempt": "a7b8c9d0-e1f2-4031-9243-b5c6d7e8f90a", "an import without the guard": "b8c9d0e1-f203-4142-a354-c6d7e8f90a1b"}[name])
				file := w.importEffect(t, binding, key, importAttempt, requestID, q, response)
				afterGuardedImportChecks = func() {
					afterGuardedImportChecks = nil
					compete(t, binding, key, q, requestID, response)
				}
				defer func() { afterGuardedImportChecks = nil }()
				requireGuardRefusal(t, w.guardedImport(t, resolver, binding["seat_home"].(string), response, file), codeSeatBindingMismatch, 2)
			})
		}
	})

	t.Run("an import without the guard does not take over a guarded one", func(t *testing.T) {
		fresh(t)
		binding, key, q, requestID, response := w.approvedForSeat(t, "d4455667-7889-4dae-bf01-9cadbecfd0e1")
		file := w.importEffect(t, binding, key, importAttempt, requestID, q, response)
		afterGuardedImportRetained = func() error { return errors.New("interrupted") }
		w.guardedImport(t, resolver, binding["seat_home"].(string), response, file)
		afterGuardedImportRetained = nil
		raw, err := os.ReadFile(response)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := executeIDParentImport(ctx, resolvedHome(t, binding["seat_home"].(string)), raw, idParentImportInput{Domain: w.binding.Issuer.Domain, Registry: w.op.stack.RegistryURL, Resolver: resolver}); err == nil {
			t.Fatal("an import without the guard completed the guarded attempt")
		}
		if kept := keptOutgoing(t, binding["seat_home"].(string), requestID); kept.State == awconfig.IDRequestImported {
			t.Fatal("the guarded attempt was completed without it")
		}
	})

	t.Run("refuses before installing", func(t *testing.T) {
		fresh(t)
		for name, prepare := range map[string]func(t *testing.T) (home, response, file string){
			"from a home that is not the bound seat": func(t *testing.T) (string, string, string) {
				binding, key, q, requestID, response := w.approvedForSeat(t, "e5566778-899a-4ebf-8012-adbecfd0e1f2")
				return copiedHome(t, binding["seat_home"].(string)).Root, response, w.importEffect(t, binding, key, importAttempt, requestID, q, response)
			},
			"a seat holding another chain": func(t *testing.T) (string, string, string) {
				_, _, _, _, donorResponse := w.approvedForSeat(t, "f6677889-9aab-4fc0-9123-becfd0e1f203")
				donor, err := os.ReadFile(donorResponse)
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := awid.DecodeIDCertificateResponse(donor)
				if err != nil {
					t.Fatal(err)
				}
				binding, key, q, requestID, response := w.approvedForSeat(t, "07788990-aabb-40d1-a234-cfd0e1f20314")
				if err := awconfig.SaveInstalledIDChain(binding["seat_home"].(string), parsed.Chain().Bundle()); err != nil {
					t.Fatal(err)
				}
				return binding["seat_home"].(string), response, w.importEffect(t, binding, key, importAttempt, requestID, q, response)
			},
			"a request this binding did not make": func(t *testing.T) (string, string, string) {
				binding, key, q, requestID, response := w.approvedForSeat(t, "18899aab-bbcc-41e2-b345-d0e1f2031425")
				store := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(binding["seat_home"].(string))}
				kept, err := store.Request(requestID)
				if err != nil {
					t.Fatal(err)
				}
				kept.Effects = nil
				if err := store.Put(kept); err != nil {
					t.Fatal(err)
				}
				return binding["seat_home"].(string), response, w.importEffect(t, binding, key, importAttempt, requestID, q, response)
			},
		} {
			t.Run(name, func(t *testing.T) {
				home, response, file := prepare(t)
				requireGuardRefusal(t, w.guardedImport(t, resolver, home, response, file), codeSeatBindingMismatch, 2)
			})
		}
	})
}
