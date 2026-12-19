package main

import (
	"bytes"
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

// The team signs only for this binding's issued seat: its home holds the
// created key with the machine's leaf for it installed, the bound machine its
// immediate parent, verified against the registry.
func TestSeatBindingAdmissibleSeat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	team := resolvedHome(t, w.op.home).Root
	// admit runs the guarded admission of binding's seat at seatKey.
	admit := func(t *testing.T, resolver awid.TXTResolver, binding map[string]any, seatKey string) commandRun {
		t.Helper()
		binding["team"].(map[string]any)["admission_home"] = team
		run := w.guardedAdmit(t, resolver, team, seatKey, w.admitEffect(t, binding, seatKey, admitAttempt))
		if w.keptAdmission(t, binding["binding_id"].(string)) != nil {
			t.Fatal("the refusal kept an admission")
		}
		return run
	}
	// issued is a created seat the bound machine has issued.
	issued := func(t *testing.T) (map[string]any, string) {
		binding, key := w.createdSeat(t)
		w.issueSeat(t, ctx, w.machine, binding["seat_home"].(string))
		return binding, key
	}
	t.Run("refuses a seat whose leaf was changed after the machine signed it", func(t *testing.T) {
		binding, key := issued(t)
		path := filepath.Join(binding["seat_home"].(string), standinghome.InstalledChainFile)
		bundle, err := standinghome.LoadInstalledChain(binding["seat_home"].(string))
		if err != nil {
			t.Fatal(err)
		}
		certificates := bundle["certificates"].([]any)
		leaf := certificates[len(certificates)-1].(map[string]any)["certificate"].(map[string]any)
		leaf["issued_at"] = "2020-01-01T00:00:00Z"
		raw, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		requireGuardRefusal(t, admit(t, w.op.stack.TXTResolver(), binding, key), codeSeatBindingMismatch, 2)
	})

	t.Run("refuses a seat that is not this binding's issued seat", func(t *testing.T) {
		for name, prepare := range map[string]func(t *testing.T) (map[string]any, string){
			"a seat not issued yet": func(t *testing.T) (map[string]any, string) {
				binding, key := w.createdSeat(t)
				run := admit(t, w.op.stack.TXTResolver(), binding, key)
				if !bytes.Contains(run.stdout, []byte("has not been issued")) {
					t.Fatalf("stdout %s, want the seat reported not issued", run.stdout)
				}
				return binding, key
			},
			"a seat whose request waits for the machine": func(t *testing.T) (map[string]any, string) {
				binding, key := w.createdSeat(t)
				w.requestSeat(t, ctx, w.machine, binding["seat_home"].(string))
				return binding, key
			},
			"another seat key": func(t *testing.T) (map[string]any, string) {
				binding, _ := issued(t)
				return binding, w.binding.Issuer.DIDKey
			},
			"another binding's seat": func(t *testing.T) (map[string]any, string) {
				binding, key := issued(t)
				binding["binding_id"] = "1c7f1f6e-7b1e-4d5c-8b63-3d4b5f2c8e21"
				return binding, key
			},
			"a seat another machine of the person issued": func(t *testing.T) (map[string]any, string) {
				other, _, _ := w.person.machineUnderPerson(t, ctx)
				binding, key := w.createdSeat(t)
				w.issueSeat(t, ctx, other, binding["seat_home"].(string))
				return binding, key
			},
			"a seat holding another seat's chain": func(t *testing.T) (map[string]any, string) {
				donor, _ := issued(t)
				chain, err := os.ReadFile(filepath.Join(donor["seat_home"].(string), standinghome.InstalledChainFile))
				if err != nil {
					t.Fatal(err)
				}
				binding, key := issued(t)
				if err := os.WriteFile(filepath.Join(binding["seat_home"].(string), standinghome.InstalledChainFile), chain, 0o600); err != nil {
					t.Fatal(err)
				}
				return binding, key
			},
			"a seat pinned at another registry": func(t *testing.T) (map[string]any, string) {
				binding, key := issued(t)
				path := filepath.Join(binding["seat_home"].(string), standinghome.IdentityFile)
				identity, err := awconfig.LoadWorktreeIdentityFrom(path)
				if err != nil {
					t.Fatal(err)
				}
				identity.RegistryURL = "https://registry.elsewhere.test"
				if err := awconfig.SaveWorktreeIdentityTo(path, identity); err != nil {
					t.Fatal(err)
				}
				return binding, key
			},
		} {
			t.Run(name, func(t *testing.T) {
				binding, key := prepare(t)
				seat := binding["seat_home"].(string)
				before := treeOf(t, seat)
				requireGuardRefusal(t, admit(t, w.op.stack.TXTResolver(), binding, key), codeSeatBindingMismatch, 2)
				// The seat is read before any network read: with no DNS, the
				// refusal is still the seat's.
				requireGuardRefusal(t, admit(t, failingTXTResolver{}, binding, key), codeSeatBindingMismatch, 2)
				if !reflect.DeepEqual(treeOf(t, seat), before) {
					t.Fatal("the refusal changed the seat home")
				}
			})
		}
	})
}
