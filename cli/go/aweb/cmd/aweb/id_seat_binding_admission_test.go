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

// before_admission reads, before the team signs the seat's certificate, that
// the seat home holds this binding's created key with the machine's leaf for
// it installed: the bound machine its immediate parent, the bound person its
// nearest human, verified at the seat's pin. The machine, team, registry and
// membership checks are made again.
func TestSeatBindingBeforeAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	machine, err := checkSeatBindingMachine(ctx, w.binding.Issuer, w.binding.Person, resolver)
	if err != nil {
		t.Fatal(err)
	}
	team, err := checkSeatBindingTeam(ctx, w.binding.Team, resolver)
	if err != nil {
		t.Fatal(err)
	}
	admission := func(t *testing.T, binding map[string]any, seatKey string) string {
		return w.seatCheck(t, "before_admission", binding, seatKey)
	}
	// issued is a created seat the bound machine has issued.
	issued := func(t *testing.T) (map[string]any, string) {
		binding, key := w.createdSeat(t)
		w.issueSeat(t, ctx, w.machine, binding["seat_home"].(string))
		return binding, key
	}
	leafID := func(t *testing.T, seat string) string {
		bundle, err := standinghome.LoadInstalledChain(seat)
		if err != nil {
			t.Fatal(err)
		}
		chain, err := awid.IDChainFromBundle(bundle)
		if err != nil {
			t.Fatal(err)
		}
		id, err := chain.Leaf().CertificateID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	t.Run("answers the seat's verified leaf and the facts it verified", func(t *testing.T) {
		binding, key := issued(t)
		seat := binding["seat_home"].(string)
		before := treeOf(t, seat)
		out := w.preflight(t, admission(t, binding, key)).answer(t, "surface", "mode", "stage", "binding_id", "machine", "team", "seat", "membership")
		want := map[string]any{
			"surface": map[string]any{"name": "standing-seat-binding", "version": float64(1)}, "mode": "check", "stage": "before_admission",
			"binding_id": "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10", "machine": asJSONObject(t, machine), "team": asJSONObject(t, team),
			"seat": map[string]any{
				"did_key": key, "identity_scope": "local", "certificate_id": leafID(t, seat),
				"immediate_parent": w.binding.Issuer.ID, "nearest_human": w.binding.Person, "valid": true,
			},
			"membership": map[string]any{"team_id": w.op.teamID, "certificate_id": w.handback.CertificateID, "certificate_sha256": w.handback.CertificateSHA256, "verified": true},
		}
		if !reflect.DeepEqual(out, want) {
			t.Fatalf("answer %v\nwant %v", out, want)
		}
		if !reflect.DeepEqual(treeOf(t, seat), before) {
			t.Fatal("the read changed the seat home")
		}
	})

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
		requireGuardRefusal(t, w.preflight(t, admission(t, binding, key)), codeSeatBindingMismatch, 2)
	})

	t.Run("refuses a seat that is not this binding's issued seat", func(t *testing.T) {
		for name, prepare := range map[string]func(t *testing.T) (map[string]any, string){
			"a seat not issued yet": func(t *testing.T) (map[string]any, string) {
				binding, key := w.createdSeat(t)
				run := w.preflight(t, admission(t, binding, key))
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
				file := admission(t, binding, key)
				requireGuardRefusal(t, w.preflight(t, file), codeSeatBindingMismatch, 2)
				// The seat is read before any network read: with no DNS, the
				// refusal is still the seat's.
				requireGuardRefusal(t, w.preflightWith(t, failingTXTResolver{}, file), codeSeatBindingMismatch, 2)
				if !reflect.DeepEqual(treeOf(t, seat), before) {
					t.Fatal("the refusal changed the seat home")
				}
			})
		}
	})
}
