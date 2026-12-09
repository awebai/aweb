package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/wake"
)

const wakeAttempt = "d4e5f6a7-b8c9-4dda-8beb-fc0d1e2f3a4b"

// connectedByGuard is a seat admitted by the guarded admit, holding its
// certificate from the guarded fetch, and connected to the bound team's
// service by the existing connect.
func (w seatBindingMembershipWorld) connectedByGuard(t *testing.T, ctx context.Context, bindingID string) (map[string]any, string, string, map[string]any) {
	t.Helper()
	binding, key, receipt, admitted := w.admittedByGuard(t, bindingID)
	seat := binding["seat_home"].(string)
	certificateID := admitted["admission"].(map[string]any)["certificate_id"].(string)
	if run := w.guardedFetch(t, seat, certificateID, w.fetchEffect(t, binding, key, receipt, admitted)); run.exit != 0 {
		t.Fatalf("fetch: exit %d; %s", run.exit, run.stdout)
	}
	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, seat), w.binding.Team.APIBase, w.binding.Team.ID, w.op.stack.TXTResolver()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := os.MkdirAll(binding["instance_home"].(string), 0o700); err != nil {
		t.Fatal(err)
	}
	return binding, key, receipt, admitted
}

// wakeRegistrationFile writes the registration a seat's start supplies: the
// binding's instance home, its seat as the primary and receiving identity,
// and its delivery, as change leaves them.
func wakeRegistrationFile(t *testing.T, binding map[string]any, change func(map[string]any)) string {
	t.Helper()
	delivery := binding["team"].(map[string]any)["delivery"].(map[string]any)
	registration := map[string]any{
		"home": binding["instance_home"], "identity_home": binding["seat_home"],
		"delivery": delivery["mode"], "runtime_delivery": delivery["runtime_owner"],
		"primary_identity_home": delivery["primary_identity_home"],
	}
	if change != nil {
		change(registration)
	}
	path := filepath.Join(canonicalDir(t), "registration.json")
	raw, err := json.Marshal(registration)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// wakeEffect is the guarded registration's file: the registration file at
// its digest, continuing the Admission whose answer receipt keeps.
func (w seatBindingMembershipWorld) wakeEffect(t *testing.T, binding map[string]any, key, receipt string, answer map[string]any, registration string) string {
	t.Helper()
	admission := map[string]any{}
	for k, v := range answer["admission"].(map[string]any) {
		admission[k] = v
	}
	admission["owner_receipt"] = map[string]any{"path": receipt, "sha256": fileSHA256(t, receipt)}
	arguments := map[string]any{"registration_file": map[string]any{"path": registration, "sha256": fileSHA256(t, registration)}}
	effect := w.exchangeEffect(t, binding, key, "wake", wakeAttempt, arguments, nil, false)
	effect["prior"] = admission
	return writeSeatBindingJSON(t, effect)
}

// guardedWake runs the guarded registration as a seat's start runs it, with
// no identity home selected.
func guardedWake(t *testing.T, registration, file string, extra ...string) commandRun {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args := append([]string{"wake", "register", "--registration-json", registration, "--expected-binding-file", file, "--json"}, extra...)
	exit := runCLI(args, &stdout, &stderr)
	return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
}

// wakeStoreTree is the default standing wake store's files, empty when it
// does not exist.
func wakeStoreTree(t *testing.T) map[string]string {
	t.Helper()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".config", "aweb-standing", "wake")
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return map[string]string{}
	}
	return treeOf(t, dir)
}

// storedRegistration is the path and bytes of the instance home's stored
// registration in the default standing wake store.
func storedRegistration(t *testing.T, binding map[string]any) (string, []byte) {
	t.Helper()
	store, err := wakeStore("", false)
	if err != nil || store == nil {
		t.Fatalf("the wake store: %v", err)
	}
	home, err := wake.CanonicalHome(binding["instance_home"].(string))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.Dir(), "registry.d", wake.HomeKey(home)+".json")
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, saved
}

// withMember is a registration document with one member set.
func withMember(t *testing.T, saved []byte, name string, value any) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(saved, &doc); err != nil {
		t.Fatal(err)
	}
	doc[name] = value
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// repeatedHome is a registration document whose home member appears twice
// with the same value.
func repeatedHome(t *testing.T, saved []byte) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(saved, &doc); err != nil {
		t.Fatal(err)
	}
	home, err := json.Marshal(doc["home"])
	if err != nil {
		t.Fatal(err)
	}
	trimmed := bytes.TrimLeft(saved, " \n\t")
	return append([]byte(`{"home":`+string(home)+`,`), trimmed[1:]...)
}

// TestGuardedWakeRegister is the seat's start registering its connected
// seat with the standing wake broker once, and only as its binding names it.
func TestGuardedWakeRegister(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	// The release layout wake run needs, built before the world isolates
	// HOME, with the user's Go caches.
	bin, framework := releaseLayout(t, ctx, writeTerminalOATS(t, t.TempDir(), filepath.Join(t.TempDir(), "typed")))
	w := newSeatBindingMembershipWorld(t, ctx)
	binding, key, receipt, admitted := w.connectedByGuard(t, ctx, "c3d4e5f6-a7b8-4c9d-8eaf-b0c1d2e3f4a5")
	seat := binding["seat_home"].(string)
	team := binding["team"].(map[string]any)

	t.Run("refuses before registering anything", func(t *testing.T) {
		// Another standing member of the team, as a foreign seat.
		otherHome := w.binding.Team.ReaderHome
		for name, c := range map[string]struct {
			file func(t *testing.T) (registration, file string)
			code string
		}{
			"another seat receiving": {file: func(t *testing.T) (string, string) {
				r := wakeRegistrationFile(t, binding, func(r map[string]any) { r["identity_home"] = otherHome })
				return r, w.wakeEffect(t, binding, key, receipt, admitted, r)
			}, code: codeSeatBindingMismatch},
			"another seat as the primary identity": {file: func(t *testing.T) (string, string) {
				r := wakeRegistrationFile(t, binding, func(r map[string]any) { r["primary_identity_home"] = otherHome })
				return r, w.wakeEffect(t, binding, key, receipt, admitted, r)
			}, code: codeSeatBindingMismatch},
			"the seat receiving in another team": {file: func(t *testing.T) (string, string) {
				r := wakeRegistrationFile(t, binding, func(r map[string]any) {
					delete(r, "identity_home")
					r["receive_identities"] = []any{map[string]any{"identity_home": seat, "team_id": "other:" + team["namespace"].(string), "controls": true}}
				})
				return r, w.wakeEffect(t, binding, key, receipt, admitted, r)
			}, code: codeSeatBindingMismatch},
			"a registration for another instance home": {file: func(t *testing.T) (string, string) {
				r := wakeRegistrationFile(t, binding, func(r map[string]any) { r["home"] = canonicalDir(t) })
				return r, w.wakeEffect(t, binding, key, receipt, admitted, r)
			}, code: codeSeatBindingMismatch},
			"a binding whose delivery is another": {file: func(t *testing.T) (string, string) {
				native := cloneJSON(t, binding)
				delivery := native["team"].(map[string]any)["delivery"].(map[string]any)
				delivery["mode"], delivery["runtime_owner"] = "native-channel", "native-channel"
				r := wakeRegistrationFile(t, binding, nil)
				return r, w.wakeEffect(t, native, key, receipt, admitted, r)
			}, code: codeSeatBindingMismatch},
			"the same team at another API base": {file: func(t *testing.T) (string, string) {
				moved := cloneJSON(t, binding)
				moved["team"].(map[string]any)["api_base"] = strings.TrimSuffix(team["api_base"].(string), "/api") + "/other"
				r := wakeRegistrationFile(t, moved, nil)
				return r, w.wakeEffect(t, moved, key, receipt, admitted, r)
			}, code: codeSeatBindingMismatch},
			"a registration file changed after its digest was taken": {file: func(t *testing.T) (string, string) {
				r := wakeRegistrationFile(t, binding, nil)
				file := w.wakeEffect(t, binding, key, receipt, admitted, r)
				changed := wakeRegistrationFile(t, binding, func(r map[string]any) { r["backend"] = "tmux" })
				raw, err := os.ReadFile(changed)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(r, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				return r, file
			}, code: codeSeatBindingInput},
			"a --registration-json other than the effect's": {file: func(t *testing.T) (string, string) {
				r := wakeRegistrationFile(t, binding, nil)
				return wakeRegistrationFile(t, binding, nil), w.wakeEffect(t, binding, key, receipt, admitted, r)
			}, code: codeSeatBindingMismatch},
			"the seat and another identity receiving": {file: func(t *testing.T) (string, string) {
				r := wakeRegistrationFile(t, binding, func(r map[string]any) {
					delete(r, "identity_home")
					r["receive_identities"] = []any{
						map[string]any{"identity_home": seat, "team_id": team["id"], "controls": true},
						map[string]any{"identity_home": otherHome, "team_id": team["id"]},
					}
				})
				return r, w.wakeEffect(t, binding, key, receipt, admitted, r)
			}, code: codeSeatBindingMismatch},
			"a pending admission receipt": {file: func(t *testing.T) (string, string) {
				r := wakeRegistrationFile(t, binding, nil)
				pending := rewriteReceipt(t, receipt, func(a map[string]any) {
					a["status"], a["registration"] = admissionStatusPending, registrationUnknown
				})
				return r, w.wakeEffect(t, binding, key, pending, admitted, r)
			}, code: codeSeatBindingMismatch},
		} {
			t.Run(name, func(t *testing.T) {
				before := wakeStoreTree(t)
				registration, file := c.file(t)
				requireGuardRefusal(t, guardedWake(t, registration, file), c.code, 2)
				if !reflect.DeepEqual(wakeStoreTree(t), before) {
					t.Fatal("the refusal changed the wake store")
				}
			})
		}
	})

	t.Run("refuses a selected identity home: the registration names the homes", func(t *testing.T) {
		registration := wakeRegistrationFile(t, binding, nil)
		file := w.wakeEffect(t, binding, key, receipt, admitted, registration)
		before := wakeStoreTree(t)
		run := guardedWake(t, registration, file, "--identity-home", seat)
		if run.exit != 2 || run.refusal(t)["code"] != "error" {
			t.Fatalf("exit %d; %s", run.exit, run.stdout)
		}
		if !reflect.DeepEqual(wakeStoreTree(t), before) {
			t.Fatal("the refusal changed the wake store")
		}
	})

	t.Run("registers the connected seat once", func(t *testing.T) {
		registration := wakeRegistrationFile(t, binding, nil)
		file := w.wakeEffect(t, binding, key, receipt, admitted, registration)
		run := guardedWake(t, registration, file)
		if run.exit != 0 {
			t.Fatalf("exit %d; stdout %s; stderr %s", run.exit, run.stdout, run.stderr)
		}
		var first map[string]any
		if err := json.Unmarshal(run.stdout, &first); err != nil {
			t.Fatalf("stdout %q: %v", run.stdout, err)
		}
		want := map[string]any{
			"status": "registered", "home": binding["instance_home"], "identity_home": seat, "team_id": team["id"],
			"delivery": "session", "runtime_delivery": "external-session",
			"binding_id": binding["binding_id"], "attempt_key": wakeAttempt, "intent_sha256": fileSHA256(t, file),
		}
		if !reflect.DeepEqual(first, want) {
			t.Fatalf("answer %v, want %v", first, want)
		}
		store, err := wakeStore("", false)
		if err != nil || store == nil {
			t.Fatalf("the wake store: %v", err)
		}
		saved, err := loadStandingRegistrations(store)
		if err != nil {
			t.Fatal(err)
		}
		if len(saved.Accepted) != 1 || saved.Accepted[0].Home != binding["instance_home"] {
			t.Fatalf("registrations %+v", saved.Accepted)
		}
		receive := saved.Accepted[0].ReceiveBindings()
		if len(receive) != 1 || receive[0].IdentityHome != seat || receive[0].TeamID != team["id"] {
			t.Fatalf("receive bindings %+v", receive)
		}

		before := wakeStoreTree(t)
		again := guardedWake(t, registration, file)
		var second map[string]any
		if again.exit != 0 || json.Unmarshal(again.stdout, &second) != nil || second["status"] != "already_registered" {
			t.Fatalf("again: exit %d; %s", again.exit, again.stdout)
		}
		if !reflect.DeepEqual(wakeStoreTree(t), before) {
			t.Fatal("the second run changed the wake store")
		}
	})

	t.Run("refuses to replace another registration of the instance home", func(t *testing.T) {
		registration := wakeRegistrationFile(t, binding, func(r map[string]any) { r["backend"] = "tmux" })
		file := w.wakeEffect(t, binding, key, receipt, admitted, registration)
		before := wakeStoreTree(t)
		requireGuardRefusal(t, guardedWake(t, registration, file), codeSeatBindingMismatch, 2)
		if !reflect.DeepEqual(wakeStoreTree(t), before) {
			t.Fatal("the refusal changed the wake store")
		}
	})

	t.Run("refuses to replace an empty registration file of the instance home", func(t *testing.T) {
		store, err := wakeStore("", false)
		if err != nil || store == nil {
			t.Fatalf("the wake store: %v", err)
		}
		home, err := wake.CanonicalHome(binding["instance_home"].(string))
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(store.Dir(), "registry.d", wake.HomeKey(home)+".json")
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		registration := wakeRegistrationFile(t, binding, nil)
		file := w.wakeEffect(t, binding, key, receipt, admitted, registration)
		requireGuardRefusal(t, guardedWake(t, registration, file), codeSeatBindingMismatch, 2)
		if raw, err := os.ReadFile(path); err != nil || len(raw) != 0 {
			t.Fatalf("the empty registration was replaced: %q %v", raw, err)
		}
		if err := os.WriteFile(path, saved, 0o600); err != nil {
			t.Fatal(err)
		}
	})

	// Each changes the stored registration's raw document into one the
	// standing loader rejects.
	rejectedRows := map[string]func(t *testing.T, saved []byte) []byte{
		"a member no registration has": func(t *testing.T, saved []byte) []byte {
			return withMember(t, saved, "unknown_member", true)
		},
		"the home member repeated": func(t *testing.T, saved []byte) []byte {
			return repeatedHome(t, saved)
		},
		"presence_identities, which the standing client does not admit": func(t *testing.T, saved []byte) []byte {
			return withMember(t, saved, "presence_identities", nil)
		},
	}
	for name, reject := range rejectedRows {
		t.Run("refuses a registration with "+name+", and keeps it", func(t *testing.T) {
			path, saved := storedRegistration(t, binding)
			rejected := reject(t, saved)
			if err := os.WriteFile(path, rejected, 0o600); err != nil {
				t.Fatal(err)
			}
			store, _ := wakeStore("", false)
			if loaded, err := loadStandingRegistrations(store); err != nil || len(loaded.Accepted) != 0 || len(loaded.Rejected) != 1 {
				t.Fatalf("the standing loader: %+v %v", loaded, err)
			}
			registration := wakeRegistrationFile(t, binding, nil)
			file := w.wakeEffect(t, binding, key, receipt, admitted, registration)
			requireGuardRefusal(t, guardedWake(t, registration, file), codeSeatBindingMismatch, 2)
			if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, rejected) {
				t.Fatalf("the rejected registration was replaced: %s %v", raw, err)
			}
			if err := os.WriteFile(path, saved, 0o600); err != nil {
				t.Fatal(err)
			}
		})
	}

	t.Run("the running broker answers the same", func(t *testing.T) {
		store, err := wakeStore("", false)
		if err != nil || store == nil {
			t.Fatalf("the wake store: %v", err)
		}
		instance := binding["instance_home"].(string)
		broker := startWakeRun(t, ctx, bin, instance, os.Environ(), "--framework-node", framework.Node)
		broker.waitForSocket(t, wakeSocketPath(store.Dir()))
		saved := func() []byte {
			key, err := wake.CanonicalHome(instance)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(store.Dir(), "registry.d", wake.HomeKey(key)+".json"))
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		before := saved()

		registration := wakeRegistrationFile(t, binding, nil)
		file := w.wakeEffect(t, binding, key, receipt, admitted, registration)
		run := guardedWake(t, registration, file)
		var answer map[string]any
		if run.exit != 0 || json.Unmarshal(run.stdout, &answer) != nil || answer["status"] != "already_registered" {
			t.Fatalf("identical: exit %d; %s; broker stderr %s", run.exit, run.stdout, broker.stderr)
		}

		other := wakeRegistrationFile(t, binding, func(r map[string]any) { r["backend"] = "tmux" })
		requireGuardRefusal(t, guardedWake(t, other, w.wakeEffect(t, binding, key, receipt, admitted, other)), codeSeatBindingMismatch, 2)
		if !bytes.Equal(saved(), before) {
			t.Fatal("the running broker's registration changed")
		}

		path, _ := storedRegistration(t, binding)
		rejected := repeatedHome(t, before)
		if err := os.WriteFile(path, rejected, 0o600); err != nil {
			t.Fatal(err)
		}
		requireGuardRefusal(t, guardedWake(t, registration, file), codeSeatBindingMismatch, 2)
		if !bytes.Equal(saved(), rejected) {
			t.Fatal("the running broker replaced a registration the standing loader rejects")
		}
		broker.stop(t)
	})
}

// cloneJSON is a deep copy of a JSON document.
func cloneJSON(t *testing.T, value map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
