package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const guardedAttempt = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"

// createEffect is the create effect's expected-binding file for binding and
// attempt, naming the world's membership handback.
func (w seatBindingMembershipWorld) createEffect(t *testing.T, binding map[string]any, attempt string) map[string]any {
	t.Helper()
	membership := handbackRef(t, encodeMembershipHandback(w.handback))
	return map[string]any{
		"surface": seatBindingTestSurface(), "mode": "effect", "binding": binding, "seat": nil,
		"call":       map[string]any{"operation": "create", "attempt_key": attempt, "arguments": map[string]any{}},
		"prior":      nil,
		"membership": map[string]any{"path": membership.Path, "sha256": membership.SHA256},
	}
}

// guardedCreate runs `id create --local --expected-binding-file file` in
// home, with the world's DNS.
func (w seatBindingMembershipWorld) guardedCreate(t *testing.T, home, file string) commandRun {
	t.Helper()
	return runCommandLine(t, w.op.stack.TXTResolver(), home, "id", "create", "--local", "--expected-binding-file", file)
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// seatKeyOf is the did:key of the signing key in home.
func seatKeyOf(t *testing.T, home string) string {
	t.Helper()
	key, err := awid.LoadSigningKey(filepath.Join(home, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	return awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
}

var guardedCreateKeys = []string{"surface", "mode", "operation", "binding_id", "attempt_key", "intent_sha256", "status", "seat"}

// requireGuardedCreated checks a successful create's answer: the attempt it
// was asked for, the file it was given, status and the home's actual key.
func requireGuardedCreated(t *testing.T, run commandRun, file, seatHome, status string) string {
	t.Helper()
	out := run.answer(t, guardedCreateKeys...)
	didKey := seatKeyOf(t, seatHome)
	want := map[string]any{
		"surface": map[string]any{"name": "standing-seat-binding", "version": float64(1)}, "mode": "effect", "operation": "create",
		"binding_id": "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10", "attempt_key": guardedAttempt, "intent_sha256": fileSHA256(t, file),
		"status": status, "seat": map[string]any{"did_key": didKey},
	}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("answer %v\nwant %v", out, want)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(seatHome, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if identity.DID != didKey || identity.IdentityScope != awid.IdentityModeLocal || identity.StableID != "" || identity.RegistryURL != "" {
		t.Fatalf("the seat home's identity %+v", identity)
	}
	if home, err := standinghome.Resolve("", &seatHome); err != nil || home.State != standinghome.StateStanding {
		t.Fatalf("the seat home is not a standing home: %+v, %v", home, err)
	}
	return didKey
}

func requireGuardRefusal(t *testing.T, run commandRun, code string, exit int) {
	t.Helper()
	if refused := run.refusal(t); refused["code"] != code || run.exit != exit {
		t.Fatalf("exit %d, refusal %v; want %s with exit %d", run.exit, refused, code, exit)
	}
}

// interruptAt makes hook stop the create once, as a kill would there.
func interruptAt(t *testing.T, hook *func() error) {
	t.Helper()
	*hook = func() error { return errors.New("interrupted") }
	t.Cleanup(func() { *hook = nil })
}

// A guarded local create binds its attempt in the seat home before the key
// exists, and recovers the same key for the same attempt whatever happened
// to its answer. What an ordinary preflight-then-create could not do is what
// these cases hold: a lost answer recovers the attempt's key rather than
// adopting or reminting one, and a home this attempt did not make, or one it
// made for another binding or attempt, refuses.
func TestGuardedLocalCreate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	fresh := func(t *testing.T) (map[string]any, string) {
		binding := w.bindingJSON(t)
		seat := filepath.Join(canonicalDir(t), "seat")
		binding["seat_home"] = seat
		binding["team"].(map[string]any)["delivery"].(map[string]any)["primary_identity_home"] = seat
		return binding, seat
	}

	t.Run("creates the seat key and answers its attempt", func(t *testing.T) {
		binding, seat := fresh(t)
		file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
		key := requireGuardedCreated(t, w.guardedCreate(t, seat, file), file, seat, "created")

		before := treeOf(t, seat)
		again := w.guardedCreate(t, seat, file)
		if requireGuardedCreated(t, again, file, seat, "already_exists") != key {
			t.Fatal("the same attempt answered another key")
		}
		if !reflect.DeepEqual(treeOf(t, seat), before) {
			t.Fatal("replaying a finished attempt changed the seat home")
		}
	})

	for _, step := range []struct {
		name string
		hook *func() error
	}{
		{"after its attempt is recorded, before the key", &afterGuardedCreateIntent},
		{"after the key, before the identity", &afterGuardedCreateKey},
		{"after the identity, before the attempt is done", &afterGuardedCreateIdentity},
	} {
		t.Run("interrupted "+step.name+", the same attempt resumes", func(t *testing.T) {
			binding, seat := fresh(t)
			file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
			interruptAt(t, step.hook)
			if run := w.guardedCreate(t, seat, file); run.exit == 0 {
				t.Fatalf("the interrupted create succeeded: %s", run.stdout)
			}
			var keyBefore string
			if _, err := os.Stat(filepath.Join(seat, "signing.key")); err == nil {
				keyBefore = seatKeyOf(t, seat)
			}
			*step.hook = nil
			key := requireGuardedCreated(t, w.guardedCreate(t, seat, file), file, seat, "resumed")
			if keyBefore != "" && key != keyBefore {
				t.Fatalf("resumed with %s, not the attempt's key %s", key, keyBefore)
			}
		})
	}

	t.Run("a concurrent run of the same attempt does not create a second key", func(t *testing.T) {
		binding, seat := fresh(t)
		file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
		var concurrent commandRun
		afterGuardedCreateIntent = func() error {
			concurrent = w.guardedCreate(t, seat, file)
			return nil
		}
		t.Cleanup(func() { afterGuardedCreateIntent = nil })
		requireGuardedCreated(t, w.guardedCreate(t, seat, file), file, seat, "created")
		requireGuardRefusal(t, concurrent, codeSeatBindingUnavailable, 1)
	})

	t.Run("another attempt or binding on a created seat home refuses", func(t *testing.T) {
		binding, seat := fresh(t)
		file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
		requireGuardedCreated(t, w.guardedCreate(t, seat, file), file, seat, "created")
		before := treeOf(t, seat)

		other := writeSeatBindingJSON(t, w.createEffect(t, binding, "7a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d"))
		requireGuardRefusal(t, w.guardedCreate(t, seat, other), codeSeatBindingMismatch, 2)
		changed := asJSONObject(t, binding)
		changed["soul"].(map[string]any)["resolution_revision"] = "rev-2"
		requireGuardRefusal(t, w.guardedCreate(t, seat, writeSeatBindingJSON(t, w.createEffect(t, changed, guardedAttempt))), codeSeatBindingMismatch, 2)
		if !reflect.DeepEqual(treeOf(t, seat), before) {
			t.Fatal("a refused attempt changed the seat home")
		}
	})

	t.Run("an interrupted attempt is not resumed by another", func(t *testing.T) {
		binding, seat := fresh(t)
		interruptAt(t, &afterGuardedCreateKey)
		if run := w.guardedCreate(t, seat, writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))); run.exit == 0 {
			t.Fatal("the interrupted create succeeded")
		}
		afterGuardedCreateKey = nil
		before := treeOf(t, seat)
		other := writeSeatBindingJSON(t, w.createEffect(t, binding, "7a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d"))
		requireGuardRefusal(t, w.guardedCreate(t, seat, other), codeSeatBindingMismatch, 2)
		if !reflect.DeepEqual(treeOf(t, seat), before) {
			t.Fatal("a refused attempt changed the seat home")
		}
	})

	t.Run("a home this attempt did not make refuses and is kept", func(t *testing.T) {
		for name, prepare := range map[string]func(t *testing.T, seat string){
			"an existing local identity": func(t *testing.T, seat string) {
				if _, err := executeUnaddressedCreate(ctx, freshHomeAt(t, seat), unaddressedCreate{}); err != nil {
					t.Fatal(err)
				}
			},
			"an interrupted unguarded create": func(t *testing.T, seat string) {
				// What a kill after its key leaves: the marker, its record and key.
				if err := standinghome.WriteMarker(seat); err != nil {
					t.Fatal(err)
				}
				if _, _, err := unaddressedKey(seat, unaddressedCreate{}, filepath.Join(seat, standinghome.CreateAttemptFile)); err != nil {
					t.Fatal(err)
				}
			},
		} {
			t.Run(name, func(t *testing.T) {
				binding, seat := fresh(t)
				prepare(t, seat)
				before := treeOf(t, seat)
				file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
				requireGuardRefusal(t, w.guardedCreate(t, seat, file), codeSeatBindingMismatch, 2)
				if !reflect.DeepEqual(treeOf(t, seat), before) {
					t.Fatal("the refusal changed the home")
				}
			})
		}
	})

	t.Run("an unguarded create does not take over a guarded attempt", func(t *testing.T) {
		binding, seat := fresh(t)
		interruptAt(t, &afterGuardedCreateIntent)
		if run := w.guardedCreate(t, seat, writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))); run.exit == 0 {
			t.Fatal("the interrupted create succeeded")
		}
		afterGuardedCreateIntent = nil
		before := treeOf(t, seat)
		_, err := executeUnaddressedCreate(ctx, resolvedHome(t, seat), unaddressedCreate{})
		if code := refusalCode(err); code != "identity_exists" {
			t.Fatalf("unguarded create in a guarded home: %v", err)
		}
		if !reflect.DeepEqual(treeOf(t, seat), before) {
			t.Fatal("the unguarded create changed the guarded home")
		}
	})

	t.Run("the binding is checked before anything is written", func(t *testing.T) {
		for _, c := range []struct {
			name   string
			change func(t *testing.T, effect map[string]any, seat string) string
			code   string
			exit   int
		}{
			{"another identity home than the bound seat home", func(t *testing.T, effect map[string]any, seat string) string {
				return filepath.Join(canonicalDir(t), "elsewhere")
			}, codeSeatBindingMismatch, 2},
			{"another person", func(t *testing.T, effect map[string]any, seat string) string {
				effect["binding"].(map[string]any)["person"] = w.binding.Issuer.ID
				return seat
			}, codeSeatBindingMismatch, 2},
			{"another membership artifact", func(t *testing.T, effect map[string]any, seat string) string {
				effect["membership"].(map[string]any)["sha256"] = fileSHA256(t, writeSeatBindingJSON(t, map[string]any{"x": 1}))
				return seat
			}, codeSeatBindingInput, 2},
			// The reader home records no registry for a team it never read:
			// an unread fact, not a verified absence.
			{"a team the reader home does not know", func(t *testing.T, effect map[string]any, seat string) string {
				team := effect["binding"].(map[string]any)["team"].(map[string]any)
				team["name"], team["id"] = "other", awid.BuildTeamID(w.op.domain, "other")
				return seat
			}, codeSeatBindingUnavailable, 1},
		} {
			t.Run(c.name, func(t *testing.T) {
				binding, seat := fresh(t)
				effect := w.createEffect(t, binding, guardedAttempt)
				home := c.change(t, effect, seat)
				requireGuardRefusal(t, w.guardedCreate(t, home, writeSeatBindingJSON(t, effect)), c.code, c.exit)
				requireNoFile(t, seat)
				requireNoFile(t, home)
			})
		}
	})

	t.Run("unavailable authority refuses before anything is written", func(t *testing.T) {
		binding, seat := fresh(t)
		file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
		run := runCommandLine(t, failingTXTResolver{}, seat, "id", "create", "--local", "--expected-binding-file", file)
		requireGuardRefusal(t, run, codeSeatBindingUnavailable, 1)
		requireNoFile(t, seat)
	})
}

// failingTXTResolver answers no DNS read.
type failingTXTResolver struct{}

func (failingTXTResolver) LookupTXT(context.Context, string) ([]string, error) {
	return nil, errors.New("DNS is unavailable")
}

// freshHomeAt is root, an explicitly named home that does not exist yet.
func freshHomeAt(t *testing.T, root string) standinghome.Home {
	t.Helper()
	home, err := standinghome.Resolve("", &root)
	if err != nil || home.State != standinghome.StateFresh {
		t.Fatalf("%s is not a fresh home: %+v, %v", root, home, err)
	}
	return home
}

func TestGuardedLocalCreateInput(t *testing.T) {
	effect := func() map[string]any {
		return map[string]any{
			"surface": seatBindingTestSurface(), "mode": "effect", "binding": seatBindingTestBinding(t), "seat": nil,
			"call":       map[string]any{"operation": "create", "attempt_key": guardedAttempt, "arguments": map[string]any{}},
			"prior":      nil,
			"membership": map[string]any{"path": filepath.Join(t.TempDir(), "membership.json"), "sha256": strings.Repeat("b", 64)},
		}
	}
	t.Run("the create effect is read", func(t *testing.T) {
		file := writeSeatBindingJSON(t, effect())
		input, raw, err := readSeatBindingCreateEffect(file)
		if err != nil {
			t.Fatal(err)
		}
		if input.attemptKey != guardedAttempt || input.binding.BindingID == "" || input.membership.Path == "" {
			t.Fatalf("input %+v", input)
		}
		onDisk, _ := os.ReadFile(file)
		if string(raw) != string(onDisk) {
			t.Fatal("the intent is not the file's exact bytes")
		}
	})
	for name, change := range map[string]func(map[string]any){
		"another operation":     func(e map[string]any) { e["call"].(map[string]any)["operation"] = "invite" },
		"a seat":                func(e map[string]any) { e["seat"] = map[string]any{"did_key": "did:key:z6Mk"} },
		"a prior":               func(e map[string]any) { e["prior"] = map[string]any{} },
		"arguments":             func(e map[string]any) { e["call"].(map[string]any)["arguments"] = map[string]any{"x": "y"} },
		"an attempt key":        func(e map[string]any) { e["call"].(map[string]any)["attempt_key"] = "not-a-uuid" },
		"a check mode":          func(e map[string]any) { e["mode"] = "check" },
		"no membership":         func(e map[string]any) { delete(e, "membership") },
		"a member outside":      func(e map[string]any) { e["extra"] = true },
		"a call member outside": func(e map[string]any) { e["call"].(map[string]any)["extra"] = true },
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			e := effect()
			change(e)
			_, _, err := readSeatBindingCreateEffect(writeSeatBindingJSON(t, e))
			requireSeatBindingInputRefusal(t, err)
		})
	}
	t.Run("the preflight does not read an effect", func(t *testing.T) {
		_, err := readSeatBindingInput(writeSeatBindingJSON(t, effect()))
		requireSeatBindingInputRefusal(t, err)
	})
}

func TestGuardedLocalCreateFlags(t *testing.T) {
	file := writeSeatBindingJSON(t, map[string]any{})
	for name, args := range map[string][]string{
		"without --local":     {"id", "create", "--no-address", "--registry", "https://registry.example", "--expected-binding-file", file, "--json"},
		"without --json":      {"id", "create", "--local", "--expected-binding-file", file},
		"with --name":         {"id", "create", "--local", "--name", "seat", "--expected-binding-file", file, "--json"},
		"without a home flag": {"id", "create", "--local", "--expected-binding-file", file, "--json"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			full := args
			if name != "without a home flag" {
				full = append([]string{"--identity-home", filepath.Join(canonicalDir(t), "seat")}, args...)
			}
			if exit := runCLI(full, &stdout, &stderr); exit != 2 {
				t.Fatalf("exit %d, stdout %s, stderr %s", exit, stdout.String(), stderr.String())
			}
			if name != "without a home flag" {
				requireNoFile(t, full[1])
			}
		})
	}
}
