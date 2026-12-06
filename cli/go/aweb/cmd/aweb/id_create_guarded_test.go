package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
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
	fresh := w.freshCreateBinding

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
		name   string
		hook   *func() error
		status string
	}{
		{"after its attempt is recorded, before the key", &afterGuardedCreateIntent, "resumed"},
		{"after the key, before the identity", &afterGuardedCreateKey, "resumed"},
		{"after the identity, before the attempt is done", &afterGuardedCreateIdentity, "resumed"},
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
			key := requireGuardedCreated(t, w.guardedCreate(t, seat, file), file, seat, step.status)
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

func (w seatBindingMembershipWorld) freshCreateBinding(t *testing.T) (map[string]any, string) {
	binding := w.bindingJSON(t)
	seat := filepath.Join(canonicalDir(t), "seat")
	binding["seat_home"] = seat
	binding["team"].(map[string]any)["delivery"].(map[string]any)["primary_identity_home"] = seat
	return binding, seat
}

// Each group owns a registry fixture, keeping the real status-read rate
// limit enabled without one group exhausting the next group's read budget.
func TestGuardedLocalCreateInitialization(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	fresh := w.freshCreateBinding

	for _, prefix := range []string{"marker", "marker and create lock", "marker, create lock and native staging"} {
		t.Run("initialization prefix "+prefix, func(t *testing.T) {
			binding, seat := fresh(t)
			file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
			if err := standinghome.WriteMarker(seat); err != nil {
				t.Fatal(err)
			}
			if prefix != "marker" {
				lock, err := awconfig.TryLockExclusive(filepath.Join(seat, standinghome.CreateAttemptFile+".lock"))
				if err != nil {
					t.Fatal(err)
				}
				if err := lock.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if strings.Contains(prefix, "staging") {
				if err := os.WriteFile(filepath.Join(seat, ".tmp.12345"), []byte("unfinished intent"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			requireNoFile(t, filepath.Join(seat, standinghome.SeatCreateFile))
			requireGuardedCreated(t, w.guardedCreate(t, seat, file), file, seat, "created")
			requireNoFile(t, filepath.Join(seat, ".tmp.12345"))
		})
	}

	for _, step := range []struct {
		name   string
		hook   *func() error
		status string
	}{
		{"after the marker, before the intent", &afterGuardedCreateMarker, "created"},
		{"after the create lock, before the intent", &afterGuardedCreateLock, "created"},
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
			key := requireGuardedCreated(t, w.guardedCreate(t, seat, file), file, seat, step.status)
			if keyBefore != "" && key != keyBefore {
				t.Fatalf("resumed with %s, not the attempt's key %s", key, keyBefore)
			}
		})
	}

	t.Run("initialization repeats authority checks", func(t *testing.T) {
		for _, c := range []struct {
			name     string
			change   func(map[string]any)
			resolver awid.TXTResolver
			code     string
			exit     int
		}{
			{"person", func(e map[string]any) { e["binding"].(map[string]any)["person"] = w.binding.Issuer.ID }, w.op.stack.TXTResolver(), codeSeatBindingMismatch, 2},
			{"membership", func(e map[string]any) { e["membership"].(map[string]any)["sha256"] = strings.Repeat("0", 64) }, w.op.stack.TXTResolver(), codeSeatBindingInput, 2},
			{"unread team", func(e map[string]any) {
				team := e["binding"].(map[string]any)["team"].(map[string]any)
				team["name"], team["id"] = "other", awid.BuildTeamID(w.op.domain, "other")
			}, w.op.stack.TXTResolver(), codeSeatBindingUnavailable, 1},
			{"unavailable DNS", func(map[string]any) {}, failingTXTResolver{}, codeSeatBindingUnavailable, 1},
		} {
			t.Run(c.name, func(t *testing.T) {
				binding, seat := fresh(t)
				effect := w.createEffect(t, binding, guardedAttempt)
				c.change(effect)
				if err := standinghome.WriteMarker(seat); err != nil {
					t.Fatal(err)
				}
				before := treeOf(t, seat)
				run := runCommandLine(t, c.resolver, seat, "id", "create", "--local", "--expected-binding-file", writeSeatBindingJSON(t, effect))
				requireGuardRefusal(t, run, c.code, c.exit)
				if !reflect.DeepEqual(treeOf(t, seat), before) {
					t.Fatal("failed initialization changed its prefix")
				}
			})
		}
	})

	t.Run("initialization rechecks its file set under the locks", func(t *testing.T) {
		for _, name := range []string{"signing.key", "identity.yaml", standinghome.CreateAttemptFile, "workspace.yaml"} {
			t.Run(name, func(t *testing.T) {
				binding, seat := fresh(t)
				file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
				var before map[string]string
				afterGuardedCreateLock = func() error {
					if name == "signing.key" {
						_, key, err := awid.GenerateKeypair()
						if err != nil {
							return err
						}
						if err := awid.SaveSigningKeyExclusive(filepath.Join(seat, name), key); err != nil {
							return err
						}
					} else if err := os.WriteFile(filepath.Join(seat, name), []byte("not this guarded attempt's"), 0o600); err != nil {
						return err
					}
					before = treeOf(t, seat)
					return nil
				}
				t.Cleanup(func() { afterGuardedCreateLock = nil })
				requireGuardRefusal(t, w.guardedCreate(t, seat, file), codeSeatBindingMismatch, 2)
				if before == nil || !reflect.DeepEqual(treeOf(t, seat), before) {
					t.Fatal("initialization adopted an unrecorded effect")
				}
				requireNoFile(t, filepath.Join(seat, standinghome.SeatCreateFile))
			})
		}
	})

}

func TestGuardedLocalCreateHomeLocks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	fresh := w.freshCreateBinding

	for _, phase := range []struct {
		name string
		hook *func() error
	}{
		{"intent", &afterGuardedCreateLock},
		{"key", &afterGuardedCreateIntent},
		{"identity", &afterGuardedCreateKey},
		{"done", &afterGuardedCreateIdentity},
	} {
		t.Run("busy home lock before "+phase.name, func(t *testing.T) {
			binding, seat := fresh(t)
			file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
			var release func() error
			var before map[string]string
			*phase.hook = func() error {
				lock, err := awconfig.TryLockExistingExclusive(filepath.Join(seat, standinghome.MarkerFile))
				if err != nil {
					return err
				}
				release = lock.Close
				before = treeOf(t, seat)
				return nil
			}
			t.Cleanup(func() {
				*phase.hook = nil
				if release != nil {
					_ = release()
				}
			})
			run := w.guardedCreate(t, seat, file)
			requireGuardRefusal(t, run, codeSeatBindingUnavailable, 1)
			if release == nil || !reflect.DeepEqual(treeOf(t, seat), before) {
				t.Fatal("the blocked phase changed its home")
			}
			message, _ := run.refusal(t)["message"].(string)
			if !strings.Contains(message, "same expected-binding file") {
				t.Fatalf("refusal does not explain recovery: %s", run.stdout)
			}
			if err := release(); err != nil {
				t.Fatal(err)
			}
			release, *phase.hook = nil, nil
			status := "resumed"
			if phase.name == "intent" {
				status = "created"
			}
			requireGuardedCreated(t, w.guardedCreate(t, seat, file), file, seat, status)
		})
	}

}

// The helper owns only the initialization/lock prefix. It does not fabricate
// authority evidence: the parent retry traverses the real binding owners.
func TestGuardedLocalCreateLockHolderProcess(t *testing.T) {
	seat := os.Getenv("AWEB_TEST_GUARDED_LOCK_HOME")
	if seat == "" {
		t.Skip("subprocess helper")
	}
	effect, raw, err := readSeatBindingCreateEffect(os.Getenv("AWEB_TEST_GUARDED_LOCK_EFFECT"))
	if err != nil {
		t.Fatal(err)
	}
	home := freshHomeAt(t, seat)
	if err := standinghome.WriteMarker(seat); err != nil {
		t.Fatal(err)
	}
	createLock, err := awconfig.TryLockExclusive(filepath.Join(seat, standinghome.CreateAttemptFile+".lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer createLock.Close()
	if err := withHomeLock(home, func() error {
		sum := sha256.Sum256(raw)
		if err := writeGuardedCreateRecord(seat, guardedCreateRecord{
			Version: guardedCreateVersion, BindingID: effect.binding.BindingID, AttemptKey: effect.attemptKey,
			SeatHome: seat, IntentSHA256: hex.EncodeToString(sum[:]), State: guardedCreateIntended,
		}); err != nil {
			return err
		}
		if _, err := os.Stdout.WriteString("locks held and intent recorded\n"); err != nil {
			return err
		}
		_, err := os.Stdin.Read(make([]byte, 1)) // parent keeps stdin open until Kill
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestGuardedLocalCreateKilledLockRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	binding, seat := w.freshCreateBinding(t)
	file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, executable, "-test.run=^TestGuardedLocalCreateLockHolderProcess$")
	child.Env = append(os.Environ(), "AWEB_TEST_GUARDED_LOCK_HOME="+seat, "AWEB_TEST_GUARDED_LOCK_EFFECT="+file)
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	child.Stderr = &stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	})
	ready := bufio.NewScanner(output)
	if !ready.Scan() || ready.Text() != "locks held and intent recorded" {
		t.Fatalf("lock helper did not reach its boundary: %s, %v, %s", ready.Text(), ready.Err(), stderr.String())
	}
	requireNoFile(t, filepath.Join(seat, "signing.key"))
	before := treeOf(t, seat)
	requireGuardRefusal(t, w.guardedCreate(t, seat, file), codeSeatBindingUnavailable, 1)
	if !reflect.DeepEqual(treeOf(t, seat), before) {
		t.Fatal("live lock holder's attempt changed")
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = child.Wait()
	waited = true
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("helper was not killed: %v", err)
	}
	t.Logf("helper termination: %s", exit.ProcessState)
	requireGuardedCreated(t, w.guardedCreate(t, seat, file), file, seat, "resumed")
}

type guardedCreateTXTFunc func(context.Context, string) ([]string, error)

func (f guardedCreateTXTFunc) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return f(ctx, name)
}

func TestGuardedLocalCreateCheckDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	for _, name := range []string{"default budget", "earlier caller deadline"} {
		t.Run(name, func(t *testing.T) {
			binding, seat := w.freshCreateBinding(t)
			file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
			effect, raw, err := readSeatBindingCreateEffect(file)
			if err != nil {
				t.Fatal(err)
			}
			callCtx, stop := context.WithCancel(context.Background())
			if name == "earlier caller deadline" {
				stop()
				callCtx, stop = context.WithTimeout(context.Background(), 50*time.Millisecond)
			}
			defer stop()
			observed := false
			resolver := guardedCreateTXTFunc(func(readCtx context.Context, query string) ([]string, error) {
				deadline, ok := readCtx.Deadline()
				if !ok || time.Until(deadline) > time.Minute {
					t.Fatal("authority read did not receive the total one-minute budget")
				}
				observed = true
				answers, err := w.op.stack.TXTResolver().LookupTXT(readCtx, query)
				if err != nil {
					return nil, err
				}
				if name == "default budget" {
					stop()
				}
				<-readCtx.Done() // hold this actual DNS reply until the budget ends
				return answers, readCtx.Err()
			})
			_, err = executeGuardedLocalCreate(callCtx, freshHomeAt(t, seat), effect, raw, resolver)
			if !observed || refusalCode(err) != codeSeatBindingUnavailable {
				t.Fatalf("deadline refusal: %v", err)
			}
			requireNoFile(t, seat)
			requireGuardedCreated(t, w.guardedCreate(t, seat, file), file, seat, "created")
		})
	}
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
	for _, c := range []struct {
		name, diagnostic  string
		flags             []string
		local, json, home bool
	}{
		{"without --local", "--expected-binding-file guards a --local create", nil, false, true, true},
		{"without --json", "--expected-binding-file answers only as JSON: pass --json", nil, true, false, true},
		{"without a home flag", "--local requires an explicit --identity-home", nil, true, true, false},
		{"with --name", "--name does not apply", []string{"--name", "seat"}, true, true, true},
		{"with --domain", "--domain does not apply", []string{"--domain", "example.test"}, true, true, true},
		{"with --registry", "--registry does not apply", []string{"--registry", "https://registry.example"}, true, true, true},
		{"with --no-address", "--no-address does not apply", []string{"--no-address"}, true, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			binding := seatBindingTestBinding(t)
			seat := binding["seat_home"].(string)
			file := writeSeatBindingJSON(t, map[string]any{
				"surface": seatBindingTestSurface(), "mode": "effect", "binding": binding, "seat": nil,
				"call":  map[string]any{"operation": "create", "attempt_key": guardedAttempt, "arguments": map[string]any{}},
				"prior": nil, "membership": map[string]any{"path": filepath.Join(canonicalDir(t), "membership.json"), "sha256": strings.Repeat("b", 64)},
			})
			if _, _, err := readSeatBindingCreateEffect(file); err != nil {
				t.Fatalf("flag control needs an otherwise-valid effect: %v", err)
			}
			// The same usage error with an unreadable F proves it precedes input.
			for _, input := range []string{file, file + ".absent"} {
				args := []string{"id", "create", "--expected-binding-file", input}
				if c.home {
					args = append([]string{"--identity-home", seat}, args...)
				}
				if c.local {
					args = append(args, "--local")
				}
				if c.json {
					args = append(args, "--json")
				}
				args = append(args, c.flags...)
				var stdout, stderr bytes.Buffer
				exit := runCLI(args, &stdout, &stderr)
				diagnostic := stderr.String()
				if c.json {
					run := commandRun{exit: exit, stdout: stdout.Bytes(), stderr: stderr.Bytes()}
					diagnostic, _ = run.refusal(t)["message"].(string)
				}
				if exit != 2 || !strings.Contains(diagnostic, c.diagnostic) {
					t.Fatalf("exit %d, stdout %s, stderr %s; want usage %q", exit, stdout.String(), stderr.String(), c.diagnostic)
				}
				requireNoFile(t, seat)
			}
		})
	}
}

func TestGuardedLocalCreateRecordExhaustion(t *testing.T) {
	for _, suffix := range []string{"", " \n\t", "{}", "null", "garbage"} {
		t.Run("suffix "+suffix, func(t *testing.T) {
			seat := filepath.Join(canonicalDir(t), "seat")
			if err := standinghome.WriteMarker(seat); err != nil {
				t.Fatal(err)
			}
			want := guardedCreateRecord{Version: guardedCreateVersion, BindingID: "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10", AttemptKey: guardedAttempt, SeatHome: seat, IntentSHA256: strings.Repeat("a", 64), State: guardedCreateIntended}
			if err := writeGuardedCreateRecord(seat, want); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(seat, standinghome.SeatCreateFile)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(raw, suffix...), 0o600); err != nil {
				t.Fatal(err)
			}
			before := treeOf(t, seat)
			got, err := readGuardedCreateRecord(seat)
			if strings.TrimSpace(suffix) == "" {
				if err != nil || got == nil || !reflect.DeepEqual(*got, want) {
					t.Fatalf("valid writer output: %+v, %v", got, err)
				}
			} else if got != nil || refusalCode(err) != codeSeatBindingMismatch {
				t.Fatalf("malformed record accepted: %+v, %v", got, err)
			}
			if !reflect.DeepEqual(treeOf(t, seat), before) {
				t.Fatal("record read mutated the home")
			}
		})
	}
}
