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
	"unicode/utf8"
)

// bindingJSON is the world's binding as the operator's expected-binding file
// holds it.
func (w seatBindingMembershipWorld) bindingJSON(t *testing.T) map[string]any {
	t.Helper()
	root := canonicalDir(t)
	hash := strings.Repeat("a", 64)
	b := w.binding
	return map[string]any{
		"binding_id":    "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10",
		"client":        map[string]any{"path": filepath.Join(root, "bin", "aweb"), "sha256": hash, "edition": "standing", "integration_contract": 1},
		"instance_home": filepath.Join(root, "instance"),
		"seat_home":     b.SeatHome,
		"issuer": map[string]any{
			"identity_home": b.Issuer.IdentityHome, "id": b.Issuer.ID, "domain": b.Issuer.Domain,
			"registry_url": b.Issuer.RegistryURL, "did_key": b.Issuer.DIDKey,
		},
		"person":     b.Person,
		"enrollment": map[string]any{"path": filepath.Join(root, "enrollment.json"), "sha256": hash},
		"team": map[string]any{
			"id": b.Team.ID, "namespace": b.Team.Namespace, "name": b.Team.Name,
			"registry_url": b.Team.RegistryURL, "reader_home": b.Team.ReaderHome,
			"admission_home": filepath.Join(root, "admission"), "service_origin": b.Team.ServiceOrigin,
			"api_base": b.Team.APIBase,
			"delivery": map[string]any{"mode": "session", "runtime_owner": "external-session", "primary_identity_home": b.SeatHome},
		},
		"soul": map[string]any{"id": "aweb/agent", "resolution_revision": "rev-1"},
	}
}

// preflight runs the command line on file from a home the read must not
// touch, and checks the home was not created.
func (w seatBindingMembershipWorld) preflight(t *testing.T, file string) commandRun {
	t.Helper()
	ambient := filepath.Join(canonicalDir(t), "ambient")
	run := runCommandLine(t, w.op.stack.TXTResolver(), ambient, "id", "seat-binding", "preflight", "--expected-binding-file", file)
	if _, err := os.Stat(ambient); !os.IsNotExist(err) {
		t.Fatalf("the preflight touched the ambient home %s: %v", ambient, err)
	}
	if len(run.stdout) > seatBindingResultMaxBytes || bytes.Count(run.stdout, []byte("\n")) != 1 {
		t.Fatalf("stdout is not one document of at most %d bytes: %q", seatBindingResultMaxBytes, run.stdout)
	}
	return run
}

func asJSONObject(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSeatBindingPreflight(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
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
	surface := map[string]any{"name": "standing-seat-binding", "version": float64(1)}
	membership := handbackRef(t, encodeMembershipHandback(w.handback))
	create := func(t *testing.T, binding map[string]any) string {
		return writeSeatBindingJSON(t, map[string]any{
			"surface": seatBindingTestSurface(), "mode": "check", "stage": "before_create", "binding": binding,
			"membership": map[string]any{"path": membership.Path, "sha256": membership.SHA256},
		})
	}

	t.Run("before_create answers the facts it verified", func(t *testing.T) {
		out := w.preflight(t, create(t, w.bindingJSON(t))).answer(t, "surface", "mode", "stage", "binding_id", "machine", "team", "seat_home", "membership")
		want := map[string]any{
			"surface": surface, "mode": "check", "stage": "before_create", "binding_id": "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10",
			"machine": asJSONObject(t, machine), "team": asJSONObject(t, team), "seat_home": "fresh",
			"membership": map[string]any{"team_id": w.op.teamID, "certificate_id": w.handback.CertificateID, "certificate_sha256": w.handback.CertificateSHA256, "verified": true},
		}
		if !reflect.DeepEqual(out, want) {
			t.Fatalf("answer %v\nwant %v", out, want)
		}
	})

	t.Run("resolve answers the binding with the machine's actual key", func(t *testing.T) {
		bound := asJSONObject(t, w.bindingJSON(t))
		expected := asJSONObject(t, bound)
		expected["issuer"].(map[string]any)["did_key"] = nil
		file := writeSeatBindingJSON(t, map[string]any{"surface": seatBindingTestSurface(), "mode": "resolve", "expected": expected})
		out := w.preflight(t, file).answer(t, "surface", "mode", "binding", "machine", "team")
		want := map[string]any{"surface": surface, "mode": "resolve", "binding": bound, "machine": asJSONObject(t, machine), "team": asJSONObject(t, team)}
		if !reflect.DeepEqual(out, want) {
			t.Fatalf("answer %v\nwant %v", out, want)
		}
	})

	t.Run("a seat home that already holds an identity", func(t *testing.T) {
		binding := w.bindingJSON(t)
		binding["seat_home"] = w.machine.Root
		binding["team"].(map[string]any)["delivery"].(map[string]any)["primary_identity_home"] = w.machine.Root
		run := w.preflight(t, create(t, binding))
		if refused := run.refusal(t); refused["code"] != codeSeatBindingMismatch || run.exit != 2 {
			t.Fatalf("exit %d, refusal %v", run.exit, refused)
		}
	})

	t.Run("an expected-binding file others can write", func(t *testing.T) {
		file := create(t, w.bindingJSON(t))
		if err := os.Chmod(file, 0o620); err != nil {
			t.Fatal(err)
		}
		run := w.preflight(t, file)
		if refused := run.refusal(t); refused["code"] != codeSeatBindingInput || run.exit != 2 {
			t.Fatalf("exit %d, refusal %v", run.exit, refused)
		}
	})
}

func TestSeatBindingPreflightAnswersOnlyAsJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"id", "seat-binding", "preflight", "--expected-binding-file", writeSeatBindingJSON(t, seatBindingTestCreate(t))}, &stdout, &stderr)
	if exit != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "--json") {
		t.Fatalf("exit %d, stdout %q, stderr %q", exit, stdout.String(), stderr.String())
	}
}

func TestSeatBindingRefusalTextIsBounded(t *testing.T) {
	long := "a" + strings.Repeat("é", seatBindingErrorTextMaxBytes)
	for _, r := range []*refusal{seatBindingInputRefusal("%s", long), seatBindingMismatch("%s", long), seatBindingUnavailable("%s", long)} {
		if len(r.message) > seatBindingErrorTextMaxBytes || !utf8.ValidString(r.message) || !strings.HasPrefix(long, r.message) {
			t.Fatalf("%s message of %d bytes", r.code, len(r.message))
		}
	}
}
