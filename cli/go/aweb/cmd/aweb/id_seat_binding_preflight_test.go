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

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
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
	return w.preflightWith(t, w.op.stack.TXTResolver(), file)
}

// preflightWith is preflight with resolver answering its DNS reads.
func (w seatBindingMembershipWorld) preflightWith(t *testing.T, resolver awid.TXTResolver, file string) commandRun {
	t.Helper()
	ambient := filepath.Join(canonicalDir(t), "ambient")
	run := runCommandLine(t, resolver, ambient, "id", "seat-binding", "preflight", "--expected-binding-file", file)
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
	machine, err := machineFactsNow(ctx, w.binding.Issuer, w.binding.Person, resolver)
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
		out := w.preflight(t, create(t, w.bindingJSON(t))).answer(t, "surface", "mode", "stage", "binding_id", "machine", "seat_home", "membership")
		want := map[string]any{
			"surface": surface, "mode": "check", "stage": "before_create", "binding_id": "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10",
			"machine": asJSONObject(t, machine), "seat_home": "fresh",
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
		out := w.preflightWith(t, failingTXTResolver{}, file).answer(t, "surface", "mode", "binding")
		want := map[string]any{"surface": surface, "mode": "resolve", "binding": bound}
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

// newSplitSeatWorld is a seat binding across two registries: the person and
// machine at R, and a private team with its signed server record and the
// person's current global membership at TR, with env added to the stack's.
func newSplitSeatWorld(t *testing.T, ctx context.Context, env ...string) (seatBindingMembershipWorld, *crossIssuerWorld) {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	cross := newCrossIssuerWorld(t, ctx, append([]string{"AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api"}, env...)...)
	personStack := cross.stack
	personStack.RegistryURL = cross.idRegistry
	person := registeredPerson(t, ctx, personStack, cross.idRegistry, cross.idDomain, cross.idNamespaceKey)
	machine, machineID, _ := person.machineUnderPerson(t, ctx)

	home := filepath.Join(canonicalDir(t), "operator")
	if err := standinghome.WriteMarker(home); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerKey(home, cross.teamDomain, cross.teamNamespaceKey); err != nil {
		t.Fatal(err)
	}
	pin, err := awid.CanonicalRegistryServerOrigin(cross.teamRegistry)
	if err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerMeta(home, cross.teamDomain, &awconfig.ControllerMeta{
		Domain: cross.teamDomain, ControllerDID: didOf(cross.teamNamespaceKey), RegistryURL: pin, CreatedAt: "2026-11-30T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	operator := createWorld{stack: cross.stack, domain: cross.teamDomain, controller: cross.teamNamespaceKey, home: home}
	if _, err := operator.teamCreate(t, ctx, "crew", cross.stack.TXTResolver()); err != nil {
		t.Fatal(err)
	}
	op := serviceOperator{createWorld: operator, teamID: awid.BuildTeamID(cross.teamDomain, "crew"), origin: strings.TrimSuffix(cross.stack.ServerURL, "/api"), base: cross.stack.ServerURL}
	op.setServer(t, op.base).answer(t, serverKeys...)
	added, err := executeTeamAddMember(ctx, resolvedHome(t, home), teamAddMemberRequest{
		Team: "crew", Namespace: cross.teamDomain, DID: person.Person.DIDKey, DIDAW: person.Person.StableID, Name: "person", Global: true, Registry: pin,
	}, cross.stack.TXTResolver())
	if err != nil {
		t.Fatal(err)
	}
	w := seatBindingMembershipWorld{
		op: op, person: person, machine: machine,
		binding: seatBinding{
			SeatHome: filepath.Join(canonicalDir(t), "seat"),
			Issuer:   machineIssuer(t, machine, machineID, person),
			Person:   person.Person.StableID,
			Team:     seatBindingTeam{ID: op.teamID, Namespace: op.domain, Name: "crew", RegistryURL: pin, ReaderHome: op.member(t, ctx), ServiceOrigin: op.origin, APIBase: op.base},
		},
		handback: person.memberHandback(t, ctx, pin, op.domain, "crew", added.CertificateID),
	}
	if awid.SameRegistryOrigin(w.binding.Issuer.RegistryURL, w.binding.Team.RegistryURL) {
		t.Fatalf("the issuer's registry %s is the team's", w.binding.Issuer.RegistryURL)
	}
	return w, cross
}

// A seat whose machine is at another registry than its team is a seat like
// any other (docs/aweb-sot.md, "Local membership evidence for standing": "a
// local seat whose nearest registered identity is its machine at the other
// registry"; aweb-adyx.43.3). Across R and TR, each fact verifies on its own,
// resolve answers, and before_create answers too, with the machine's home
// unchanged and the seat home still absent. The first version refused this
// split (r4 §2.1); this was its control. The same-registry answer is
// TestSeatBindingPreflight's.
func TestSeatBindingPreflightAnswersAcrossTwoRegistries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, cross := newSplitSeatWorld(t, ctx)
	machine := w.machine
	bound := w.bindingJSON(t)
	machineBefore := treeOf(t, machine.Root)
	resolver := cross.stack.TXTResolver()

	t.Run("the membership verifies on its own, and resolve answers the binding", func(t *testing.T) {
		if _, _, err := membershipFactsNow(ctx, handbackRef(t, encodeMembershipHandback(w.handback)), w.binding, resolver); err != nil {
			t.Fatalf("the split membership: %v", err)
		}
		expected := asJSONObject(t, bound)
		expected["issuer"].(map[string]any)["did_key"] = nil
		file := writeSeatBindingJSON(t, map[string]any{"surface": seatBindingTestSurface(), "mode": "resolve", "expected": expected})
		w.preflight(t, file).answer(t, "surface", "mode", "binding")
	})

	t.Run("before_create answers the split", func(t *testing.T) {
		membership := handbackRef(t, encodeMembershipHandback(w.handback))
		file := writeSeatBindingJSON(t, map[string]any{
			"surface": seatBindingTestSurface(), "mode": "check", "stage": "before_create", "binding": bound,
			"membership": map[string]any{"path": membership.Path, "sha256": membership.SHA256},
		})
		if run := w.preflight(t, file); run.exit != 0 {
			t.Fatalf("exit %d, %s; want before_create's answer", run.exit, run.stdout)
		}
	})

	if !reflect.DeepEqual(treeOf(t, machine.Root), machineBefore) {
		t.Fatal("the preflight changed the machine's home")
	}
	requireNoFile(t, w.binding.SeatHome)
}
