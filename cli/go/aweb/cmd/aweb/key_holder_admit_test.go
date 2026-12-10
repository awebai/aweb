package main

import (
	"bytes"
	"context"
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

// newKeyHolderSeatWorld is the seat-binding world of an organisation whose
// keys are its key holder's: Bob, whose ID the holder issued, is in its team
// crew, and his machine issues the seat.
func newKeyHolderSeatWorld(t *testing.T, ctx context.Context) (seatBindingMembershipWorld, *keyHolder) {
	t.Helper()
	h := newHolderWorld(t, ctx)
	held := prepareHeldPerson(t, ctx, h)
	if _, err := held.register(ctx, h.Holder.issuePerson(t, held.Prepared.ID, held.Prepared.DIDKey)); err != nil {
		t.Fatalf("Bob registers: %v", err)
	}
	record, err := awconfig.LoadHumanRecord(h.Domain, held.Prepared.ID)
	if err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs(filepath.Join("testdata", "key_holder_team.py"))
	if err != nil {
		t.Fatal(err)
	}
	add := exec.Command("uv", "run", "--offline", "--frozen", "--project", keyHolderProject(t), "python", script,
		h.Holder.State, h.Stack.RegistryURL, "crew", record.StableID, record.DIDKey)
	var stderr bytes.Buffer
	add.Stderr = &stderr
	certificateID, err := add.Output()
	if err != nil {
		t.Fatalf("the holder's team: %v: %s", err, stderr.String())
	}
	h.Holder.serve(t)

	person := personWorld{Stack: h.Stack, Domain: h.Domain, Resolver: h.Stack.TXTResolver(), Person: record, Keychain: held.Keychain}
	machine, machineID, _ := person.machineUnderPerson(t, ctx)
	teamID := awid.BuildTeamID(h.Domain, "crew")
	return seatBindingMembershipWorld{
		op:      serviceOperator{createWorld: createWorld{stack: h.Stack, domain: h.Domain}, teamID: teamID},
		person:  person,
		machine: machine,
		binding: seatBinding{
			SeatHome: filepath.Join(canonicalDir(t), "seat"),
			Issuer:   machineIssuer(t, machine, machineID, person),
			Person:   record.StableID,
			Team: seatBindingTeam{
				ID: teamID, Namespace: h.Domain, Name: "crew", RegistryURL: h.Stack.RegistryURL,
				ReaderHome: machine.Root, ServiceOrigin: "https://service.example", APIBase: "https://service.example/api",
			},
		},
		handback: person.memberHandback(t, ctx, h.Stack.RegistryURL, h.Domain, "crew", strings.TrimSpace(string(certificateID))),
	}, h.Holder
}

// keyHolderAdmit runs the guarded admit of file through the key holder.
func (w seatBindingMembershipWorld) keyHolderAdmit(t *testing.T, origin, key, file string, flags ...string) commandRun {
	t.Helper()
	previous := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	defer func() { teamServiceResolver = previous }()
	var stdout, stderr bytes.Buffer
	exit := runCLI(append([]string{"id", "team", "add-member", "--team", w.binding.Team.Name, "--namespace", w.binding.Team.Namespace,
		"--did", key, "--name", "seat-agent", "--local", "--expected-binding-file", file, "--key-holder", origin, "--json"}, flags...), &stdout, &stderr)
	return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
}

// TestKeyHolderAdmitsAMachinesAgent: the machine asks its organisation's key
// holder and the seat takes the one certificate it signed; the same request
// answers the same admission, and once the machine is revoked the holder
// admits no other of its seats.
func TestKeyHolderAdmitsAMachinesAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	w, holder := newKeyHolderSeatWorld(t, ctx)
	binding, key := w.handedOff(t, "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
	file := w.admitEffect(t, binding, key, admitAttempt)

	for _, flags := range [][]string{{"--founder-home", canonicalDir(t)}, {"--identity-home", w.machine.Root}} {
		run := w.keyHolderAdmit(t, holder.Origin, key, file, flags...)
		if run.exit != 2 || !strings.Contains(string(run.stdout)+string(run.stderr), "--key-holder is the admission's only authority") {
			t.Fatalf("with %s: exit %d; %s%s", flags[0], run.exit, run.stdout, run.stderr)
		}
	}
	holder.stop(t)
	unreachable := w.keyHolderAdmit(t, holder.Origin, key, file)
	requireGuardRefusal(t, unreachable, codeSeatBindingUnavailable, 1)
	if message, _ := unreachable.refusal(t)["message"].(string); !strings.Contains(message, "run the same request again") {
		t.Fatalf("refusal %q does not say to run it again", message)
	}
	holder.serve(t)

	run := w.keyHolderAdmit(t, holder.Origin, key, file)
	first := admitAnswer(t, run)
	if first["status"] != admissionStatusAdmitted || first["registration"] != registrationCurrent {
		t.Fatalf("admit %v", first)
	}
	again := admitAnswer(t, w.keyHolderAdmit(t, holder.Origin, key, file))
	if again["status"] != admissionStatusAlready || !reflect.DeepEqual(again["admission"], first["admission"]) {
		t.Fatalf("admit again %v, want %v", again, first)
	}

	receipt := filepath.Join(canonicalDir(t), "admit-result.json")
	if err := os.WriteFile(receipt, run.stdout, 0o600); err != nil {
		t.Fatal(err)
	}
	fetch := withIntent(t, w.fetchEffect(t, binding, key, receipt, first), file)
	fetched := w.guardedFetch(t, binding["seat_home"].(string), first["admission"].(map[string]any)["certificate_id"].(string), fetch)
	if fetched.exit != 0 {
		t.Fatalf("the seat takes its certificate: exit %d; %s%s", fetched.exit, fetched.stdout, fetched.stderr)
	}

	other, otherKey := w.handedOff(t, "1b2c3d4e-5f6a-4b7c-8d8e-0f1a2b3c4d5e")
	otherFile := w.admitEffect(t, other, otherKey, admitAttempt)
	w.revokeMachine(t, ctx)
	refused := w.keyHolderAdmit(t, holder.Origin, otherKey, otherFile)
	requireGuardRefusal(t, refused, codeSeatBindingMismatch, 2)
	if message, _ := refused.refusal(t)["message"].(string); !strings.Contains(message, "aweb machine add") {
		t.Fatalf("refusal %q does not say how to add the machine again", message)
	}
}
