package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// newFounderSeatWorld is the seat-binding world on an own-domain founding:
// the founder binds the admin team to its service, the person, whose ID
// another namespace issued, joins the admin team, and their machine issues
// the seat. Only the founder home holds the admin team's key. The founding,
// the person, the machine and the seat share the founding's registry.
func newFounderSeatWorld(t *testing.T, ctx context.Context) (seatBindingMembershipWorld, foundedWorld) {
	t.Helper()
	return newFounderSeatWorldIn(t, ctx, "admin")
}

// newFounderSeatWorldIn is newFounderSeatWorld in the founding's team named
// team.
func newFounderSeatWorldIn(t *testing.T, ctx context.Context, team string, env ...string) (seatBindingMembershipWorld, foundedWorld) {
	t.Helper()
	// The founder's machine is not the person's.
	f := newFoundedWorldIn(t, ctx, filepath.Join(canonicalDir(t), "founder"), env...)
	resolver := f.stack.TXTResolver()
	teamID := awid.BuildTeamID(f.domain, team)
	base := f.stack.ServerURL
	_, origin, err := awid.CanonicalTeamServerURL(base)
	if err != nil {
		t.Fatal(err)
	}
	authority := founderTeamAuthority(f.home, resolver)
	if _, err := registerTeamWithService(ctx, teamID, base, resolver, authority); err != nil {
		t.Fatalf("register the team with its service: %v", err)
	}
	if _, err := setTeamServer(ctx, team, f.domain, base, resolver, authority); err != nil {
		t.Fatalf("publish the team's server record: %v", err)
	}
	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: f.person.Person.StableID, HumanDomain: f.person.Domain, Team: teamID, Name: "bob",
	}, resolver, founderTeamController(f.home, resolver))
	if err != nil {
		t.Fatalf("the founder invites the person: %v", err)
	}
	joined, err := executeTeamJoin(ctx, personTerminal(f.person), invited.Invitation, resolver)
	if err != nil || joined.Status != "joined" {
		t.Fatalf("the person joins: %+v, %v", joined, err)
	}

	stack := f.stack
	stack.RegistryURL = f.pin
	person := f.person
	person.Stack = stack
	machine, machineID, _ := person.machineUnderPerson(t, ctx)
	w := seatBindingMembershipWorld{
		op:      serviceOperator{createWorld: createWorld{stack: stack, domain: f.domain}, teamID: teamID, origin: origin, base: base},
		person:  person,
		machine: machine,
		binding: seatBinding{
			SeatHome: filepath.Join(canonicalDir(t), "seat"),
			Issuer:   machineIssuer(t, machine, machineID, person),
			Person:   person.Person.StableID,
			Team: seatBindingTeam{
				ID: teamID, Namespace: f.domain, Name: team, RegistryURL: f.pin,
				ReaderHome: machine.Root, ServiceOrigin: origin, APIBase: base,
			},
		},
		handback: person.memberHandback(t, ctx, f.pin, f.domain, team, joined.CertificateID),
	}
	return w, f
}

// handedOff is a seat for bindingID issued through the guarded exchange,
// whose binding hands its admission off: it names no admitter.
func (w seatBindingMembershipWorld) handedOff(t *testing.T, bindingID string) (map[string]any, string) {
	t.Helper()
	binding, key, q, requestID, response := w.approvedForSeat(t, bindingID)
	run := w.guardedImport(t, w.op.stack.TXTResolver(), binding["seat_home"].(string), response, w.importEffect(t, binding, key, importAttempt, requestID, q, response))
	if run.exit != 0 {
		t.Fatalf("import: exit %d; %s", run.exit, run.stdout)
	}
	team := binding["team"].(map[string]any)
	team["admission"] = "handoff"
	team["admission_home"] = nil
	return binding, key
}

// founderAdmit runs the guarded admit of file as the founder home answers a
// hand-off: no standing home is selected.
func (w seatBindingMembershipWorld) founderAdmit(t *testing.T, founderHome, key, file string) commandRun {
	t.Helper()
	previous := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	defer func() { teamServiceResolver = previous }()
	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"id", "team", "add-member", "--team", w.binding.Team.Name, "--namespace", w.binding.Team.Namespace,
		"--did", key, "--name", "seat-agent", "--local", "--expected-binding-file", file, "--founder-home", founderHome, "--json"}, &stdout, &stderr)
	return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
}

// carriedOver is file's request carried to a directory of its own.
func carriedOver(t *testing.T, file string) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	carried := filepath.Join(canonicalDir(t), filepath.Base(file))
	if err := os.WriteFile(carried, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return carried
}

// onTheFounderMachine is the founder's machine answering the hand-off of
// file: the request is carried over to a directory of the founder's own, and
// everything of the person's machine is moved out of reach: the person's
// home and custody, the machine's home, the seat's home and the membership
// artifact the request names. It returns the carried request.
func (w seatBindingMembershipWorld) onTheFounderMachine(t *testing.T, file string) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	carried := carriedOver(t, file)
	away := []string{os.Getenv("HOME"), w.machine.Root, request["binding"].(map[string]any)["seat_home"].(string)}
	if membership, ok := request["membership"].(map[string]any); ok {
		away = append(away, membership["path"].(string))
	}
	for _, path := range away {
		if err := os.Rename(path, path+".on-the-person-machine"); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", canonicalDir(t))
	return carried
}

// rewrittenRequest is file's request with change applied, written as a
// request of its own.
func rewrittenRequest(t *testing.T, file string, change func(request map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	change(request)
	return writeSeatBindingJSON(t, request)
}

// revokeMachine revokes the machine's current ID certificate with the
// machine's own key, as a subject may, so the seat's chain no longer
// verifies at the registry.
func (w seatBindingMembershipWorld) revokeMachine(t *testing.T, ctx context.Context) {
	t.Helper()
	chain, err := standinghome.LoadInstalledChain(w.machine.Root)
	if err != nil || chain == nil {
		t.Fatalf("the machine's chain: %v", err)
	}
	head := leafIDOfChain(t, chain)
	key, err := awid.LoadSigningKey(filepath.Join(w.machine.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registrysel.Client(w.person.Resolver, w.binding.Issuer.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RevokeIDCertificateAt(ctx, w.binding.Issuer.RegistryURL, w.binding.Issuer.Domain, w.binding.Issuer.ID, awid.KeySigner(key), &head, nil); err != nil {
		t.Fatalf("revoke the machine: %v", err)
	}
}

// TestFounderHomeRefusesEvidenceThatIsNotThisSeats: on its own machine, the
// founder home admits only on evidence that is the handed-off seat's, under
// the bound machine and person, valid at the registry. Each other request
// is refused, saying why, and nothing is signed or kept.
func TestFounderHomeRefusesEvidenceThatIsNotThisSeats(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	w, f := newFounderSeatWorld(t, ctx)
	binding, key := w.handedOff(t, "f8091a2b-3c4d-4e5f-a607-18293a4b5c6d")
	bindingID := binding["binding_id"].(string)
	request := w.admitEffect(t, binding, key, admitAttempt)
	machineChain, err := standinghome.LoadInstalledChain(w.machine.Root)
	if err != nil {
		t.Fatal(err)
	}
	machineHeader, err := awid.EncodeIDChainHeader(machineChain)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, code, says string
		change           func(map[string]any)
	}{
		{"a chain whose leaf is another identity", codeSeatBindingMismatch, "not the seat in", func(r map[string]any) {
			r["evidence"].(map[string]any)["seat_chain"] = machineHeader
		}},
		{"a binding naming another machine", codeSeatBindingMismatch, "immediate parent is", func(r map[string]any) {
			r["binding"].(map[string]any)["issuer"].(map[string]any)["id"] = w.person.Person.StableID
		}},
		{"a binding naming another machine key", codeSeatBindingMismatch, "was issued by the key", func(r map[string]any) {
			r["binding"].(map[string]any)["issuer"].(map[string]any)["did_key"] = didOf(newKey(t))
		}},
		{"a binding naming another person", codeSeatBindingMismatch, "not an agent directly under the bound person", func(r map[string]any) {
			r["binding"].(map[string]any)["person"] = w.binding.Issuer.ID
		}},
		{"a hand-back that is not the request's", codeSeatBindingInput, "input.evidence.membership's sha256 is not input.membership.sha256", func(r map[string]any) {
			r["evidence"].(map[string]any)["membership"] = base64.StdEncoding.EncodeToString([]byte("{}"))
		}},
	}
	files := make([]string, len(cases))
	for i, c := range cases {
		files[i] = rewrittenRequest(t, request, c.change)
	}
	w.revokeMachine(t, ctx)
	revoked := w.onTheFounderMachine(t, request)
	for i, c := range cases {
		files[i] = carriedOver(t, files[i])
		t.Run(c.name, func(t *testing.T) {
			refused := w.founderAdmit(t, f.home, key, files[i])
			requireGuardRefusal(t, refused, c.code, 2)
			if message, _ := refused.refusal(t)["message"].(string); !strings.Contains(message, c.says) {
				t.Fatalf("refusal %q does not say %q", message, c.says)
			}
		})
	}
	t.Run("a chain whose machine is revoked", func(t *testing.T) {
		refused := w.founderAdmit(t, f.home, key, revoked)
		requireGuardRefusal(t, refused, codeSeatBindingMismatch, 2)
		if message, _ := refused.refusal(t)["message"].(string); !strings.Contains(message, "chain does not verify") {
			t.Fatalf("refusal %q does not say the chain does not verify", message)
		}
	})
	if record, err := readAdmissionRecord(f.home, bindingID); err != nil || record != nil {
		t.Fatalf("a refused admission was kept: %+v, %v", record, err)
	}
}

// idHolder is an identity with its key and its current chain.
type idHolder struct {
	id, didKey string
	key        ed25519.PrivateKey
	chain      map[string]any
}

// issues signs childID as parent's agent with the certificate primitive
// itself, as a member's altered client could: aweb's own invitations make
// no such child.
func (w seatBindingMembershipWorld) issues(t *testing.T, ctx context.Context, parent idHolder, childID string) map[string]any {
	t.Helper()
	pin, domain := w.binding.Issuer.RegistryURL, w.binding.Issuer.Domain
	registry, err := registrysel.Client(w.person.Resolver, pin)
	if err != nil {
		t.Fatal(err)
	}
	evidence := idexchange.StatusAt(registry, w.person.Resolver, pin).IDChainEvidence(ctx, parent.chain, awid.IDChainSubject{ID: parent.id, DIDKey: parent.didKey}, domain)
	chain, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(canonicalDir(t), "issuance")}, awid.IDChild{
		ID: childID, Domain: domain, Parent: map[string]any{"kind": "identity", "id": parent.id}, Kind: "agent",
	}, parent.chain["certificates"].([]any), evidence, awid.KeySigner(parent.key), time.Now())
	if err != nil {
		t.Fatalf("%s issues %s: %v", parent.id, childID, err)
	}
	return chain
}

// registeredUnder is a new registered agent that parent issued.
func (w seatBindingMembershipWorld) registeredUnder(t *testing.T, ctx context.Context, parent idHolder) idHolder {
	t.Helper()
	pin, key := w.binding.Issuer.RegistryURL, newKey(t)
	child := idHolder{id: awid.ComputeStableID(key.Public().(ed25519.PublicKey)), didKey: didOf(key), key: key}
	registry, err := registrysel.Client(w.person.Resolver, pin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterIdentity(ctx, pin, child.didKey, child.id, key); err != nil {
		t.Fatalf("register %s: %v", child.id, err)
	}
	child.chain = w.issues(t, ctx, parent, child.id)
	if _, err := registry.RegisterIDCertificateAt(ctx, pin, child.chain, awid.KeySigner(key), nil, nil); err != nil {
		t.Fatalf("register %s's certificate: %v", child.id, err)
	}
	return child
}

// machineHolder is the bound machine.
func (w seatBindingMembershipWorld) machineHolder(t *testing.T) idHolder {
	t.Helper()
	chain, err := standinghome.LoadInstalledChain(w.machine.Root)
	if err != nil || chain == nil {
		t.Fatalf("the machine's chain: %v", err)
	}
	key, err := awid.LoadSigningKey(filepath.Join(w.machine.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	return idHolder{id: w.binding.Issuer.ID, didKey: didOf(key), key: key, chain: chain}
}

// personHolder is the bound person.
func (w seatBindingMembershipWorld) personHolder(t *testing.T) idHolder {
	t.Helper()
	person := w.person.Person
	dir, err := awconfig.HumanRecordDir(w.person.Domain, person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	installed, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil || installed == nil {
		t.Fatalf("the person's chain: %v", err)
	}
	blob, err := w.person.Keychain.LoadHumanKey(person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := awid.ImportHumanKeyBackup(blob, []byte(personPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	return idHolder{id: person.StableID, didKey: person.DIDKey, key: key, chain: installed.Bundle}
}

// TestFounderHomeAdmitsOnlyFromAMachineDirectlyUnderThePerson: a seat with a
// valid chain to the bound person is refused unless the identity that issued
// it is an agent directly under that person, and nothing is kept.
func TestFounderHomeAdmitsOnlyFromAMachineDirectlyUnderThePerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	w, f := newFounderSeatWorld(t, ctx)
	binding, key := w.handedOff(t, "091a2b3c-4d5e-4f60-b718-293a4b5c6d7e")
	request := w.admitEffect(t, binding, key, admitAttempt)

	cases := []struct {
		name, bindingID string
		issuer          idHolder
		seat            string
	}{
		{"a machine under another agent", "1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f9", w.registeredUnder(t, ctx, w.machineHolder(t)), didOf(newKey(t))},
		{"the person, with no machine", "2b3c4d5e-6f70-4182-93a4-b5c6d7e8f90a", w.personHolder(t), didOf(newKey(t))},
	}
	files := make([]string, len(cases))
	for i, c := range cases {
		header, err := awid.EncodeIDChainHeader(w.issues(t, ctx, c.issuer, c.seat))
		if err != nil {
			t.Fatal(err)
		}
		files[i] = rewrittenRequest(t, request, func(r map[string]any) {
			r["seat"].(map[string]any)["did_key"] = c.seat
			r["call"].(map[string]any)["arguments"].(map[string]any)["did"] = c.seat
			r["binding"].(map[string]any)["binding_id"] = c.bindingID
			issuer := r["binding"].(map[string]any)["issuer"].(map[string]any)
			issuer["id"], issuer["did_key"] = c.issuer.id, c.issuer.didKey
			r["evidence"].(map[string]any)["seat_chain"] = header
		})
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			refused := w.founderAdmit(t, f.home, c.seat, files[i])
			requireGuardRefusal(t, refused, codeSeatBindingMismatch, 2)
			if message, _ := refused.refusal(t)["message"].(string); !strings.Contains(message, "not an agent directly under the bound person") {
				t.Fatalf("refusal %q does not say the machine is not directly under the person", message)
			}
			if record, err := readAdmissionRecord(f.home, c.bindingID); err != nil || record != nil {
				t.Fatalf("a refused admission was kept: %+v, %v", record, err)
			}
		})
	}
}

// TestFounderHomeAdmitsAHandedOffSeat: a seat whose binding hands its
// admission off is admitted by the founder home that holds the admin team's
// key. The certificate is signed once and kept in the founder home before its
// only POST; a replay answers the kept admission, and an answer lost after the
// POST is recovered from the team's record without the admin key.
func TestFounderHomeAdmitsAHandedOffSeat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")

	t.Run("admits once and answers again for the same attempt", func(t *testing.T) {
		w, f := newFounderSeatWorld(t, ctx)
		resolver := w.op.stack.TXTResolver()
		binding, key := w.handedOff(t, "f2a3b4c5-d6e7-4f80-91a2-b3c4d5e6f708")
		bindingID := binding["binding_id"].(string)
		file := w.admitEffect(t, binding, key, admitAttempt)

		// The hand-off is answered only where the team key is held, and the
		// refusal says so.
		standing := w.guardedAdmit(t, resolver, w.machine.Root, key, file)
		requireGuardRefusal(t, standing, codeSeatBindingMismatch, 2)
		if message, _ := standing.refusal(t)["message"].(string); !strings.Contains(message, "--founder-home") {
			t.Fatalf("the standing home's refusal %q does not name --founder-home", message)
		}

		first := admitAnswer(t, w.founderAdmit(t, f.home, key, file))
		record, err := readAdmissionRecord(f.home, bindingID)
		if err != nil || record == nil || record.State != admissionRegistered {
			t.Fatalf("the founder home's kept admission %+v, %v", record, err)
		}
		want := map[string]any{"team_id": w.binding.Team.ID, "registry_url": w.binding.Team.RegistryURL, "member_did_key": key, "certificate_id": record.CertificateID, "certificate_sha256": record.CertificateSHA256}
		if first["status"] != admissionStatusAdmitted || first["registration"] != registrationCurrent || !reflect.DeepEqual(first["admission"], want) ||
			first["attempt_key"] != admitAttempt || first["intent_sha256"] != fileSHA256(t, file) {
			t.Fatalf("answer %v", first)
		}
		again := admitAnswer(t, w.founderAdmit(t, f.home, key, file))
		if again["status"] != admissionStatusAlready || again["registration"] != registrationCurrent || !reflect.DeepEqual(again["admission"], want) {
			t.Fatalf("replay %v", again)
		}
		if kept, _ := readAdmissionRecord(f.home, bindingID); !reflect.DeepEqual(kept, record) {
			t.Fatal("the replay changed the kept admission")
		}
		if _, err := os.Stat(standinghome.TeamKeyPath(f.home, f.domain, "admin")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the founder home grew a copy of the admin key: %v", err)
		}
	})

	t.Run("its answer lost after the POST: recovered without the admin key", func(t *testing.T) {
		w, f := newFounderSeatWorld(t, ctx)
		binding, key := w.handedOff(t, "c5d6e7f8-091a-4b2c-93d4-e5f60718293a")
		bindingID := binding["binding_id"].(string)
		file := w.admitEffect(t, binding, key, admitAttempt)
		afterGuardedAdmitPosted = func() error { return errors.New("interrupted") }
		run := w.founderAdmit(t, f.home, key, file)
		afterGuardedAdmitPosted = nil
		if run.exit == 0 {
			t.Fatalf("the interrupted admission answered %s", run.stdout)
		}
		record, err := readAdmissionRecord(f.home, bindingID)
		if err != nil || record == nil || record.State != admissionSigned {
			t.Fatalf("kept admission %+v, %v", record, err)
		}
		// Permission to sign has ended: recovery needs no admin key.
		adminKey := filepath.Join(f.home, "admin.key")
		if err := os.Rename(adminKey, adminKey+".away"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Rename(adminKey+".away", adminKey) })
		// A run that holds the home when the recovery marks its record is
		// waited for.
		found := releasedWhenFound(t, heldFounderHome(t, f.home), 2)
		recovered := admitAnswer(t, w.founderAdmit(t, f.home, key, file))
		if *found < 2 {
			t.Fatalf("the recovery found the home held %d times; want it to ask again", *found)
		}
		if recovered["status"] != admissionStatusRecovered || recovered["registration"] != registrationCurrent ||
			recovered["admission"].(map[string]any)["certificate_id"] != record.CertificateID {
			t.Fatalf("recovery %v", recovered)
		}
		if kept, _ := readAdmissionRecord(f.home, bindingID); kept == nil || kept.State != admissionRegistered || !sameCommitment(kept, record) {
			t.Fatalf("recovery's kept admission %+v", kept)
		}
	})

	t.Run("on its own machine, with nothing of the person's machine in reach", func(t *testing.T) {
		w, f := newFounderSeatWorld(t, ctx)
		binding, key := w.handedOff(t, "e7f8091a-2b3c-4d4e-95f6-0718293a4b5c")
		bindingID := binding["binding_id"].(string)
		carried := w.onTheFounderMachine(t, w.admitEffect(t, binding, key, admitAttempt))
		admitted := admitAnswer(t, w.founderAdmit(t, f.home, key, carried))
		record, err := readAdmissionRecord(f.home, bindingID)
		if err != nil || record == nil || record.State != admissionRegistered {
			t.Fatalf("the founder home's kept admission %+v, %v", record, err)
		}
		if admitted["status"] != admissionStatusAdmitted || admitted["registration"] != registrationCurrent ||
			admitted["admission"].(map[string]any)["certificate_id"] != record.CertificateID || admitted["intent_sha256"] != fileSHA256(t, carried) {
			t.Fatalf("answer %v", admitted)
		}
	})

	t.Run("--founder-home answers only a hand-off", func(t *testing.T) {
		w, f := newFounderSeatWorld(t, ctx)
		binding, key := w.handedOff(t, "d6e7f809-1a2b-4c3d-84e5-f60718293a4b")
		team := binding["team"].(map[string]any)
		team["admission"] = "controller"
		team["admission_home"] = w.machine.Root
		file := w.admitEffect(t, binding, key, admitAttempt)
		refused := w.founderAdmit(t, f.home, key, file)
		requireGuardRefusal(t, refused, codeSeatBindingMismatch, 2)
		if message, _ := refused.refusal(t)["message"].(string); !strings.Contains(message, "hand-off") {
			t.Fatalf("the founder home's refusal %q does not say it answers a hand-off", message)
		}
	})
}

// withIntent is the guarded fetch's file for a hand-off: the admission also
// names the admit intent the seat handed off.
func withIntent(t *testing.T, check, intent string) string {
	t.Helper()
	raw, err := os.ReadFile(check)
	if err != nil {
		t.Fatal(err)
	}
	var input map[string]any
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	if intent != "" {
		input["prior"].(map[string]any)["intent"] = map[string]any{"path": intent, "sha256": fileSHA256(t, intent)}
	}
	return writeSeatBindingJSON(t, input)
}

// TestHandedOffSeatActivatesByItsOwnFetch: a hand-off's activation
// reads no admitter's record. Its proof is the owner's receipt, one closed
// current admit answer that is this start's own (the admit intent it handed
// off, by binding, attempt and intent), and the seat's own fetch of that
// certificate at the bound registry. The founder home is moved away before
// the check, so nothing of it can be read.
func TestHandedOffSeatActivatesByItsOwnFetch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	w, f := newFounderSeatWorld(t, ctx)
	binding, key := w.handedOff(t, "a3b4c5d6-e7f8-4091-a2b3-c4d5e6f70819")
	intent := w.admitEffect(t, binding, key, admitAttempt)
	run := w.founderAdmit(t, f.home, key, intent)
	answer := admitAnswer(t, run)
	receipt := filepath.Join(canonicalDir(t), "admit-result.json")
	if err := os.WriteFile(receipt, run.stdout, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(f.home, f.home+".away"); err != nil {
		t.Fatal(err)
	}

	seat := binding["seat_home"].(string)
	admission := answer["admission"].(map[string]any)
	certificateID := admission["certificate_id"].(string)
	other := map[string]any{}
	for k, v := range binding {
		other[k] = v
	}
	other["binding_id"] = "c5d6e7f8-0912-4a3b-84c5-d6e7f8091a2b"
	for name, input := range map[string]func(t *testing.T) string{
		"a receipt of another attempt": func(t *testing.T) string {
			return withIntent(t, w.fetchEffect(t, binding, key, rewriteReceipt(t, receipt, func(a map[string]any) { a["attempt_key"] = "b4c5d6e7-f809-4a1b-b2c3-d4e5f6071829" }), answer), intent)
		},
		"a receipt with another intent": func(t *testing.T) string {
			return withIntent(t, w.fetchEffect(t, binding, key, rewriteReceipt(t, receipt, func(a map[string]any) { a["intent_sha256"] = sha256Hex([]byte("another intent")) }), answer), intent)
		},
		"a pending receipt": func(t *testing.T) string {
			return withIntent(t, w.fetchEffect(t, binding, key, rewriteReceipt(t, receipt, func(a map[string]any) { a["status"], a["registration"] = admissionStatusPending, registrationUnknown }), answer), intent)
		},
		"an intent of another binding": func(t *testing.T) string {
			return withIntent(t, w.fetchEffect(t, binding, key, receipt, answer), w.admitEffect(t, other, key, admitAttempt))
		},
		"no intent": func(t *testing.T) string {
			return withIntent(t, w.fetchEffect(t, binding, key, receipt, answer), "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			requireGuardRefusal(t, w.guardedFetch(t, seat, certificateID, input(t)), codeSeatBindingMismatch, 2)
		})
	}

	file := withIntent(t, w.fetchEffect(t, binding, key, receipt, answer), intent)
	var out map[string]any
	fetched := w.guardedFetch(t, seat, certificateID, file)
	if err := json.Unmarshal(fetched.stdout, &out); err != nil || fetched.exit != 0 || out["status"] != string(certificateInstalled) || out["certificate_id"] != certificateID {
		t.Fatalf("fetch: exit %d; stdout %s", fetched.exit, fetched.stdout)
	}
}
