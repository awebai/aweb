package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A seat under a machine at R is created, issued, admitted to a team at TR,
// installs its certificate and connects to the team's service, through the
// guarded steps a seat's start runs (aweb-adyx.43.3; docs/aweb-sot.md, "Local
// membership evidence for standing"). Its chain stays pinned at its issuer's
// registry, R, and its team membership is at TR. Member standing is off here
// (the fixture sets no AWEB_MEMBER_STANDING):
// with it on, the seat also presents its machine's ID statement
// (TestASeatAcrossTwoRegistriesStandsOnItsMachinesKeptStatement). The
// same-registry seat is TestGuardedAdmit's.
func TestASeatWhoseMachineIsAtAnotherRegistryJoinsTheTeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, cross := newSplitSeatWorld(t, ctx)

	binding, key, _, admitted := w.connectedByGuard(t, ctx, "0b1c2d3e-4f50-4617-8829-3a4b5c6d7e8f")
	admission := admitted["admission"].(map[string]any)
	if admission["registry_url"] != w.binding.Team.RegistryURL || admission["member_did_key"] != key {
		t.Fatalf("admission %v, want the seat %s at the team's registry %s", admission, key, w.binding.Team.RegistryURL)
	}

	seat := resolvedHome(t, binding["seat_home"].(string))
	self, err := loadStandingIdentity(seat, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !awid.SameRegistryOrigin(self.record.RegistryURL, cross.idRegistry) || self.chain == nil {
		t.Fatalf("the seat is pinned at %q with chain %v, want its issuer's registry %s", self.record.RegistryURL, self.chain != nil, cross.idRegistry)
	}
	pin, err := standinghome.AdmissionRegistry(seat, w.binding.Team.ID)
	if err != nil || !awid.SameRegistryOrigin(pin, cross.teamRegistry) {
		t.Fatalf("the seat admits %s at %q (%v), want the team's registry %s", w.binding.Team.ID, pin, err, cross.teamRegistry)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(seat.Root)
	if err != nil || state.Membership(w.binding.Team.ID) == nil {
		t.Fatalf("the seat holds no membership of %s: %v", w.binding.Team.ID, err)
	}

	// An ordinary request, which the service admits on the seat's team
	// certificate.
	if run := runCommandLine(t, cross.stack.TXTResolver(), seat.Root, "mail", "inbox", "--team", w.binding.Team.ID); run.exit != 0 {
		t.Fatalf("the seat's inbox: exit %d; %s %s", run.exit, run.stdout, run.stderr)
	}

	// The registry at TR holds the seat's certificate as current.
	registry := cross.registryClient(t, cross.teamRegistry)
	status, err := registry.GetTeamCertificateStatus(ctx, cross.teamRegistry, w.binding.Team.Namespace, w.binding.Team.Name, admission["certificate_id"].(string))
	if err != nil || status == nil || status.Status != "active" {
		t.Fatalf("the seat's certificate at the team's registry: %+v, %v", status, err)
	}
}

// With member standing on, the same seat connects, as connect makes its own
// live check and uses an ID statement only for the handle it records, but its
// ordinary requests are refused while its machine keeps no ID statement:
// only its machine's key can read the machine's, and the service requires the
// statement of the member's nearest registered identity from that identity's
// registry (docs/team-auth-envelope-v2.md, "Ordinary member standing"). It
// fails closed until its machine keeps its statement.
func TestASeatAcrossTwoRegistriesIsRefusedWhereStandingIsCheckedWithoutItsMachinesStatement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, cross := newSplitSeatWorld(t, ctx, "AWEB_MEMBER_STANDING=true")
	binding, _, _, _ := w.connectedByGuard(t, ctx, "1c2d3e4f-5061-4728-893a-4b5c6d7e8f90")
	run := runCommandLine(t, cross.stack.TXTResolver(), binding["seat_home"].(string), "mail", "inbox", "--team", w.binding.Team.ID)
	if run.exit == 0 || !strings.Contains(string(run.stdout), `"reason":"standing_invalid"`) {
		t.Fatalf("the seat's ordinary request with member standing on and no ID statement: exit %d; %s; want standing_invalid", run.exit, run.stdout)
	}
}

// With member standing on, the seat carries the ID statement its machine
// keeps (aweb-adyx.43.3): the machine reads its own statement with its own
// key, and the seat reads the kept one and verifies it again. Its ordinary
// requests are then admitted; a kept statement that does not bind the seat's
// chain is not carried; a seat's home never reads its machine's statement;
// and once the machine's person is revoked, the machine keeps no statement and
// drops the kept one, so the seat's next ordinary request refuses
// (docs/aweb-sot.md, "Local membership evidence for standing").
func TestASeatAcrossTwoRegistriesStandsOnItsMachinesKeptStatement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, cross := newSplitSeatWorld(t, ctx, "AWEB_MEMBER_STANDING=true")
	previous := machineStatementHome
	machineStatementHome = func() (string, error) { return w.machine.Root, nil }
	t.Cleanup(func() { machineStatementHome = previous })
	previousPin := identityPinResolver
	identityPinResolver = cross.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previousPin })
	// No wake service keeps a statement here: connect waits for one only
	// briefly, then connects without (TestASeatStartedBeforeItsMachineKeepsAStatementConnectsWithIt).
	wait, poll := machineStatementWait, machineStatementPoll
	machineStatementWait, machineStatementPoll = time.Second, 100*time.Millisecond
	t.Cleanup(func() { machineStatementWait, machineStatementPoll = wait, poll })
	binding, _, _, _ := w.connectedByGuard(t, ctx, "2d3e4f50-6172-4839-8a4b-5c6d7e8f9001")
	seat := binding["seat_home"].(string)
	inbox := func() commandRun {
		return runCommandLine(t, cross.stack.TXTResolver(), seat, "mail", "inbox", "--team", w.binding.Team.ID)
	}

	// Nothing kept: refused, in words that name the wake service, which keeps
	// the statement, and no act the seat cannot do (aweb-adyx.43.3.1).
	if run := inbox(); run.exit == 0 || !strings.Contains(string(run.stdout), `"reason":"standing_invalid"`) ||
		!strings.Contains(string(run.stdout), "aweb wake service status") || strings.Contains(string(run.stdout), "aw connect") {
		t.Fatalf("the seat with no kept statement: exit %d; %s; want standing_invalid naming the wake service", run.exit, run.stdout)
	}
	// A seat's home reads no statement but its own, and it has none.
	if _, err := keepMachineStatement(ctx, seat, cross.stack.TXTResolver()); !errors.Is(err, standinghome.ErrRegisteredByAnother) {
		t.Fatalf("keep from the seat's home: %v, want ErrRegisteredByAnother", err)
	}
	if kept, err := standinghome.ReadMachineStatement(seat); err != nil || kept != nil {
		t.Fatalf("the seat's home keeps %+v (%v), want nothing", kept, err)
	}

	expiry, err := keepMachineStatement(ctx, w.machine.Root, cross.stack.TXTResolver())
	if err != nil || !expiry.After(time.Now().Add(10*time.Minute)) {
		t.Fatalf("the machine keeps its statement: until %s, %v", expiry, err)
	}
	// The seat connected without a statement, so no live connect recorded
	// its handle. Its next request is refused standing_denied, connects again
	// once, now carrying its machine's statement, and is retried, without the
	// agent being restarted (aweb-adyx.43.3.1, ask 2).
	var notice bytes.Buffer
	previousNotice := reconnectNotice
	reconnectNotice = &notice
	t.Cleanup(func() { reconnectNotice = previousNotice })
	if run := inbox(); run.exit != 0 || !strings.Contains(notice.String(), "Connected again with this machine's ID statement") {
		t.Fatalf("the running seat once its machine keeps a statement: exit %d; %s; notice %q; want admitted after one reconnect", run.exit, run.stdout, notice.String())
	}
	notice.Reset()
	if run := inbox(); run.exit != 0 || notice.Len() != 0 {
		t.Fatalf("the seat after it reconnected: exit %d; %s; notice %q; want admitted with no second reconnect", run.exit, run.stdout, notice.String())
	}

	// A kept statement for another certificate is not carried.
	kept, err := standinghome.ReadMachineStatement(w.machine.Root)
	if err != nil || kept == nil {
		t.Fatalf("the kept statement: %+v, %v", kept, err)
	}
	good := *kept
	kept.CertificateSHA256 = strings.Repeat("0", 64)
	home, err := standinghome.Resolve(w.machine.Root, &w.machine.Root)
	if err != nil {
		t.Fatal(err)
	}
	if err := standinghome.KeepMachineStatement(home, *kept); err != nil {
		t.Fatal(err)
	}
	if run := inbox(); run.exit == 0 || !strings.Contains(string(run.stdout), `"reason":"standing_invalid"`) {
		t.Fatalf("the seat with a kept statement for another certificate: exit %d; %s; want standing_invalid", run.exit, run.stdout)
	}
	if err := standinghome.KeepMachineStatement(home, good); err != nil {
		t.Fatal(err)
	}
	if run := inbox(); run.exit != 0 {
		t.Fatalf("the seat with its machine's statement again: exit %d; %s %s", run.exit, run.stdout, run.stderr)
	}

	// The machine's person is revoked by its namespace root; the machine
	// itself is not, and the registry would still sign its statement
	// (did.py reads only the ID's own revocation until aweb-adyx.43.9). The
	// machine's chain no longer verifies, so it keeps no statement and drops
	// the one it kept, and the seat is refused at once.
	dir, err := awconfig.HumanRecordDir(w.person.Domain, w.person.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	personChain, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil || personChain == nil {
		t.Fatalf("the person's chain: %v", err)
	}
	head := leafIDOfChain(t, personChain.Bundle)
	if _, err := cross.registryClient(t, cross.idRegistry).RevokeIDCertificateAt(ctx, cross.idRegistry, w.person.Domain, w.person.Person.StableID, awid.KeySigner(w.person.NamespaceKey), &head, nil); err != nil {
		t.Fatalf("revoke the person: %v", err)
	}
	if _, err := keepMachineStatement(ctx, w.machine.Root, cross.stack.TXTResolver()); err == nil {
		t.Fatal("the machine of a revoked person kept a statement")
	}
	if kept, err := standinghome.ReadMachineStatement(w.machine.Root); err != nil || kept != nil {
		t.Fatalf("the machine of a revoked person still keeps %+v (%v)", kept, err)
	}
	if run := inbox(); run.exit == 0 || !strings.Contains(string(run.stdout), `"reason":"standing_invalid"`) {
		t.Fatalf("the seat of a revoked person: exit %d; %s; want standing_invalid", run.exit, run.stdout)
	}
}

// A seat started before its machine keeps an ID statement, as one started just
// after aweb machine add is, waits at connect for the wake service to keep
// one, and connects with it (aweb-adyx.43.3.1). Its ordinary requests are
// then admitted without a second connect: neither standing_invalid nor
// standing_denied reaches it.
func TestASeatStartedBeforeItsMachineKeepsAStatementConnectsWithIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, cross := newSplitSeatWorld(t, ctx, "AWEB_MEMBER_STANDING=true")
	previous := machineStatementHome
	machineStatementHome = func() (string, error) { return w.machine.Root, nil }
	t.Cleanup(func() { machineStatementHome = previous })
	previousPin := identityPinResolver
	identityPinResolver = cross.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previousPin })

	// The wake service keeps the machine's statement a few seconds after the
	// seat's start began.
	kept := make(chan error, 1)
	go func() {
		time.Sleep(3 * time.Second)
		_, err := keepMachineStatement(ctx, w.machine.Root, cross.stack.TXTResolver())
		kept <- err
	}()
	binding, _, _, _ := w.connectedByGuard(t, ctx, "3e4f5061-7283-494a-8b5c-6d7e8f900112")
	if err := <-kept; err != nil {
		t.Fatalf("the machine keeps its statement: %v", err)
	}
	if run := runCommandLine(t, cross.stack.TXTResolver(), binding["seat_home"].(string), "mail", "inbox", "--team", w.binding.Team.ID); run.exit != 0 {
		t.Fatalf("the seat started before its machine kept a statement: exit %d; %s %s", run.exit, run.stdout, run.stderr)
	}
}

// A seat's guarded connect told its step's limit waits for its machine's ID
// statement only until its own deadline, the limit less stepReserve, and
// then refuses as machine_statement_missing, naming the wake service that
// keeps the statement (aweb-aejk). Its starter would otherwise end it
// midway, and a spawn said "seat connect exited -1 without an answer". No
// wake service runs here, so the machine keeps no statement.
func TestASeatsGuardedConnectWithNoMachineStatementByItsDeadlineNamesTheWakeService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, cross := newSplitSeatWorld(t, ctx, "AWEB_MEMBER_STANDING=true")
	previous := machineStatementHome
	machineStatementHome = func() (string, error) { return w.machine.Root, nil }
	t.Cleanup(func() { machineStatementHome = previous })
	previousPin := identityPinResolver
	identityPinResolver = cross.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previousPin })

	binding, key, receipt, admitted := w.admittedByGuard(t, "4f506172-8394-4a5b-8c6d-7e8f90011223")
	seat := binding["seat_home"].(string)
	certificateID := admitted["admission"].(map[string]any)["certificate_id"].(string)
	if run := w.guardedFetch(t, seat, certificateID, w.fetchEffect(t, binding, key, receipt, admitted)); run.exit != 0 {
		t.Fatalf("fetch: exit %d; %s", run.exit, run.stdout)
	}
	// A limit of 25 s leaves the wait 5 s (stepReserve is 20 s), within the 40 s
	// machineStatementWait.
	t.Setenv(stepLimitEnvVar, "25000")
	started := time.Now()
	run := w.guardedConnect(t, seat, w.binding.Team.APIBase, w.connectEffect(t, binding, key, receipt, admitted, w.binding.Team.APIBase))
	var out struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if err := json.Unmarshal(run.stdout, &out); err != nil || run.exit == 0 {
		t.Fatalf("connect: exit %d; %s %s", run.exit, run.stdout, run.stderr)
	}
	if out.Error.Code != "machine_statement_missing" || out.Error.Message != "This machine keeps no ID statement yet, and the agent's start cannot wait longer for one. Its wake service keeps it: check that the wake service is running (aweb wake service status), and if it is not installed, install it (aweb wake service install)." {
		t.Fatalf("connect refused %+v", out.Error)
	}
	if took := time.Since(started); took > 25*time.Second {
		t.Fatalf("connect took %s, past its step's limit", took)
	}
}

// heldPinResolver holds every lookup of name, once armed, for up to hold or
// until its context ends; it answers any other lookup at once.
type heldPinResolver struct {
	awid.TXTResolver
	name  string
	hold  time.Duration
	armed *atomic.Bool
}

func (r heldPinResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if r.armed.Load() && name == r.name {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(r.hold):
		}
	}
	return r.TXTResolver.LookupTXT(ctx, name)
}

// A statement the machine keeps during the wait, whose check cannot finish
// by the step's deadline, is refused as unverified by that deadline: its
// domain's _awid record, which the check reads before trusting the
// statement's registry, does not answer in time. The connect never reaches
// the service (review round 2 of aweb-aejk). Before, the check ran with no
// deadline and the connect went on past its step's limit.
func TestASeatsGuardedConnectRefusesAStatementItCannotCheckByItsDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, cross := newSplitSeatWorld(t, ctx, "AWEB_MEMBER_STANDING=true")
	previous := machineStatementHome
	machineStatementHome = func() (string, error) { return w.machine.Root, nil }
	t.Cleanup(func() { machineStatementHome = previous })
	armed := &atomic.Bool{}
	held := heldPinResolver{TXTResolver: cross.stack.TXTResolver(), name: "_awid." + cross.idDomain, hold: 40 * time.Second, armed: armed}
	previousPin := identityPinResolver
	identityPinResolver = held
	t.Cleanup(func() { identityPinResolver = previousPin })

	binding, key, receipt, admitted := w.admittedByGuard(t, "50617283-94a5-4b6c-8d7e-8f9001122334")
	seat := binding["seat_home"].(string)
	certificateID := admitted["admission"].(map[string]any)["certificate_id"].(string)
	if run := w.guardedFetch(t, seat, certificateID, w.fetchEffect(t, binding, key, receipt, admitted)); run.exit != 0 {
		t.Fatalf("fetch: exit %d; %s", run.exit, run.stdout)
	}
	file := w.connectEffect(t, binding, key, receipt, admitted, w.binding.Team.APIBase)
	before := len(cross.serverReceipts(t, http.MethodPost, "/api/v1/connect"))
	// A limit of 30 s leaves the wait 10 s. The wake service keeps the
	// statement 3 s in, and from then on the statement's pin is held.
	kept := make(chan error, 1)
	go func() {
		time.Sleep(3 * time.Second)
		_, err := keepMachineStatement(ctx, w.machine.Root, cross.stack.TXTResolver())
		armed.Store(true)
		kept <- err
	}()
	t.Setenv(stepLimitEnvVar, "30000")
	started := time.Now()
	run := runCommandLine(t, held, seat, "team", "connect", "--team", w.binding.Team.ID, "--service", w.binding.Team.APIBase, "--expected-binding-file", file)
	took := time.Since(started)
	if err := <-kept; err != nil {
		t.Fatalf("the machine keeps its statement: %v", err)
	}
	var out struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if err := json.Unmarshal(run.stdout, &out); err != nil || run.exit == 0 {
		t.Fatalf("connect after %s: exit %d; %s %s", took, run.exit, run.stdout, run.stderr)
	}
	if out.Error.Code != "machine_statement_unverified" || out.Error.Message != unverifiedStatement {
		t.Fatalf("connect refused %+v", out.Error)
	}
	if took > 30*time.Second {
		t.Fatalf("connect took %s, past its step's limit", took)
	}
	if connects := cross.serverReceipts(t, http.MethodPost, "/api/v1/connect"); len(connects) != before {
		t.Fatalf("the service received a connect: %+v", connects[before:])
	}
}

// unverifiedStatement is the refusal of a statement the machine keeps that
// was not verified by the step's deadline, whatever kept it from verifying.
const unverifiedStatement = "This machine keeps an ID statement, but it could not be verified before the agent's start had to stop. Its wake service renews it: check that the wake service is running (aweb wake service status), then start the agent again."

// A statement record the machine keeps whose statement is unusable is
// refused in the same words by the step's deadline, with the registry
// answering every read: the refusal claims no cause it cannot know, and
// the connect never reaches the service (review round 3 of aweb-aejk).
func TestASeatsGuardedConnectRefusesAnUnusableStatementByItsDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, cross := newSplitSeatWorld(t, ctx, "AWEB_MEMBER_STANDING=true")
	previous := machineStatementHome
	machineStatementHome = func() (string, error) { return w.machine.Root, nil }
	t.Cleanup(func() { machineStatementHome = previous })
	previousPin := identityPinResolver
	identityPinResolver = cross.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previousPin })

	binding, key, receipt, admitted := w.admittedByGuard(t, "61728394-a5b6-4c7d-8e8f-900112233445")
	seat := binding["seat_home"].(string)
	certificateID := admitted["admission"].(map[string]any)["certificate_id"].(string)
	if run := w.guardedFetch(t, seat, certificateID, w.fetchEffect(t, binding, key, receipt, admitted)); run.exit != 0 {
		t.Fatalf("fetch: exit %d; %s", run.exit, run.stdout)
	}
	// The machine keeps its statement, and then its statement is not one.
	if _, err := keepMachineStatement(ctx, w.machine.Root, cross.stack.TXTResolver()); err != nil {
		t.Fatalf("the machine keeps its statement: %v", err)
	}
	path := filepath.Join(w.machine.Root, standinghome.MachineStatementFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := standinghome.ReadMachineStatement(w.machine.Root)
	if err != nil || kept == nil {
		t.Fatalf("the kept statement: %+v, %v", kept, err)
	}
	kept.Statement = json.RawMessage(`{"unusable":true}`)
	raw, err := json.Marshal(kept)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}

	file := w.connectEffect(t, binding, key, receipt, admitted, w.binding.Team.APIBase)
	before := len(cross.serverReceipts(t, http.MethodPost, "/api/v1/connect"))
	t.Setenv(stepLimitEnvVar, "25000")
	started := time.Now()
	run := w.guardedConnect(t, seat, w.binding.Team.APIBase, file)
	took := time.Since(started)
	var out struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if err := json.Unmarshal(run.stdout, &out); err != nil || run.exit == 0 {
		t.Fatalf("connect after %s: exit %d; %s %s", took, run.exit, run.stdout, run.stderr)
	}
	if out.Error.Code != "machine_statement_unverified" || out.Error.Message != unverifiedStatement {
		t.Fatalf("connect refused %+v", out.Error)
	}
	if took > 25*time.Second {
		t.Fatalf("connect took %s, past its step's limit", took)
	}
	if connects := cross.serverReceipts(t, http.MethodPost, "/api/v1/connect"); len(connects) != before {
		t.Fatalf("the service received a connect: %+v", connects[before:])
	}
}
