package main

import (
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

// Removing a person stops their agents (product spec section 7, "Removal is
// real", aweb-aegm.23). The person's registered machine is a member, and
// so is the local seat under it; a teammate's agent answers to nobody
// removed. After the person's certificate is removed, the machine's next
// ordinary request is refused, though nobody removed it by hand, and the
// teammate's still succeeds. The local seat's certificate names no ID, so
// the registry cannot attribute it: the removal lists it, with the
// teammate's, and says it is partial.
//
// The seat answers to the removed person, so it is refused with them: the
// service recorded the person's team certificate on the seat's row at its
// live connect, and refuses the seat once that certificate is revoked
// (aweb-aegm.24). The seat was connected before the removal: it is refused
// at its next request once the service's revocation list shows the removal.
// Connecting again does not bring it back, with its chain or without. When
// the person is admitted
// again, the seat's next connect records their new certificate, and the
// seat is accepted under it.
func TestRemovingAPersonStopsTheirAgents(t *testing.T) {
	removingAPersonStopsTheirAgents(t, "AWEB_MEMBER_STANDING=true")
}

// The same with member standing off, as the hosted service runs today.
func TestRemovingAPersonStopsTheirAgentsWithoutMemberStanding(t *testing.T) {
	removingAPersonStopsTheirAgents(t, "AWEB_MEMBER_STANDING=false")
}

func removingAPersonStopsTheirAgents(t *testing.T, standing string) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	w := newPersonTeamWorldWith(t, ctx, false, standing, shortEvidenceSetting)
	resolver := w.op.stack.TXTResolver()
	machine, machineID, added := admittedMachine(t, ctx, w)
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, seat, "helper")
	ordinary := func(home string) commandRun {
		t.Helper()
		return runCommandLine(t, resolver, home, "mail", "inbox", "--show-all")
	}
	for name, home := range map[string]string{"the machine": machine.Root, "the seat": seat.Root, "the teammate": w.agent} {
		if run := ordinary(home); run.exit != 0 {
			t.Fatalf("%s before the removal: exit %d %s %s", name, run.exit, run.stdout, run.stderr)
		}
	}

	out, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.op.home), teamRemoveMemberRequest{
		Team: "crew", Namespace: w.op.domain, CertificateID: w.certificateID, Registry: w.op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatalf("remove the person: %v", err)
	}
	unattributed := map[string]bool{}
	for _, member := range out.Unattributed {
		unattributed[member.Alias] = member.Reason != ""
	}
	if out.Status != "revoked" || len(out.Agents) != 1 || out.Agents[0] != (teamRemovedMember{Alias: "laptop", CertificateID: added.CertificateID, Status: "revoked"}) ||
		!unattributed["helper"] || !unattributed["seat"] || len(out.Unattributed) != 2 || out.Removal != removalPartial {
		t.Fatalf("the removal answered %+v", out)
	}
	text := formatTeamRemoveMember(out)
	wants := []string{"Also revoked, as it answers to this person: laptop", "helper (", "Removal:     partial",
		"These members' certificates stay active, as the registry does not tie them to this person. Any of them that answers to this person is no longer accepted by the team: its requests are refused once the team's service sees the removal. Once you have confirmed one is theirs, remove it from the same home, with the --founder-home or --registry you gave here, if any:"}
	for _, member := range out.Unattributed {
		wants = append(wants, "    aweb id team remove-member --team crew --namespace "+w.op.domain+" --cert-id "+member.CertificateID+"\n")
	}
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Fatalf("the removal's text lacks %q:\n%s", want, text)
		}
	}

	team := w.op.teamWorld(t)
	team.wantStatuses(t, ctx, map[string]string{w.certificateID: "revoked", added.CertificateID: "revoked"})
	// The machine is refused once the service's revocation evidence reaches
	// its certificate: the registry's feed with member standing on, the
	// team's revocation list without.
	window := w.op.stack.revocationWindow() + slowMachine
	refused := awaitRefusedWithin(t, ctx, window, func() commandRun { return ordinary(machine.Root) })
	if !strings.Contains(refused, "revoked") {
		t.Fatalf("the removed person's machine is refused, but not as revoked: %s", refused)
	}
	if run := ordinary(w.agent); run.exit != 0 {
		t.Fatalf("the teammate after the removal: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	// The seat's own certificate stands; the service reads the person's from
	// the team's revocation list, within that list's window.
	awaitPersonRemoved(t, ctx, window, func() commandRun { return ordinary(seat.Root) })
	if run := ordinary(w.agent); run.exit != 0 {
		t.Fatalf("the teammate after the seat's refusal: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	if _, err := executeWorkspaceConnect(ctx, seat, w.op.base, w.op.teamID, resolver); err == nil || !strings.Contains(err.Error(), personRemovedRefusal) {
		t.Fatalf("the removed person's seat connects again: %v", err)
	}
	// Nor does dropping its chain: a connect that names no person leaves
	// the person the row recorded in place.
	chainFile := filepath.Join(seat.Root, standinghome.InstalledChainFile)
	chain, err := os.ReadFile(chainFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(chainFile); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(ctx, seat, w.op.base, w.op.teamID, resolver); err != nil {
		t.Fatalf("the seat connects without its chain: %v", err)
	}
	if run := ordinary(seat.Root); run.exit == 0 || !strings.Contains(string(run.stdout)+string(run.stderr), personRemovedRefusal) {
		t.Fatalf("the removed person's seat, connected without its chain: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	if err := os.WriteFile(chainFile, chain, 0o600); err != nil {
		t.Fatal(err)
	}

	readmitted, err := executeTeamAddMember(ctx, resolvedHome(t, w.op.home), teamAddMemberRequest{
		Team: "crew", Namespace: w.op.domain, DID: w.person.Person.DIDKey, DIDAW: w.person.Person.StableID, Name: "person", Global: true, Registry: w.op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatalf("admit the person again: %v", err)
	}
	if _, err := executeWorkspaceConnect(ctx, seat, w.op.base, w.op.teamID, resolver); err != nil {
		t.Fatalf("the seat connects once its person is a member again: %v", err)
	}
	if run := ordinary(seat.Root); run.exit != 0 {
		t.Fatalf("the seat of the person admitted again: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	if recorded := recordedPerson(t, ctx, w.op, seat); recorded != w.person.Person.StableID+"|"+readmitted.CertificateID {
		t.Fatalf("the seat's row answers to %q, want the person's new certificate %s", recorded, readmitted.CertificateID)
	}
}

// A seat connected before the service recorded whom its members answer to has
// no person on its row. Its first request resolves the person from its
// verified chain, so their removal stops it all the same. Another person's
// seat in the team is untouched by it. That person's ID is then
// revoked at the registry while their team certificate still reads active:
// their seat's chain no longer verifies, and it is refused too.
func TestRemovingAPersonStopsASeatConnectedBeforeItsPersonWasRecorded(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	w := newPersonTeamWorldWith(t, ctx, false, shortEvidenceSetting)
	resolver := w.op.stack.TXTResolver()
	machine, machineID, _ := admittedMachine(t, ctx, w)
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, w.op, seat, "helper")

	other := registeredPerson(t, ctx, w.op.stack, w.op.stack.RegistryURL, w.op.domain, w.op.controller)
	theirs, err := executeTeamAddMember(ctx, resolvedHome(t, w.op.home), teamAddMemberRequest{
		Team: "crew", Namespace: w.op.domain, DID: other.Person.DIDKey, DIDAW: other.Person.StableID, Name: "colleague", Global: true, Registry: w.op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatalf("add the other person to the team: %v", err)
	}
	otherMachine, otherMachineID, _ := other.machineUnderPerson(t, ctx)
	otherSeat := other.seatUnderMachine(t, ctx, otherMachine, otherMachineID)
	joined(t, ctx, w.op, otherSeat, "assistant")
	ordinary := func(home standinghome.Home) commandRun {
		t.Helper()
		return runCommandLine(t, resolver, home.Root, "mail", "inbox", "--show-all")
	}
	if recorded := recordedPerson(t, ctx, w.op, otherSeat); recorded != other.Person.StableID+"|"+theirs.CertificateID {
		t.Fatalf("the other person's seat answers to %q, want %s with certificate %s", recorded, other.Person.StableID, theirs.CertificateID)
	}

	// The row as a service before this recorded it: no person.
	if cleared := stackSQL(t, ctx, w.op.stack, `UPDATE aweb.agents SET answers_to_did_aw = NULL, answers_to_certificate_id = NULL
		WHERE team_id = :'team' AND did_key = :'did' AND answers_to_certificate_id = :'certificate' RETURNING alias;`,
		"team="+w.op.teamID, "did="+didKeyOfHome(t, seat), "certificate="+w.certificateID); cleared != "helper" {
		t.Fatalf("clear the seat's recorded person: %q", cleared)
	}
	if _, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.op.home), teamRemoveMemberRequest{
		Team: "crew", Namespace: w.op.domain, CertificateID: w.certificateID, Registry: w.op.pin(t),
	}, resolver); err != nil {
		t.Fatalf("remove the person: %v", err)
	}
	window := w.op.stack.revocationWindow() + slowMachine
	awaitPersonRemoved(t, ctx, window, func() commandRun { return ordinary(seat) })
	if recorded := recordedPerson(t, ctx, w.op, seat); recorded != w.person.Person.StableID+"|"+w.certificateID {
		t.Fatalf("the seat's row answers to %q, want the removed person's certificate %s", recorded, w.certificateID)
	}
	if run := ordinary(otherSeat); run.exit != 0 {
		t.Fatalf("the other person's seat after the removal: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}

	dir, err := awconfig.HumanRecordDir(other.Domain, other.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil || chain == nil {
		t.Fatalf("the other person's chain: %v", err)
	}
	head := leafIDOfChain(t, chain.Bundle)
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(w.op.stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RevokeIDCertificateAt(ctx, w.op.stack.RegistryURL, other.Domain, other.Person.StableID, awid.KeySigner(other.NamespaceKey), &head, nil); err != nil {
		t.Fatalf("revoke the other person's ID: %v", err)
	}
	w.op.teamWorld(t).wantStatuses(t, ctx, map[string]string{theirs.CertificateID: "active"})
	if refused := awaitRefusedWithin(t, ctx, window, func() commandRun { return ordinary(otherSeat) }); strings.Contains(refused, personRemovedRefusal) {
		t.Fatalf("the seat of a person whose ID was revoked is refused as if they had been removed from the team: %s", refused)
	}
}

// recordedPerson is the person and their certificate that the service's row for
// seat records, as "did:aw|certificate id".
func recordedPerson(t *testing.T, ctx context.Context, op serviceOperator, seat standinghome.Home) string {
	t.Helper()
	return stackSQL(t, ctx, op.stack, `SELECT COALESCE(answers_to_did_aw, '') || '|' || COALESCE(answers_to_certificate_id, '')
		FROM aweb.agents WHERE team_id = :'team' AND did_key = :'did' AND deleted_at IS NULL;`,
		"team="+op.teamID, "did="+didKeyOfHome(t, seat))
}

// stackSQL runs one statement in the stack's own disposable database, never
// a shared server: the stack names it aw_command_<hex> and PGHOST must be
// loopback. Each variable is name=value, read as :'name'.
func stackSQL(t *testing.T, ctx context.Context, stack realStack, statement string, variables ...string) string {
	t.Helper()
	if host := os.Getenv("PGHOST"); !isLoopbackHost(host) || !strings.HasPrefix(stack.Database, "aw_command_") {
		t.Fatalf("this read requires the disposable loopback database, PGHOST=%q", host)
	}
	args := []string{"-X", "-qAt", "-d", stack.Database, "-v", "ON_ERROR_STOP=1"}
	for _, variable := range variables {
		args = append(args, "-v", variable)
	}
	command := exec.CommandContext(ctx, "psql", args...)
	command.Stdin = strings.NewReader(statement)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("psql: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// personRemovedRefusal is the service's answer to an agent whose person was
// removed from the team.
const personRemovedRefusal = "The person this agent answers to is no longer a member of this team"

// revocationWindow is the longest the service's cached revocation list may
// take to show a revocation.
func (s realStack) revocationWindow() time.Duration {
	return time.Duration(s.RevocationWindowSeconds) * time.Second
}

// awaitPersonRemoved runs request until the service refuses it because its
// person was removed from the team, within limit. An answer to retry, as
// while the service's feed catches up with the removal, is retried.
func awaitPersonRemoved(t *testing.T, ctx context.Context, limit time.Duration, request func() commandRun) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		run := request()
		said := string(run.stdout) + string(run.stderr)
		if run.exit != 0 && strings.Contains(said, personRemovedRefusal) {
			return
		}
		if run.exit != 0 && !strings.Contains(said, "standing_unavailable") {
			t.Fatalf("the removed person's seat is refused, but not for its person: %s", said)
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("not refused for its removed person: %s", said)
		}
	}
}

// awaitRefused runs request until it fails, within a bound, and returns what
// it said.
func awaitRefused(t *testing.T, ctx context.Context, request func() commandRun) string {
	t.Helper()
	return awaitRefusedWithin(t, ctx, 20*time.Second, request)
}

// awaitRefusedWithin is awaitRefused with its bound given.
func awaitRefusedWithin(t *testing.T, ctx context.Context, limit time.Duration, request func() commandRun) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		run := request()
		if run.exit != 0 {
			return string(run.stdout) + string(run.stderr)
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("still admitted after the removal: %s %s", run.stdout, run.stderr)
		}
	}
}

// admittedMachine is the person's registered machine, admitted to w's team
// as "laptop" with its ID, and connected.
func admittedMachine(t *testing.T, ctx context.Context, w personTeamWorld) (standinghome.Home, string, teamAddMemberOutput) {
	t.Helper()
	resolver := w.op.stack.TXTResolver()
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	added, err := executeTeamAddMember(ctx, resolvedHome(t, w.op.home), teamAddMemberRequest{
		Team: "crew", Namespace: w.op.domain, DID: didKeyOfHome(t, machine), DIDAW: machineID, Name: "laptop", Global: true, Registry: w.op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatalf("add the person's machine to the team: %v", err)
	}
	if _, err := executeTeamFetchCert(ctx, machine, w.op.domain, "crew", added.CertificateID, false, resolver); err != nil {
		t.Fatalf("install the machine's certificate: %v", err)
	}
	if _, err := executeWorkspaceConnect(ctx, machine, w.op.base, w.op.teamID, resolver); err != nil {
		t.Fatalf("connect the machine: %v", err)
	}
	return machine, machineID, added
}

// Removing an agent, here the person's machine, is no person's removal: its
// own verified chain answers to the person. Its one certificate is revoked,
// nothing is listed as unattributable and the removal is not called
// partial, and the person stays in the team.
func TestRemovingAnAgentRevokesItsOneCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx)
	_, _, added := admittedMachine(t, ctx, w)
	out, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.op.home), teamRemoveMemberRequest{
		Team: "crew", Namespace: w.op.domain, CertificateID: added.CertificateID, Registry: w.op.pin(t),
	}, w.op.stack.TXTResolver())
	if err != nil {
		t.Fatalf("remove the machine: %v", err)
	}
	if !reflect.DeepEqual(out, teamRemoveMemberOutput{Status: "revoked", TeamID: w.op.teamID, CertificateID: added.CertificateID}) {
		t.Fatalf("removing an agent answered %+v", out)
	}
	w.op.teamWorld(t).wantStatuses(t, ctx, map[string]string{added.CertificateID: "revoked", w.certificateID: "active"})
}
