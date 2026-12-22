package main

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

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
// (aweb-aegm.24).
func TestRemovingAPersonStopsTheirAgents(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx)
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
		"Still in the team, as the registry does not tie them to this person. Only once you have confirmed one is theirs, remove it from the same home, with the --founder-home or --registry you gave here, if any:"}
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
	// The service applies the registry's revocation feed as it follows it:
	// the machine is refused once the feed reaches its certificate.
	refused := awaitRefused(t, ctx, func() commandRun { return ordinary(machine.Root) })
	if !strings.Contains(refused, "revoked") {
		t.Fatalf("the removed person's machine is refused, but not as revoked: %s", refused)
	}
	if run := ordinary(w.agent); run.exit != 0 {
		t.Fatalf("the teammate after the removal: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	// The seat's own certificate stands; the service reads the person's from
	// the team's revocation list, within that list's window.
	if refused := awaitRefusedWithin(t, ctx, w.op.stack.revocationWindow()+5*time.Second, func() commandRun { return ordinary(seat.Root) }); !strings.Contains(refused, personRemovedRefusal) {
		t.Fatalf("the removed person's seat is refused, but not for its person: %s", refused)
	}
}

// personRemovedRefusal is the service's answer to an agent whose person was
// removed from the team.
const personRemovedRefusal = "The person this agent answers to is no longer a member of this team"

// revocationWindow is the longest the service's cached revocation list may
// take to show a revocation.
func (s realStack) revocationWindow() time.Duration {
	return time.Duration(s.RevocationWindowSeconds) * time.Second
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
