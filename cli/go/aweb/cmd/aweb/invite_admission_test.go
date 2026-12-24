package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

// inviteToTeam is Alice inviting Bob's mailbox to name, and into team.
func (w *issuanceWorld) inviteToTeam(t *testing.T, ctx context.Context, name, team string) (idInviteOutput, error) {
	t.Helper()
	w.at(t, w.AliceHome)
	return executeIDInvite(ctx, w.Alice.selection(), idInviteRequest{
		Address: "bob@example.com", Name: name, Domain: w.Domain, Issuer: w.Holder.Origin, Policy: "verified-email", Team: team,
	}, w.Stack.TXTResolver())
}

// round is one round of the wake service's key holder on Alice's computer,
// one that has read no invitation before.
func (w *issuanceWorld) round(t *testing.T, ctx context.Context) {
	t.Helper()
	w.at(t, w.AliceHome)
	if err := newTeamKeyHolder(w.Stack.TXTResolver(), t.Logf).carryOutInvitations(ctx, w.Founding.Created.KeysDirectory); err != nil {
		t.Fatalf("Alice's computer: %v", err)
	}
}

// admission is what Alice's computer kept of an invitation.
func (w *issuanceWorld) admission(t *testing.T, invitationID string) inviteAdmission {
	t.Helper()
	a, err := readInviteAdmission(w.Founding.Created.KeysDirectory, invitationID)
	if err != nil || a == nil {
		t.Fatalf("the instruction for %s: %+v, %v", invitationID, a, err)
	}
	return *a
}

// members are the current members of team with an ID, by name.
func (w *issuanceWorld) members(t *testing.T, ctx context.Context, team string) map[string]string {
	t.Helper()
	controller, _, release, err := founderTeamController(w.Founding.Created.KeysDirectory, w.Stack.TXTResolver())(ctx, w.Domain, team)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	listed, err := controller.registry.ListCertificates(ctx, controller.pin, w.Domain, team, true, controller.key)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, one := range listed {
		if names[one.Alias] != "" {
			t.Fatalf("%s holds two current certificates of %s", one.Alias, team)
		}
		names[one.Alias] = one.MemberDIDAW
	}
	return names
}

// anotherBob is somebody with a machine of their own, reading Bob's mailbox.
func (w *issuanceWorld) anotherBob(t *testing.T) {
	t.Helper()
	w.BobHome, w.Bob = canonicalDir(t), &bobAtTerminal{Keychain: &memoryKeychain{}, Shown: &strings.Builder{}}
}

func waitForAdmission(t *testing.T, wait time.Duration) {
	t.Helper()
	was, asks := enrolAdmissionWait, enrolAdmissionAsks
	enrolAdmissionWait, enrolAdmissionAsks = wait, 50*time.Millisecond
	t.Cleanup(func() { enrolAdmissionWait, enrolAdmissionAsks = was, asks })
}

// One command for Alice and one for Bob: Alice invites Bob to an ID and into
// main, and Bob's enrolment ends in main, connected. Nobody else does
// anything; Alice's computer admits him when the issuer has issued him, once,
// under the name he chose (docs/id-certificates.md, "A person's address at
// issuance"). The issuer is told nothing of the team, and until Alice's
// computer runs Bob has his ID and no membership.
func TestAnInvitationAdmitsItsPersonToATeam(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := verifyingMailboxes(t, newPeopleWorld(t, ctx, true))
	main := awid.BuildTeamID(w.Domain, orgcreate.MainTeam)
	invited, err := w.inviteToTeam(t, ctx, "bob", "main")
	if err != nil || invited.Team != main {
		t.Fatalf("Alice invites Bob into main: %+v, %v", invited, err)
	}
	shown, err := executeIDInviteShow(ctx, w.Alice.selection(), w.Holder.Origin, invited.InvitationID, w.Stack.TXTResolver())
	if err != nil || shown.Team != "" || shown.Admission == nil || shown.Admission.State != inviteAdmissionWaiting {
		t.Fatalf("the invitation before Bob enrols: %+v, %v", shown, err)
	}
	if said := formatIDInvite(invited); !strings.Contains(said, "this computer admits them to "+main) || !strings.Contains(said, "\n  aweb id invite show "+invited.InvitationID+" --issuer "+w.Holder.Origin) {
		t.Fatalf("Alice is told:\n%s", said)
	}
	if said := formatIDInviteShow(shown); !strings.Contains(said, "\n  aweb id invite withdraw-team "+invited.InvitationID+" --domain "+w.Domain+" --human "+w.Alice.Prepared.ID+"\n") {
		t.Fatalf("Alice is told how to stop it:\n%s", said)
	}
	w.round(t, ctx)

	// Alice's computer is off: Bob has his ID and address, and is told what
	// he waits for.
	waitForAdmission(t, 0)
	alone, err := w.enrollNamed(t, ctx, invited.Invitation, "", "robert")
	if err != nil || alone.Status != "registered" || alone.Address != w.Domain+"/robert" || alone.WaitingFor != "team_admission" || alone.Team == nil || alone.Team.Joined {
		t.Fatalf("Bob enrols with Alice's computer off: %+v, %v", alone, err)
	}
	if said := formatIDEnroll(alone); !strings.Contains(said, "You are not in "+main+" yet") {
		t.Fatalf("Bob is told:\n%s", said)
	}
	if got := w.members(t, ctx, orgcreate.MainTeam); len(got) != 1 {
		t.Fatalf("main holds %v before Alice's computer admits anybody", got)
	}

	// It runs while his client waits.
	waitForAdmission(t, time.Minute)
	w.Bob.OnWaiting = func() { w.round(t, ctx); w.at(t, w.BobHome) }
	out, err := w.enroll(t, ctx, invited.Invitation, alone.ID)
	if err != nil || out.ID != alone.ID || out.Team == nil || !out.Team.Joined || !out.Team.Connected {
		t.Fatalf("Bob's enrolment: %+v (team %+v), %v\n%s", out, out.Team, err, w.Bob.Shown)
	}
	bob, err := loadHumanParent(w.Domain, out.ID)
	if err != nil {
		t.Fatal(err)
	}
	membership, err := readPersonMembership(bob, main)
	if err != nil || membership.cert.MemberAddress != w.Domain+"/robert" || membership.cert.Alias != "robert" {
		t.Fatalf("Bob's certificate of main: %+v, %v", membership.cert, err)
	}

	// Alice sees it where she sees her invitations, and it happens once.
	w.at(t, w.AliceHome)
	shown, err = executeIDInviteShow(ctx, w.Alice.selection(), w.Holder.Origin, invited.InvitationID, w.Stack.TXTResolver())
	if err != nil || shown.Admission == nil || shown.Admission.State != inviteAdmissionAdmitted || shown.Admission.PersonID != out.ID || shown.Name != "robert" {
		t.Fatalf("the invitation after: %+v (%+v), %v", shown, shown.Admission, err)
	}
	if said := formatIDInviteShow(shown); !strings.Contains(said, "admitted them to "+main+" as "+w.Domain+"/robert, the name they chose in place of bob.\nCertificate: "+shown.Admission.CertificateID+"\n") {
		t.Fatalf("Alice is told:\n%s", said)
	}
	w.round(t, ctx)
	// A round that signed and did not get to keep it finds its own certificate.
	unkept := *shown.Admission
	unkept.State, unkept.CertificateID = inviteAdmissionWaiting, ""
	if err := unkept.keep(w.Founding.Created.KeysDirectory); err != nil {
		t.Fatal(err)
	}
	w.round(t, ctx)
	if again := w.admission(t, invited.InvitationID); again.State != inviteAdmissionAdmitted || again.CertificateID != membership.cert.CertificateID {
		t.Fatalf("after a round whose answer was lost: %+v", again)
	}
	if got := w.members(t, ctx, orgcreate.MainTeam); len(got) != 2 || got["robert"] != out.ID {
		t.Fatalf("main holds %v", got)
	}
	if _, err := withdrawInviteAdmission(w.Alice.selection(), invited.InvitationID); refusalCode(err) != "already_admitted" {
		t.Fatalf("withdrawing after the admission: %v", err)
	}
	// Bob's client runs again and changes nothing.
	again, err := w.enroll(t, ctx, invited.Invitation, out.ID)
	if err != nil || again.Team == nil || !again.Team.Connected {
		t.Fatalf("Bob enrols again: %+v, %v", again, err)
	}
}

// Alice's instruction is refused at the invitation when this computer could
// not carry it out with nobody there, and then no invitation is made. Later
// it admits nobody when anything it stands on has changed: it was withdrawn,
// the invitation expired, the issuer names another ID than the first, the
// team was given powers, Alice left the team that issues people, or her own ID
// was ended.
func TestAnInvitationAdmitsNobodyWhenWhatItStandsOnChanged(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	home := w.Founding.Created.KeysDirectory
	waitForAdmission(t, 0)
	for _, refused := range []struct{ team, code string }{
		{"admin", "team_key_not_here"}, {"nosuch", "team_key_not_here"},
	} {
		if _, err := w.inviteToTeam(t, ctx, "bob", refused.team); refusalCode(err) != refused.code {
			t.Fatalf("inviting into %s: %v, want %s", refused.team, err, refused.code)
		}
	}
	w.at(t, w.BobHome)
	if home := foundingOf(w.Alice.selection(), w.Domain); home != "" {
		t.Fatalf("a computer that founded nothing holds a founding at %s", home)
	}

	enrolled := func(name string) idInviteOutput {
		t.Helper()
		invited, err := w.inviteToTeam(t, ctx, name, "main")
		if err != nil {
			t.Fatal(err)
		}
		w.anotherBob(t)
		out, err := w.enroll(t, ctx, invited.Invitation, "")
		if err != nil || out.Status != "registered" || out.WaitingFor != "team_admission" {
			t.Fatalf("%s enrols: %+v, %v", name, out, err)
		}
		w.at(t, w.AliceHome)
		return invited
	}
	nobody := func(invited idInviteOutput, reason string) {
		t.Helper()
		w.round(t, ctx)
		if a := w.admission(t, invited.InvitationID); a.State != inviteAdmissionEnded || !strings.Contains(a.Reason, reason) {
			t.Fatalf("the instruction is %+v, want it ended: %s", a, reason)
		}
		if got := w.members(t, ctx, orgcreate.MainTeam); len(got) != 1 || got[invited.Name] != "" {
			t.Fatalf("main holds %v", got)
		}
	}

	withdrawn, err := w.inviteToTeam(t, ctx, "bob", "main")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := withdrawInviteAdmission(w.Alice.selection(), withdrawn.InvitationID); err != nil {
		t.Fatal(err)
	}
	nobody(withdrawn, "withdrew")
	if _, err := withdrawInviteAdmission(w.Alice.selection(), withdrawn.InvitationID); refusalCode(err) != "nothing_to_withdraw" {
		t.Fatalf("withdrawing twice: %v", err)
	}

	expired := enrolled("carol")
	a := w.admission(t, expired.InvitationID)
	a.ExpiresAt = time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
	if err := a.keep(home); err != nil {
		t.Fatal(err)
	}
	nobody(expired, "expired")

	another := enrolled("dave")
	a = w.admission(t, another.InvitationID)
	a.PersonID = w.Alice.Prepared.ID
	if err := a.keep(home); err != nil {
		t.Fatal(err)
	}
	nobody(another, "another ID")

	// The invitations are made while main has no powers and Alice is current.
	powers, left, ended := enrolled("erin"), enrolled("hugo"), enrolled("frank")
	apply := func(operations ...any) {
		t.Helper()
		record := orgcreate.InitialOrganisationRecord(w.Domain, w.Stack.RegistryURL, true)
		record["teams"].([]any)[1].(map[string]any)["operations"] = append([]any{}, operations...)
		if err := orgcreate.Apply(ctx, home, w.Domain, w.Founding.Client, record, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	// A round reads every instruction, so the later cases wait outside.
	later := map[string]inviteAdmission{}
	for _, invited := range []idInviteOutput{left, ended} {
		later[invited.InvitationID] = w.admission(t, invited.InvitationID)
		if err := inviteAdmissionFile(home, invited.InvitationID).Remove(); err != nil {
			t.Fatal(err)
		}
	}
	putBack := func(invited idInviteOutput) {
		t.Helper()
		a := later[invited.InvitationID]
		if err := a.keep(home); err != nil {
			t.Fatal(err)
		}
	}
	apply("teams.create")
	if _, err := w.inviteToTeam(t, ctx, "gina", "main"); refusalCode(err) != codePersonMustAdmit {
		t.Fatalf("inviting into a team with powers: %v", err)
	}
	nobody(powers, "powers")
	apply()

	// Alice is taken out of the team that issues people.
	alice, err := loadHumanParent(w.Domain, w.Alice.Prepared.ID)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := readPersonMembership(alice, awid.BuildTeamID(w.Domain, "admin"))
	if err != nil {
		t.Fatal(err)
	}
	adminKey, err := awid.LoadSigningKey(filepath.Join(home, "admin.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Founding.Client.RevokeCertificate(ctx, w.Stack.RegistryURL, w.Domain, "admin", admin.cert.CertificateID, adminKey); err != nil {
		t.Fatal(err)
	}
	putBack(left)
	nobody(left, "not active")

	putBack(ended)
	if _, err := w.Holder.run(t, nil, w.Holder.runtime("revoke-person", "--person", w.Alice.Prepared.ID)...); err != nil {
		t.Fatal(err)
	}
	nobody(ended, "not current")
	if files, err := filepath.Glob(filepath.Join(home, inviteAdmissionsDir, "*.json")); err != nil || len(files) != 6 {
		t.Fatalf("the instructions kept: %v, %v", files, err)
	}
}

// What a round could not finish the next one does, once. A result that could
// not be kept is not taken for done; somebody Alice took out since stays out;
// and an issuer that does not answer is asked once in a round, however many
// invitations wait there, as the same round answers machines.
func TestAnInvitationsAdmissionIsFinishedOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := newIssuanceWorld(t, ctx)
	home := w.Founding.Created.KeysDirectory
	waitForAdmission(t, 0)
	invited, err := w.inviteToTeam(t, ctx, "bob", "main")
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.enroll(t, ctx, invited.Invitation, "")
	if err != nil {
		t.Fatal(err)
	}

	// The person is kept, and then nothing more can be written.
	w.at(t, w.AliceHome)
	bound := w.admission(t, invited.InvitationID)
	bound.PersonID = out.ID
	if err := bound.keep(home); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(home, inviteAdmissionsDir)
	if err := os.Chmod(kept, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(kept, 0o700) })
	holder := newTeamKeyHolder(w.Stack.TXTResolver(), t.Logf)
	if err := holder.carryOutInvitations(ctx, home); err == nil || !holder.invited[invited.InvitationID].until.After(time.Now()) {
		t.Fatalf("a round that could not keep its result: %v, and the pause %+v", err, holder.invited)
	}
	if err := os.Chmod(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	if a := w.admission(t, invited.InvitationID); a.State != inviteAdmissionWaiting {
		t.Fatalf("the instruction is %+v", a)
	}
	w.round(t, ctx)
	admitted := w.admission(t, invited.InvitationID)
	if got := w.members(t, ctx, orgcreate.MainTeam); admitted.State != inviteAdmissionAdmitted || got["bob"] != out.ID {
		t.Fatalf("the next round: %+v; main holds %v", admitted, got)
	}

	// Alice takes Bob out before the result of a round was kept.
	source := founderTeamController(home, w.Stack.TXTResolver())
	controller, _, release, err := source(ctx, w.Domain, orgcreate.MainTeam)
	if err != nil {
		t.Fatal(err)
	}
	err = controller.registry.RevokeCertificate(ctx, controller.pin, w.Domain, orgcreate.MainTeam, admitted.CertificateID, controller.key)
	release()
	if err != nil {
		t.Fatal(err)
	}
	admitted.State, admitted.CertificateID = inviteAdmissionWaiting, ""
	if err := admitted.keep(home); err != nil {
		t.Fatal(err)
	}
	w.round(t, ctx)
	if a, got := w.admission(t, invited.InvitationID), w.members(t, ctx, orgcreate.MainTeam); a.State != inviteAdmissionEnded || !strings.Contains(a.Reason, "taken out") || len(got) != 1 {
		t.Fatalf("after Alice took Bob out: %+v; main holds %v", a, got)
	}

	// The issuer stops answering, with three invitations open.
	for _, name := range []string{"carol", "dave", "erin"} {
		if _, err := w.inviteToTeam(t, ctx, name, "main"); err != nil {
			t.Fatal(err)
		}
	}
	w.Holder.stop(t)
	listener, err := net.Listen("tcp", strings.TrimPrefix(w.Holder.Origin, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var asked atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			asked.Add(1)
			conn.Close()
		}
	}()
	w.at(t, w.AliceHome)
	holder = newTeamKeyHolder(w.Stack.TXTResolver(), t.Logf)
	for range 2 {
		if err := holder.carryOutInvitations(ctx, home); asked.Load() != 1 {
			t.Fatalf("an issuer that does not answer was asked %d times: %v", asked.Load(), err)
		}
	}
}

// The code Bob is given names the team only when Alice asked for one, and
// only a team of its own domain.
func TestAnInvitationCodeMayNameATeamOfItsDomain(t *testing.T) {
	inv := idInvitation{Issuer: "https://holder.acme.com", InvitationID: "11111111-1111-4111-8111-111111111111", Domain: "acme.com",
		Recipient: "bob@example.com", Policy: idPolicyComparison}
	for team, ok := range map[string]bool{"": true, "main:acme.com": true, "main:other.com": false, "main": false} {
		inv.Team = team
		code, err := inv.code()
		if err != nil {
			t.Fatal(err)
		}
		read, err := parseIDInvitation(code)
		if ok != (err == nil) || ok && read.Team != team {
			t.Errorf("a code naming team %q reads %+v, %v", team, read, err)
		}
	}
}
