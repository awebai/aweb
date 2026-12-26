package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A person is removed by the name they have in the team, or their address,
// with no certificate ID (aweb-adyx.11.11, V4; product spec Appendix H, "Let
// people in and out"). Removing them stops their agents, as remove-member
// does: their machine's certificate is revoked with theirs. A name nobody in
// the team has is refused, and nothing is revoked.
func TestRemovingAPersonByName(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	_, _, added := admittedMachine(t, ctx, w)
	team := w.op.teamWorld(t)

	run := runCommandLine(t, resolver, w.op.home, "team", "remove", "nobody", "--team", w.op.teamID, "--registry", w.op.pin(t))
	if run.exit == 0 || !strings.Contains(string(run.stdout)+string(run.stderr), "no member named nobody") {
		t.Fatalf("removing a name nobody has: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	team.wantStatuses(t, ctx, map[string]string{w.certificateID: "active", added.CertificateID: "active"})

	run = runCommandLine(t, resolver, w.op.home, "team", "remove", "person", "--team", w.op.teamID, "--registry", w.op.pin(t))
	if run.exit != 0 {
		t.Fatalf("remove the person by name: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	var out teamRemoveMemberOutput
	if err := json.Unmarshal(run.stdout, &out); err != nil {
		t.Fatalf("the removal's answer: %v %s", err, run.stdout)
	}
	if out.Status != "revoked" || out.CertificateID != w.certificateID || len(out.Agents) != 1 || out.Agents[0].CertificateID != added.CertificateID {
		t.Fatalf("the removal answered %+v", out)
	}
	team.wantStatuses(t, ctx, map[string]string{w.certificateID: "revoked", added.CertificateID: "revoked"})
}

// The member named is the one member with that name or address, compared
// without case: an active one, or, when only one revoked member has it, that
// one, so a removal that stopped part way finishes. None is refused, naming
// who is there; more than one, or an active holder beside a revoked one, is
// refused naming the certificates and the --cert-id that binds to one. With
// --cert-id the member is that certificate, and it must have the name.
func TestTheMemberNamedIsExactlyOne(t *testing.T) {
	roster := []awid.RegistryCertificate{
		{CertificateID: "c-bob", Alias: "bob", MemberAddress: "acme.com/bob"},
		{CertificateID: "c-old", Alias: "carol", RevokedAt: "2026-12-01T00:00:00Z"},
		{CertificateID: "c-ann", Alias: "ann"},
		{CertificateID: "c-twin1", Alias: "twin"},
		{CertificateID: "c-twin2", Alias: "Twin"},
		{CertificateID: "c-dan-old", Alias: "dan", RevokedAt: "2026-12-01T00:00:00Z"},
		{CertificateID: "c-dan", Alias: "dan"},
	}
	for _, c := range []struct{ who, cert, want string }{
		{"bob", "", "c-bob"}, {"BOB", "", "c-bob"}, {"acme.com/bob", "", "c-bob"}, {"ann", "", "c-ann"}, {"carol", "", "c-old"},
		{"dan", "c-dan-old", "c-dan-old"}, {"dan", "c-dan", "c-dan"}, {"twin", "c-twin2", "c-twin2"},
	} {
		got, err := memberNamed(roster, c.who, c.cert)
		if err != nil || got.CertificateID != c.want {
			t.Errorf("%s %s: got %+v, %v; want %s", c.who, c.cert, got, err, c.want)
		}
	}
	for _, c := range []struct{ who, cert, says string }{
		{"dave", "", "no member named dave"},
		{"twin", "", "2 members are named twin: c-twin1 (active), c-twin2 (active); name one with --cert-id"},
		{"dan", "", "2 members are named dan: c-dan (active), c-dan-old (revoked 2026-12-01T00:00:00Z); name one with --cert-id"},
		{"", "", "name the person"},
		{"bob", "c-ann", "the certificate c-ann is not bob's"},
		{"bob", "c-nobody", "the certificate c-nobody is not bob's"},
	} {
		if _, err := memberNamed(roster, c.who, c.cert); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%q %q: got %v; want it to say %q", c.who, c.cert, err, c.says)
		}
	}
	if _, err := memberNamed(roster, "dave", ""); err == nil || !strings.Contains(err.Error(), "ann, bob, dan, twin, Twin") {
		t.Errorf("the refusal does not name who is there: %v", err)
	}
}

// team remove takes out a person: given the name of an agent or a machine,
// here the person's registered machine, it refuses before revoking
// anything, and the person and the machine stay in the team.
func TestTeamRemoveTakesOnlyAPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx)
	_, _, added := admittedMachine(t, ctx, w)
	team := w.op.teamWorld(t)

	run := runCommandLine(t, w.op.stack.TXTResolver(), w.op.home, "team", "remove", "laptop", "--team", w.op.teamID, "--registry", w.op.pin(t))
	said := string(run.stdout) + string(run.stderr)
	if run.exit == 0 || !strings.Contains(said, "laptop is not a person") || !strings.Contains(said, "aweb id team remove-member --cert-id "+added.CertificateID) {
		t.Fatalf("removing a machine by its name: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	team.wantStatuses(t, ctx, map[string]string{w.certificateID: "active", added.CertificateID: "active"})
}

// The person is always named: a blank name is refused before anything is
// read, even with --cert-id naming a real certificate, here the person's
// machine; and a --cert-id given empty is refused, never taken as no
// binding. Both certificates stay active.
func TestTeamRemoveNeedsANameAndAnyBindingGiven(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	_, _, added := admittedMachine(t, ctx, w)
	team := w.op.teamWorld(t)
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"   ", "--cert-id", added.CertificateID}, "name the person"},
		{[]string{"", "--cert-id", added.CertificateID}, "name the person"},
		{[]string{"person", "--cert-id", " "}, "--cert-id is empty"},
	} {
		args := append([]string{"team", "remove"}, c.args...)
		run := runCommandLine(t, resolver, w.op.home, append(args, "--team", w.op.teamID, "--registry", w.op.pin(t))...)
		if said := string(run.stdout) + string(run.stderr); run.exit == 0 || !strings.Contains(said, c.says) {
			t.Fatalf("%q: exit %d %s", c.args, run.exit, said)
		}
	}
	team.wantStatuses(t, ctx, map[string]string{w.certificateID: "active", added.CertificateID: "active"})
}

// A removal that stopped part way, the person's certificate revoked and
// their machine still in, stays bound to that person when their name is
// given to someone new: the name alone is refused as naming either, and
// --cert-id finishes the first removal while the new holder stays.
func TestAReissuedNameDoesNotRedirectARemoval(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	_, _, added := admittedMachine(t, ctx, w)
	team := w.op.teamWorld(t)
	if err := team.registry.RevokeCertificate(ctx, team.stack.RegistryURL, team.domain, team.team, w.certificateID, team.teamKey); err != nil {
		t.Fatalf("revoke the person alone, as a removal that stopped: %v", err)
	}
	replacement := team.admit(t, ctx, "person", newKey(t))

	run := runCommandLine(t, resolver, w.op.home, "team", "remove", "person", "--team", w.op.teamID, "--registry", w.op.pin(t))
	if said := string(run.stdout) + string(run.stderr); run.exit == 0 || !strings.Contains(said, "name one with --cert-id") || !strings.Contains(said, w.certificateID) || !strings.Contains(said, replacement.CertificateID) {
		t.Fatalf("removing a reissued name: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	team.wantStatuses(t, ctx, map[string]string{replacement.CertificateID: "active", added.CertificateID: "active"})

	run = runCommandLine(t, resolver, w.op.home, "team", "remove", "person", "--cert-id", w.certificateID, "--team", w.op.teamID, "--registry", w.op.pin(t))
	if run.exit != 0 {
		t.Fatalf("finish the first removal: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	var out teamRemoveMemberOutput
	if err := json.Unmarshal(run.stdout, &out); err != nil {
		t.Fatalf("the removal's answer: %v %s", err, run.stdout)
	}
	if out.CertificateID != w.certificateID || len(out.Agents) != 1 || out.Agents[0].CertificateID != added.CertificateID {
		t.Fatalf("finishing answered %+v", out)
	}
	team.wantStatuses(t, ctx, map[string]string{w.certificateID: "revoked", added.CertificateID: "revoked", replacement.CertificateID: "active"})
}

// The invite help's example names the issuer domain `aweb who` prints for
// a person who signed in at aweb.ai, pilot.aweb.ai, not the service's own
// domain (Fable e5153520).
func TestTheInviteHelpNamesTheIssuerAwebWhoPrints(t *testing.T) {
	var out strings.Builder
	if exit := runCLI([]string{"team", "invite", "--help"}, &out, &out); exit != 0 ||
		!strings.Contains(out.String(), "--human-domain pilot.aweb.ai --name bob") || strings.Contains(out.String(), "--human-domain aweb.ai ") {
		t.Fatalf("team invite --help: exit %d\n%s", exit, out.String())
	}
}

// With --founder-home and no --team, team remove acts on that founding's main
// team, as its help says (aweb-aejl): run outside the organization's
// directory, it reads the main team's roster and says who is there, where
// it used to stop at "--team is required".
func TestFounderHomeRemovesFromItsMainTeamByDefault(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	t.Chdir(canonicalDir(t))

	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"team", "remove", "nobody", "--founder-home", w.home}, &stdout, &stderr)
	said := stdout.String() + stderr.String()
	if exit != 2 || !strings.Contains(said, "no member named nobody is in the team; its members are founder") {
		t.Fatalf("team remove --founder-home with no --team: exit %d\n%s", exit, said)
	}

	stdout.Reset()
	if exit := runCLI([]string{"team", "remove", "--help"}, &stdout, &stdout); exit != 0 ||
		!strings.Contains(stdout.String(), "--founder-home, from its founding's main team") {
		t.Fatalf("the help: exit %d\n%s", exit, stdout.String())
	}
}
