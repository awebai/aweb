package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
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

// The member named is the one active member with that name or address;
// with none, or more than one, the refusal says so and names who is there.
func TestTheMemberNamedIsExactlyOne(t *testing.T) {
	roster := []awid.RegistryCertificate{
		{CertificateID: "c-bob", Alias: "bob", MemberAddress: "acme.com/bob"},
		{CertificateID: "c-old", Alias: "carol", RevokedAt: "2026-12-01T00:00:00Z"},
		{CertificateID: "c-ann", Alias: "ann"},
		{CertificateID: "c-twin1", Alias: "twin"},
		{CertificateID: "c-twin2", Alias: "Twin"},
	}
	for who, want := range map[string]string{"bob": "c-bob", "BOB": "c-bob", "acme.com/bob": "c-bob", "ann": "c-ann", "carol": "c-old"} {
		got, err := memberNamed(roster, who)
		if err != nil || got.CertificateID != want {
			t.Errorf("%s: got %+v, %v; want %s", who, got, err, want)
		}
	}
	for who, says := range map[string]string{"dave": "no member named dave", "twin": "2 members are named twin", "": "name the person"} {
		if _, err := memberNamed(roster, who); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%q: got %v; want it to say %q", who, err, says)
		}
	}
	if _, err := memberNamed(roster, "dave"); err == nil || !strings.Contains(err.Error(), "ann, bob") {
		t.Errorf("the refusal does not name who is there: %v", err)
	}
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
