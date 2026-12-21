package main

import (
	"context"
	"strings"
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
// with it on, the seat also presents its machine's ID statement, which is
// aweb-adyx.43.3's second step. The same-registry seat is TestGuardedAdmit's.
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
// ordinary requests are refused: it presents no ID statement, because only
// its machine's key can read the machine's, and the service requires the
// statement of the member's nearest registered identity from that identity's
// registry (docs/team-auth-envelope-v2.md, "Ordinary member standing"). It
// fails closed until the machine supplies its statement (aweb-adyx.43.3's
// second step).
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
