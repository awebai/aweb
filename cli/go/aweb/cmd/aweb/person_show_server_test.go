package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A hosted sign-in person who is a member of a team reads that team's
// server record as its member, through their selected custody with no
// terminal: the record the team's registry holds, verified under the team's
// current key, with the registry it was read at.
func TestPersonReadsTheirTeamsServerRecord(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection := signInHostedFounder(t, ctx, w)
	adminID := awid.BuildTeamID(w.domain, "admin")

	invited, err := inviteToTeam(ctx, teamInviteRequest{Recipient: selection.ID, HumanDomain: selection.Domain, Team: adminID, Name: "alice"},
		resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("the founding admits the person: %v", err)
	}
	if _, err := executeTeamJoin(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), invited.Invitation, resolver); err != nil {
		t.Fatalf("the person joins %s: %v", adminID, err)
	}
	service := newHostedService(t)
	published, err := setTeamServer(ctx, "admin", w.domain, service.base, resolver, founderTeamAuthority(w.home, resolver))
	if err != nil {
		t.Fatalf("publish the admin team's service: %v", err)
	}

	out, err := executePersonTeamShowServer(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), "admin", w.domain, resolver)
	if err != nil {
		t.Fatalf("the person reads %s's server record: %v", adminID, err)
	}
	if out.Status != "verified" || out.TeamID != adminID || out.ServerURL != service.base || out.TeamDIDKey != published.TeamDIDKey || out.RegistryURL != w.pin {
		t.Fatalf("show-server as the person: %+v; want verified %s at %s under %s, read at %s", out, adminID, service.base, published.TeamDIDKey, w.pin)
	}
	if service.sent() != 0 {
		t.Fatalf("the service was sent %d requests; the record is the registry's", service.sent())
	}
}
