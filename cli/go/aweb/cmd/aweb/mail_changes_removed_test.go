package main

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// How long after a person's membership is revoked their change stream may go
// on. removedMemberWindow is STATUS_MAX_AGE_SECONDS
// (server/src/aweb/messaging/mail_changes.py), the age a fresh reading of the
// membership may reach at a notice, the longest the stream may go on by that
// check. removedMemberMargin is what the service needs after that age to
// notice: one wait of up to a second for its paced fresh read
// (TEAM_PACE_SECONDS), and a second for the next mail to be stored and the
// closing event to arrive.
const (
	removedMemberWindow = 2 * time.Second
	removedMemberMargin = 2 * time.Second
	removedMemberLimit  = removedMemberWindow + removedMemberMargin
)

// A member whose certificate is revoked at the registry alone, as the
// controller of a team with its own registry revokes it, stops receiving
// their thread's changes within removedMemberLimit (aweb-aegn.21). The
// service is told nothing; it learns of the revocation from the registry.
//
// Like the test below, this is the outcome only. Each notice is checked
// twice, against a fresh reading of the membership and against the
// registry's revocation feed as the service last applied it, and with the
// founder writing to the service the feed ends the stream first: the watch
// ends as soon with the reading's age set to 30 s. Neither test shows what
// that age alone allows.
func TestAMemberRevokedAtTheRegistryAloneStopsReceivingChanges(t *testing.T) {
	removedMembersChangesEnd(t, func(ctx context.Context, t *testing.T, w foundedWorld, certificateID string) {
		controller, _, release, err := founderTeamController(w.home, w.stack.TXTResolver())(ctx, w.domain, "admin")
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if status, err := revokeTeamCertificate(ctx, controller.registry, controller.pin, w.domain, "admin", certificateID, controller.key); err != nil || status != certificateRevoked {
			t.Fatalf("revoke at the registry: %q, %v", status, err)
		}
	})
}

// A member removed with `aweb team remove-member` stops receiving their
// thread's changes within removedMemberLimit.
func TestARemovedMemberStopsReceivingChanges(t *testing.T) {
	removedMembersChangesEnd(t, func(ctx context.Context, t *testing.T, w foundedWorld, certificateID string) {
		resolver := w.stack.TXTResolver()
		if out, err := removeTeamMember(ctx, teamRemoveMemberRequest{Team: "admin", Namespace: w.domain, CertificateID: certificateID}, founderTeamController(w.home, resolver), resolver); err != nil || out.Status != "revoked" {
			t.Fatalf("remove the member: %+v, %v", out, err)
		}
	})
}

// removedMembersChangesEnd has a member watch their changes while the founder
// writes into their thread, removes the member with remove, and requires the
// watch to end with the membership reason within removedMemberLimit, having
// applied no mail after it.
func removedMembersChangesEnd(t *testing.T, remove func(ctx context.Context, t *testing.T, w foundedWorld, certificateID string)) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, team, run := w.mailing(t, ctx)

	// The founder's teammate, as TestMailSyncWatchesAndSendsWithTheRetainedPerson
	// admits one.
	resolver := w.stack.TXTResolver()
	member := w.person.Person
	registry, err := registrysel.Client(resolver, member.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterAddressAt(ctx, member.RegistryURL, member.Domain, "recipient", member.StableID, member.DIDKey, w.person.NamespaceKey); err != nil {
		t.Fatal(err)
	}
	admitted, err := addTeamMember(ctx, teamAddMemberRequest{
		Namespace: w.domain, Team: "admin", Name: "recipient", Address: member.Domain + "/recipient", DID: member.DIDKey,
		DIDAW: member.StableID, Global: true, Registry: w.pin,
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executePersonInstallCert(ctx, personTerminal(w.person), w.domain, "admin", admitted.CertificateID, w.pin, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executePersonConnect(ctx, personTerminal(w.person), w.stack.ServerURL, team, resolver); err != nil {
		t.Fatal(err)
	}

	asFounder := []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain}
	thread := run(append([]string{"mail", "send", "--to-did", member.StableID, "--subject", "Schedule", "--body", "Opens it"}, asFounder...)...).
		answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "recipient_stable_id", "status")["conversation_id"].(string)

	m, err := personMessaging(ctx, personTerminal(w.person), team, "watch mail changes")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	applied := make(chan time.Time, 256)
	watched := make(chan error, 1)
	watching, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		watched <- m.Client.Client.WatchMailChanges(watching, "", func(context.Context, awid.InboxMessage) error {
			applied <- time.Now()
			return nil
		}, func(string, bool) error { return nil }, nil)
	}()
	// The founder writes into the thread from here until the watch ends:
	// every mail is a notice on the member's stream. A send the service or
	// the client refuses is no notice, and the next one follows.
	writing := make(chan struct{})
	go func() {
		defer close(writing)
		for n := 0; watching.Err() == nil; n++ {
			run(append([]string{"mail", "send", "--conversation-id", thread, "--body", "Line " + strconv.Itoa(n)}, asFounder...)...)
		}
	}()
	defer func() {
		stop()
		<-writing
	}()

	// The stream is live once a mail written after the watch began is applied.
	select {
	case <-applied:
	case err := <-watched:
		t.Fatalf("the member's watch ended before any change: %v", err)
	case <-ctx.Done():
		t.Fatal("the member's watch applied no change")
	}
	remove(ctx, t, w, admitted.CertificateID)
	removed := time.Now()

	limit := time.NewTimer(removedMemberLimit)
	defer limit.Stop()
	select {
	case err := <-watched:
		var closed *awid.AgentEventStreamClosedError
		if !errors.As(err, &closed) || closed.Event != "team_membership_not_current" {
			t.Fatalf("the watch ended %s after the removal with %v, want the stream closed for team_membership_not_current", time.Since(removed).Round(time.Millisecond), err)
		}
		t.Logf("the watch ended %s after the removal", time.Since(removed).Round(time.Millisecond))
	case <-limit.C:
		t.Fatalf("the member's watch was still open %s after the removal", removedMemberLimit)
	}
	for {
		select {
		case at := <-applied:
			if late := at.Sub(removed); late > removedMemberLimit {
				t.Fatalf("a mail was applied %s after the removal", late.Round(time.Millisecond))
			}
		default:
			return
		}
	}
}
