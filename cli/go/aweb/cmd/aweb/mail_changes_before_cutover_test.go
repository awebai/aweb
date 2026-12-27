package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// A person follows their mail changes on a service that runs before the
// member-standing cutover (AWEB_MEMBER_STANDING off), as the hosted service
// does: the stream opens, and a mail written after it opened arrives as a
// live change. The service admits the person by the per-request
// team-certificate check, as it admits their mail reads
// (docs/mail-and-chat.md, "Passive participant mail changes"). Every other
// test world sets the switch on, which is how a stream that refused every
// person before the cutover reached the hosted service.
func TestAPersonFollowsMailChangesBeforeTheCutover(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx, "AWEB_MEMBER_STANDING=false")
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

	m, err := personMessaging(ctx, personTerminal(w.person), team, "watch mail changes")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	changes, err := m.Client.Client.OpenMailChanges(ctx, time.Now().Add(time.Minute), "")
	if err != nil {
		t.Fatalf("the person's change stream did not open: %v", err)
	}
	defer changes.Close()
	// The stream's first position follows its opening: a mail sent before it
	// could be part of that position and have no change of its own, so the
	// mail is sent after it, and arrives as a live change.
	if first, err := changes.Next(); err != nil || first.Event != "ready" {
		t.Fatalf("the person's change stream did not open: %+v, %v", first, err)
	}
	var position awid.MailChange
	if reset, err := changes.Next(); err != nil || reset.Event != "reset" || json.Unmarshal([]byte(reset.Data), &position) != nil || position.Cursor == "" {
		t.Fatalf("the person's change stream gave no first position: %+v, %v", reset, err)
	}

	asFounder := []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain}
	sent := run(append([]string{"mail", "send", "--to-did", member.StableID, "--subject", "Schedule", "--body", "After the stream opened"}, asFounder...)...).
		answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "recipient_stable_id", "status")["message_id"].(string)
	event, err := nextParticipantChange(t, changes)
	if err != nil || event.Event != "mail_change" {
		t.Fatalf("the mail's change did not arrive on the person's stream: %+v, %v", event, err)
	}
	var hint awid.MailChange
	if err := json.Unmarshal([]byte(event.Data), &hint); err != nil || hint.MessageID != sent {
		t.Fatalf("the stream hinted %+v (%v), want the mail just sent, %s", hint, err, sent)
	}
}
