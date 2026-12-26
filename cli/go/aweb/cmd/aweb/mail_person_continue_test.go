package main

import (
	"context"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/registrysel"
)

// A person who has an address continues a thread with a person who has none
// (aweb-aegn.22): the reply goes to the other person, in a thread either of
// them opened. The service lists a thread's addresses without the empty ones,
// so that list is shorter than the list of IDs, and the client must not read
// the two by position: it took the other person's ID for its own, addressed
// the reply to itself, and the service refused it, 409.
func TestAPersonWithAnAddressContinuesAThreadWithAPersonWhoHasNone(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, team, run := w.mailing(t, ctx)

	// The founder's teammate, as TestMailSyncWatchesAndSendsWithTheRetainedPerson
	// admits one: a person of another namespace, with an address there.
	resolver := w.stack.TXTResolver()
	other := w.person.Person
	registry, err := registrysel.Client(resolver, other.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterAddressAt(ctx, other.RegistryURL, other.Domain, "recipient", other.StableID, other.DIDKey, w.person.NamespaceKey); err != nil {
		t.Fatal(err)
	}
	admitted, err := addTeamMember(ctx, teamAddMemberRequest{
		Namespace: w.domain, Team: "admin", Name: "recipient", Address: other.Domain + "/recipient", DID: other.DIDKey,
		DIDAW: other.StableID, Global: true, Registry: w.pin,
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
	asOther := []string{"--team", team, "--human", other.StableID, "--human-domain", other.Domain}
	send := func(who []string, args ...string) map[string]any {
		t.Helper()
		return run(append(append([]string{"mail", "send"}, args...), who...)...).answer(t, "conversation_id", "delivered_at", "message_id", "recipient_stable_id", "status")
	}
	reaches := func(what string, sent map[string]any, person, thread string) {
		t.Helper()
		if sent["recipient_stable_id"] != person || sent["conversation_id"] != thread {
			t.Fatalf("%s: went to %v in %v, want %s in %s", what, sent["recipient_stable_id"], sent["conversation_id"], person, thread)
		}
	}
	for name, open := range map[string]func() string{
		"a thread the person with the address opened": func() string {
			return run(append([]string{"mail", "send", "--to", "founder", "--subject", "Hello", "--body", "Opens it"}, asOther...)...).
				answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "recipient_stable_id", "status")["conversation_id"].(string)
		},
		"a thread the other person opened": func() string {
			return run(append([]string{"mail", "send", "--to-did", other.StableID, "--subject", "Hello", "--body", "Opens it"}, asFounder...)...).
				answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "recipient_stable_id", "status")["conversation_id"].(string)
		},
	} {
		thread := open()
		reaches(name+", continued by the person with the address", send(asOther, "--conversation-id", thread, "--body", "From the one with an address"), founder.ID, thread)
		reaches(name+", continued by the other person", send(asFounder, "--conversation-id", thread, "--body", "From the one with none"), other.StableID, thread)
		reaches(name+", continued again", send(asOther, "--conversation-id", thread, "--body", "And back"), founder.ID, thread)
	}
}
