package main

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// A hosted sign-in person adds their machine: the machine registers its own
// did:aw at the person's registry, the person invites it, receives its
// request and approves it at a terminal, confirming the machine's
// fingerprint once, and the machine imports and registers its certificate.
// Every signature is the person's selected custody; the keychain is never
// asked. The machine then names the person as its nearest human.
func TestHostedSignInPersonSignsTheirMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection := signInHostedFounder(t, ctx, w)

	create, err := newUnaddressedCreate(resolver, w.pin)
	if err != nil {
		t.Fatal(err)
	}
	machine := freshHome(t)
	created, err := executeUnaddressedCreate(ctx, machine, create)
	if err != nil {
		t.Fatalf("machine create --no-address: %v", err)
	}
	machine = resolvedHome(t, machine.Root)
	machineID := created["did_aw"].(string)

	var asked []string
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(question string) (bool, error) {
		asked = append(asked, question)
		return true, nil
	}
	issuer := issuerSelection{Person: person}

	invitation, err := executeIDChildInvite(ctx, issuer, idChildInviteRequest{Kind: "agent", Recipient: machineID, SubjectID: machineID, Expires: time.Hour, Resolver: resolver})
	if err != nil {
		t.Fatalf("the person invites their machine: %v", err)
	}
	requested, request, err := executeIDParentRequest(machine, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: selection.ID, Domain: selection.Domain})
	if err != nil {
		t.Fatalf("the machine requests: %v", err)
	}
	if _, err := executeIDChildReceive(ctx, issuer, request, resolver); err != nil {
		t.Fatalf("the person receives the request: %v", err)
	}
	response, err := executeIDChildApprove(ctx, issuer, requested.RequestID, resolver)
	if err != nil {
		t.Fatalf("the person approves their machine: %v", err)
	}
	if len(asked) != 1 || !bytes.Contains([]byte(asked[0]), []byte(requested.Fingerprint)) {
		t.Fatalf("the person was asked %q, want one confirmation naming %s", asked, requested.Fingerprint)
	}
	imported, err := executeIDParentImport(ctx, machine, response, idParentImportInput{Domain: selection.Domain, Resolver: resolver})
	if err != nil {
		t.Fatalf("the machine imports: %v", err)
	}
	if imported.Registration != "registered" || imported.ID != machineID {
		t.Fatalf("machine import: %+v", imported)
	}
	who, err := executeWho(ctx, machine, "", resolver)
	if err != nil {
		t.Fatalf("who on the machine: %v", err)
	}
	if who.Outcome != "nearest_human" || who.HumanID == nil || *who.HumanID != selection.ID {
		t.Fatalf("who on the machine: %+v, want %s as its nearest human", who, selection.ID)
	}
}
