package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// selectedPersonsMachine adds a machine for the person id of domain, whose
// retained selection names them: the machine registers its own did:aw at
// pin, the person invites it, receives its request and approves it at a
// terminal, confirming the machine's fingerprint once, and the machine
// imports and registers its certificate. Every signature is the person's
// selected custody; the keychain is never asked.
func selectedPersonsMachine(t *testing.T, ctx context.Context, resolver awid.TXTResolver, pin, id, domain string) (standinghome.Home, string) {
	t.Helper()
	create, err := newUnaddressedCreate(resolver, pin)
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
	person := noKeychain(t, id, domain, &bytes.Buffer{})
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
	requested, request, err := executeIDParentRequest(machine, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: id, Domain: domain})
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
	imported, err := executeIDParentImport(ctx, machine, response, idParentImportInput{Domain: domain, Resolver: resolver})
	if err != nil {
		t.Fatalf("the machine imports: %v", err)
	}
	if imported.Registration != "registered" || imported.ID != machineID {
		t.Fatalf("machine import: %+v", imported)
	}
	return resolvedHome(t, machine.Root), machineID
}

// A hosted sign-in person adds their machine through their selected
// custody, and the machine then names the person as its nearest human.
func TestHostedSignInPersonSignsTheirMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection := signInHostedFounder(t, ctx, w)

	machine, _ := selectedPersonsMachine(t, ctx, resolver, w.pin, selection.ID, selection.Domain)
	who, err := executeWho(ctx, machine, "", resolver)
	if err != nil {
		t.Fatalf("who on the machine: %v", err)
	}
	if who.Outcome != "nearest_human" || who.HumanID == nil || *who.HumanID != selection.ID {
		t.Fatalf("who on the machine: %+v, want %s as its nearest human", who, selection.ID)
	}
}
