package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func requireSeatBindingRefusal(t *testing.T, err error, code string, exit int) {
	t.Helper()
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != code || refused.exit != exit {
		t.Fatalf("got %v, want a %s refusal with exit %d", err, code, exit)
	}
}

// machineIssuer is the bound issuer of a machine imported under its person.
func machineIssuer(t *testing.T, machine standinghome.Home, machineID string, w personWorld) seatBindingIssuer {
	t.Helper()
	self, err := loadStandingIdentity(machine, w.Resolver)
	if err != nil {
		t.Fatal(err)
	}
	return seatBindingIssuer{IdentityHome: machine.Root, ID: machineID, Domain: w.Domain, RegistryURL: w.Stack.RegistryURL, DIDKey: self.record.DID}
}

func TestSeatBindingMachineFacts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, machineID, _ := w.machineUnderPerson(t, ctx)
	issuer := machineIssuer(t, machine, machineID, w)
	person := w.Person.StableID

	t.Run("the machine directly under the recorded person", func(t *testing.T) {
		facts, err := checkSeatBindingMachine(ctx, issuer, person, w.Resolver)
		if err != nil {
			t.Fatal(err)
		}
		self, err := loadStandingIdentity(machine, w.Resolver)
		if err != nil {
			t.Fatal(err)
		}
		chain, err := awid.IDChainFromBundle(self.chain)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := chain.Leaf().CertificateID()
		if err != nil {
			t.Fatal(err)
		}
		want := seatBindingMachineFacts{
			ID: machineID, DIDKey: issuer.DIDKey, Kind: "agent", Domain: w.Domain, RegistryURL: w.Stack.RegistryURL,
			CertificateID: leaf, ImmediateParent: person, NearestHuman: person, Registered: true, Valid: true,
		}
		if facts != want {
			t.Fatalf("facts %+v, want %+v", facts, want)
		}
	})

	t.Run("an open machine key takes the machine's actual key", func(t *testing.T) {
		open := issuer
		open.DIDKey = ""
		facts, err := checkSeatBindingMachine(ctx, open, person, w.Resolver)
		if err != nil {
			t.Fatal(err)
		}
		if facts.DIDKey != issuer.DIDKey {
			t.Fatalf("resolved key %s, want the machine's %s", facts.DIDKey, issuer.DIDKey)
		}
	})

	crossed := map[string]func(seatBindingIssuer) (seatBindingIssuer, string){
		"another machine ID": func(i seatBindingIssuer) (seatBindingIssuer, string) {
			_, other := seatBindingTestDIDKey(t)
			i.ID = other
			return i, person
		},
		"another machine key": func(i seatBindingIssuer) (seatBindingIssuer, string) {
			other, _ := seatBindingTestDIDKey(t)
			i.DIDKey = other
			return i, person
		},
		"another registry": func(i seatBindingIssuer) (seatBindingIssuer, string) {
			i.RegistryURL = "https://registry.elsewhere.example"
			return i, person
		},
		"another domain": func(i seatBindingIssuer) (seatBindingIssuer, string) {
			i.Domain = "elsewhere.example"
			return i, person
		},
		"another person": func(i seatBindingIssuer) (seatBindingIssuer, string) {
			_, other := seatBindingTestDIDKey(t)
			return i, other
		},
		"a home that is not standing": func(i seatBindingIssuer) (seatBindingIssuer, string) {
			i.IdentityHome = filepath.Join(t.TempDir(), "fresh")
			return i, person
		},
	}
	for name, cross := range crossed {
		t.Run(name, func(t *testing.T) {
			bound, boundPerson := cross(issuer)
			_, err := checkSeatBindingMachine(ctx, bound, boundPerson, w.Resolver)
			requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
		})
	}

	t.Run("an agent beneath the machine is not directly the person's", func(t *testing.T) {
		seat, _ := localSeat(t, ctx)
		invitation, err := executeIDChildInvite(ctx, issuerSelection{Home: machine}, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: w.Resolver})
		if err != nil {
			t.Fatal(err)
		}
		requested, request, err := executeIDParentRequest(seat, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: machineID, Domain: w.Domain})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := executeIDChildReceive(ctx, issuerSelection{Home: machine}, request, w.Resolver); err != nil {
			t.Fatal(err)
		}
		response, err := executeIDChildApprove(ctx, issuerSelection{Home: machine}, requested.RequestID, w.Resolver)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := executeIDParentImport(ctx, seat, response, idParentImportInput{Domain: w.Domain, Registry: w.Stack.RegistryURL, Resolver: w.Resolver}); err != nil {
			t.Fatal(err)
		}
		standing := resolvedHome(t, seat.Root)
		self, err := loadStandingIdentity(standing, w.Resolver)
		if err != nil {
			t.Fatal(err)
		}
		agent := seatBindingIssuer{IdentityHome: standing.Root, ID: self.id, Domain: w.Domain, RegistryURL: w.Stack.RegistryURL, DIDKey: self.record.DID}
		_, err = checkSeatBindingMachine(ctx, agent, person, w.Resolver)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
	})
}

func TestSeatBindingMachineFactsRefuseALeafThatIsNoLongerTheRegisteredHead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, responses := w.twoCertificates(t, ctx)
	imported, err := executeIDParentImport(ctx, machine, responses[1], idParentImportInput{Domain: w.Domain, Resolver: w.Resolver})
	if err != nil {
		t.Fatalf("import of the second certificate: %v", err)
	}
	issuer := machineIssuer(t, machine, imported.ID, w)
	if _, err := checkSeatBindingMachine(ctx, issuer, w.Person.StableID, w.Resolver); err != nil {
		t.Fatalf("the machine while its leaf is the head: %v", err)
	}
	// A copy of the machine holding the first certificate: issued to the same
	// machine by the same person, but not the registry's current one.
	stale := copiedHome(t, machine.Root)
	first, err := awid.DecodeIDCertificateResponse(responses[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := installChain(stale.Root, first.RequestID(), responses[0], first.Chain().Bundle()); err != nil {
		t.Fatal(err)
	}
	issuer.IdentityHome = stale.Root
	_, err = checkSeatBindingMachine(ctx, issuer, w.Person.StableID, w.Resolver)
	requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
}
