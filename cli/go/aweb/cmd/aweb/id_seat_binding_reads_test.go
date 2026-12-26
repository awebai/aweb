package main

import (
	"context"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// The seat-binding checks, each on a read of its own.

func machineFactsNow(ctx context.Context, issuer seatBindingIssuer, person string, resolver awid.TXTResolver) (seatBindingMachineFacts, error) {
	machine, err := readBoundMachine(issuer, person)
	if err != nil {
		return seatBindingMachineFacts{}, err
	}
	status, err := readSeatStatus(ctx, issuer, machine.self.chain, machine.subject(), resolver, seatStatusLive)
	if err != nil {
		return seatBindingMachineFacts{}, err
	}
	return machine.check(issuer, person, status)
}

func personFactsNow(ctx context.Context, issuer seatBindingIssuer, person, didKey string, resolver awid.TXTResolver) (seatBindingPersonFacts, error) {
	status, err := readSeatStatus(ctx, issuer, nil, awid.IDChainSubject{ID: person, DIDKey: didKey}, resolver, seatStatusLive)
	if err != nil {
		return seatBindingPersonFacts{}, err
	}
	return checkSeatBindingPerson(issuer.Domain, person, didKey, status)
}

func membershipFactsNow(ctx context.Context, ref seatBindingRef, b seatBinding, resolver awid.TXTResolver) (seatBindingMembershipFacts, seatBindingPersonFacts, error) {
	member, err := readMembership(ref, b)
	if err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, err
	}
	machine, err := readBoundMachine(b.Issuer, b.Person)
	if err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, err
	}
	read, err := readSeatEvidence(ctx, b, machine.self.chain, machine.subject(), member, resolver, seatStatusLive)
	if err != nil {
		return seatBindingMembershipFacts{}, seatBindingPersonFacts{}, err
	}
	return member.check(b, read)
}

// boundAs is the binding an input file's binding object names.
func boundAs(t *testing.T, binding map[string]any) seatBinding {
	t.Helper()
	_, object, err := readSeatBindingFile(writeSeatBindingJSON(t, binding))
	if err != nil {
		t.Fatal(err)
	}
	b, err := seatBindingFrom(object, "binding", false)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
