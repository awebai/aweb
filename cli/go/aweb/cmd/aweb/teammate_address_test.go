package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// A teammate is found by the team's list and their address at the registry. When
// the registry answers that the address is somebody else's by now, that is an
// answer: their mail is an identity_mismatch, as from a sender outside the team,
// and mail sync says so at once.
func TestATeammateWhoseAddressIsSomebodyElsesHasALine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, _, _, _ := personAndHelper(t, ctx)
	resolver := w.op.stack.TXTResolver()
	previous := teamServiceResolver
	teamServiceResolver = resolver
	t.Cleanup(func() { teamServiceResolver = previous })
	pat := personTeamWorld{op: w.op, person: registeredPerson(t, ctx, w.op.stack, w.op.stack.RegistryURL, w.op.domain, w.op.controller)}
	p := pat.person.Person
	registry, err := registrysel.Client(resolver, p.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterAddressAt(ctx, p.RegistryURL, p.Domain, "pat", p.StableID, p.DIDKey, pat.person.NamespaceKey); err != nil {
		t.Fatal(err)
	}
	added, err := executeTeamAddMember(ctx, resolvedHome(t, w.op.home), teamAddMemberRequest{
		Team: "crew", Namespace: w.op.domain, DID: p.DIDKey, DIDAW: p.StableID, Address: p.Domain + "/pat", Name: "pat", Global: true, Registry: w.op.pin(t)}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	pat.certificateID = added.CertificateID
	pat = pat.connected(t, ctx)
	prompts := new(int)
	pat.asPerson(t, prompts)
	theirs := pat.personRun(t, prompts, "mail", "send", "--to", "person", "--subject", "From pat", "--body", "Hello.").thread(t)
	w.asPerson(t, prompts)
	seat, _ := mintReadingSeat(t, ctx, w.person.Person.StableID, w.person.Domain, "person", w.op.teamID)
	socket := startMailServe(t)
	read := func(when, want string) {
		t.Helper()
		stream := ask(t, socket, map[string]any{"v": 1, "op": "sync", "seat": seat})
		found := "no line"
		for _, line := range stream.until("synced", lineIs("synced")) {
			if m, ok := line["mail"].(map[string]any); ok && m["message_id"] == theirs.MessageID {
				found = fmt.Sprint("mail ", m["verification_status"])
			}
			if line["type"] == "withheld" && line["message_id"] == theirs.MessageID {
				found = fmt.Sprint("withheld ", line["code"], line["reason"])
			}
		}
		stream.in.Close()
		if found != want {
			t.Errorf("%s: %s, want %s", when, found, want)
		}
	}
	read("while they are here", "mail verified")
	dir, _ := awconfig.HumanRecordDir(pat.person.Domain, p.StableID)
	chain, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil || chain == nil {
		t.Fatal(err)
	}
	leaf := leafIDOfChain(t, chain.Bundle)
	if _, err := registry.RevokeIDCertificateAt(ctx, p.RegistryURL, pat.person.Domain, p.StableID, awid.KeySigner(pat.person.NamespaceKey), &leaf, nil); err != nil {
		t.Fatal(err)
	}
	if err := registry.DeleteAddressAt(ctx, p.RegistryURL, pat.person.Domain, "pat", pat.person.NamespaceKey, "left"); err != nil {
		t.Fatal(err)
	}
	next := newKey(t)
	nextID := awid.ComputeStableID(next.Public().(ed25519.PublicKey))
	if _, err := registry.RegisterIdentity(ctx, p.RegistryURL, didOf(next), nextID, next); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterAddressAt(ctx, p.RegistryURL, pat.person.Domain, "pat", nextID, didOf(next), pat.person.NamespaceKey); err != nil {
		t.Fatal(err)
	}
	read("somebody else at their address", "withheld identity_mismatch<nil>")
}
