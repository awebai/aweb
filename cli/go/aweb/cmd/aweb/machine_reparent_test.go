package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A machine added by a person moves to the person signed in here, who
// stands for that person's replacement ID (aweb-aegm.25.2): one question that
// names from whom to whom and how many agents follow, then the new person's
// signature and the machine's own key at the expected head. The machine keeps
// its ID and key, and its own chain is current under the new person. A no
// signs nothing, and a move at a head that has moved since is refused.
func TestAMachineMovesToThePersonSignedInHere(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	// The person who added the machine, and their replacement ID: another
	// person of the same domain, issued by the same namespace.
	w := newPersonWorld(t, ctx)
	resolver := w.Resolver
	replaced := registeredPerson(t, ctx, w.Stack, w.Stack.RegistryURL, w.Domain, w.NamespaceKey)
	original := &personSelection{ID: w.Person.StableID, Domain: w.Domain, Keychain: w.Keychain, Show: &bytes.Buffer{}, Address: "ana@example.test",
		Prompt:   func(string) ([]byte, error) { return []byte(personPassphrase), nil },
		Terminal: func() error { return nil },
		Confirm:  func(string) (bool, error) { return true, nil }}
	added, err := executeMachineAdd(ctx, original, w.Stack.RegistryURL, resolver)
	if err != nil || added.Status != "added" {
		t.Fatalf("add: %+v, %v", added, err)
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	chain, err := os.ReadFile(filepath.Join(root, standinghome.InstalledChainFile))
	if err != nil {
		t.Fatal(err)
	}
	// An agent the machine signed, which moves with it.
	agent := w.seatUnderMachine(t, ctx, resolvedHome(t, root), added.ID)

	var asked []string
	replacement := func(answer bool) *personSelection {
		p := &personSelection{ID: replaced.Person.StableID, Domain: replaced.Domain, Keychain: replaced.Keychain, Show: &bytes.Buffer{},
			Prompt: func(string) ([]byte, error) { return []byte(personPassphrase), nil }}
		p.Address = "ana.new@example.test"
		p.Terminal = func() error { return nil }
		p.Confirm = func(question string) (bool, error) {
			asked = append(asked, question)
			return answer, nil
		}
		return p
	}
	// No sign-in here names the person who added it, so the question names
	// their ID.
	was := w.Person.StableID
	question := "Move this machine from " + was + " to ana.new@example.test? Its agents move with it (1 agent); its ID, key and team memberships stay. [y/N] "

	// A no signs nothing: the machine still answers to the founder.
	var declined *awid.IDCertificateError
	if out, err := executeMachineReparent(ctx, replacement(false), w.Stack.RegistryURL, resolver); !errors.As(err, &declined) || declined.Code != "human_approval_required" {
		t.Fatalf("the person said no: %+v, %v", out, err)
	}
	who, err := executeWho(ctx, resolvedHome(t, root), "", resolver)
	if err != nil || who.HumanID == nil || *who.HumanID != w.Person.StableID {
		t.Fatalf("after a no the machine answers to %+v (%v), want %s", who.HumanID, err, w.Person.StableID)
	}
	before, err := machineHead(resolvedHome(t, root))
	if err != nil {
		t.Fatal(err)
	}

	moved, err := executeMachineReparent(ctx, replacement(true), w.Stack.RegistryURL, resolver)
	if err != nil || moved.Status != "moved" || moved.ID != added.ID || moved.HumanID != replaced.Person.StableID || moved.From != w.Person.StableID {
		t.Fatalf("move: %+v, %v", moved, err)
	}
	if !slices.Equal(asked, []string{question, question}) {
		t.Fatalf("asked %q", asked)
	}
	who, err = executeWho(ctx, resolvedHome(t, root), "", resolver)
	if err != nil || who.ID != added.ID || who.HumanID == nil || *who.HumanID != replaced.Person.StableID {
		t.Fatalf("the moved machine is %+v (%v), want %s under %s", who, err, added.ID, replaced.Person.StableID)
	}
	agentWho, err := executeWho(ctx, agent, "", resolver)
	if err != nil || agentWho.HumanID == nil || *agentWho.HumanID != replaced.Person.StableID {
		t.Fatalf("the machine's agent answers to %+v (%v), want %s", agentWho, err, replaced.Person.StableID)
	}
	if now, err := os.ReadFile(filepath.Join(root, "signing.key")); err != nil || !bytes.Equal(now, key) {
		t.Fatalf("the machine's key changed: %v", err)
	}
	if now, err := os.ReadFile(filepath.Join(root, standinghome.InstalledChainFile)); err != nil || bytes.Equal(now, chain) {
		t.Fatalf("the machine's chain is still the founder's: %v", err)
	}

	// A move at the head read before the last one is refused, and changes
	// nothing here.
	chain, _ = os.ReadFile(filepath.Join(root, standinghome.InstalledChainFile))
	var stale *refusal
	if out, err := reparentMachineAt(ctx, replacement(true), w.Stack.RegistryURL, resolver, before); !errors.As(err, &stale) || stale.code != "head_conflict" {
		t.Fatalf("a move at a stale head: %+v, %v", out, err)
	}
	if now, err := os.ReadFile(filepath.Join(root, standinghome.InstalledChainFile)); err != nil || !bytes.Equal(now, chain) {
		t.Fatalf("a refused move changed the chain: %v", err)
	}
}
