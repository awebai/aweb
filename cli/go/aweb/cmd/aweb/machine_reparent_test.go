package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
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
	// A machine not added yet has nothing to move.
	var notAdded *refusal
	if out, err := executeMachineReparent(ctx, original, resolver); !errors.As(err, &notAdded) || notAdded.code != "machine_not_added" {
		t.Fatalf("a move before the machine is added: %+v, %v", out, err)
	}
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
	agentChain, err := standinghome.LoadInstalledChain(agent.Root)
	if err != nil {
		t.Fatal(err)
	}
	if machineMovedSince(agentChain) {
		t.Fatal("the agent's machine reads as moved before any move")
	}

	// The person who added it had said yes to reports.
	reports := func(what string, want bool) {
		t.Helper()
		if yes, err := machineReportsAgents(); err != nil || yes != want {
			t.Fatalf("%s: the machine reports its agents: %v, %v; want %v", what, yes, err, want)
		}
	}
	if err := chooseReportAgents(true); err != nil {
		t.Fatal(err)
	}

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
	question := "Move this machine from " + was + " to ana.new@example.test? " + agentsAfterMove + " [y/N] "

	// A no signs nothing: the machine still answers to the founder.
	var declined *awid.IDCertificateError
	if out, err := executeMachineReparent(ctx, replacement(false), resolver); !errors.As(err, &declined) || declined.Code != "human_approval_required" {
		t.Fatalf("the person said no: %+v, %v", out, err)
	}
	who, err := executeWho(ctx, resolvedHome(t, root), "", resolver)
	if err != nil || who.HumanID == nil || *who.HumanID != w.Person.StableID {
		t.Fatalf("after a no the machine answers to %+v (%v), want %s", who.HumanID, err, w.Person.StableID)
	}
	reports("after a no", true)
	before, err := machineHead(resolvedHome(t, root))
	if err != nil {
		t.Fatal(err)
	}
	installed := filepath.Join(root, standinghome.InstalledChainFile)
	last, err := os.ReadFile(installed)
	if err != nil {
		t.Fatal(err)
	}
	if note := endedOwnerNote(ctx, resolver); note != "" {
		t.Fatalf("a computer that stands: %q", note)
	}

	moved, err := executeMachineReparent(ctx, replacement(true), resolver)
	if err != nil || moved.Status != "moved" || moved.ID != added.ID || moved.HumanID != replaced.Person.StableID || moved.From != w.Person.StableID {
		t.Fatalf("move: %+v, %v", moved, err)
	}
	reports("moved to another person, who has not been asked", false)
	if !slices.Equal(asked, []string{question, question}) {
		t.Fatalf("asked %q", asked)
	}
	who, err = executeWho(ctx, resolvedHome(t, root), "", resolver)
	if err != nil || who.ID != added.ID || who.HumanID == nil || *who.HumanID != replaced.Person.StableID {
		t.Fatalf("the moved machine is %+v (%v), want %s under %s", who, err, added.ID, replaced.Person.StableID)
	}
	// A computer that never got its new certificate stays superseded for good:
	// an answer, so its background service changes, for nobody's runs, and says
	// so (aweb-aeld.158).
	latest, err := os.ReadFile(installed)
	if err != nil {
		t.Fatal(err)
	}
	writeFileMode(t, installed, string(last), 0o600)
	if owner, err := installedMachineOwner(ctx, resolver); err != nil || owner.ID != w.Person.StableID || !owner.ended {
		t.Fatalf("the owner of a superseded computer: %+v, %v", owner, err)
	}
	if note := endedOwnerNote(ctx, resolver); note != "This computer's ID no longer stands, so permanent agents don't run here until the person who added it runs aweb machine add again." {
		t.Fatalf("a superseded computer: %q", note)
	}
	// aweb machine add gives it the certificate that it missed. Its ID stands,
	// and its agents hang on that: nothing is made, and nobody is asked. For
	// anybody but the person it answers to now, it says who that is.
	asked = nil
	var not *refusal
	if out, err := executeMachineAdd(ctx, original, w.Stack.RegistryURL, resolver); !errors.As(err, &not) || not.code != "machine_not_yours" {
		t.Fatalf("a superseded computer added by the person it was moved from: %+v, %v", out, err)
	}
	if now, err := os.ReadFile(installed); err != nil || !bytes.Equal(now, last) {
		t.Fatalf("the refused add changed the chain: %v", err)
	}
	whole, err := executeMachineAdd(ctx, replacement(true), w.Stack.RegistryURL, resolver)
	if err != nil || whole.Status != "already_added" || whole.ID != added.ID || whole.HumanID != replaced.Person.StableID || len(asked) != 0 {
		t.Fatalf("a superseded computer added again: %+v, %v, asked %q", whole, err, asked)
	}
	if now, err := os.ReadFile(installed); err != nil || !bytes.Equal(now, latest) {
		t.Fatalf("the chain put in place is not the one that the move registered: %v", err)
	}
	asked = []string{question, question}
	// The agent running through the move still carries the machine's old
	// certificate, so it does not verify, and what it is shown says why and
	// what to do.
	if !machineMovedSince(agentChain) {
		t.Fatal("the agent's machine does not read as moved after the move")
	}
	agentWho, err := executeWho(ctx, agent, "", resolver)
	if err != nil || agentWho.Reason != string(awid.IDRefusalSupersededCertificate) {
		t.Fatalf("the running agent after the move: %+v (%v), want superseded_certificate", agentWho, err)
	}
	hint := "Its machine was moved to another person after it started; restart this agent to answer to them."
	if shown := formatWhoAnswer(agentWho); !strings.HasSuffix(shown, "Human: unknown (superseded_certificate)\n"+hint+"\n") {
		t.Fatalf("aweb who on the running agent shows:\n%s", shown)
	}
	// The check reads the agent's kept answer: nothing leaves.
	raw, err := awid.New("http://127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	running := messaging{Client: &aweb.Client{Client: raw}, Home: agent, parentStatus: &parentStatus{self: &parentSelf{who: agentWho, since: time.Now()}}}
	var unverified *refusal
	if err := checkParentAgent(ctx, running); !errors.As(err, &unverified) || unverified.code != "parent_requires_agent" ||
		unverified.message != "the selected agent could not be verified; nothing was sent. "+hint {
		t.Fatalf("the running agent's --parent: %v", err)
	}
	// An agent started after the move carries the new chain.
	restarted := w.seatUnderMachine(t, ctx, resolvedHome(t, root), added.ID)
	if who, err := executeWho(ctx, restarted, "", resolver); err != nil || who.HumanID == nil || *who.HumanID != replaced.Person.StableID {
		t.Fatalf("an agent started after the move answers to %+v (%v), want %s", who, err, replaced.Person.StableID)
	}
	if now, err := os.ReadFile(filepath.Join(root, "signing.key")); err != nil || !bytes.Equal(now, key) {
		t.Fatalf("the machine's key changed: %v", err)
	}
	if now, err := os.ReadFile(filepath.Join(root, standinghome.InstalledChainFile)); err != nil || bytes.Equal(now, chain) {
		t.Fatalf("the machine's chain is still the founder's: %v", err)
	}

	// Asked again, the machine is already theirs: nothing is signed.
	asked = nil
	// Theirs already: a yes that they gave since stays.
	if err := chooseReportAgents(true); err != nil {
		t.Fatal(err)
	}
	if again, err := executeMachineReparent(ctx, replacement(true), resolver); err != nil || again.Status != "already_yours" || len(asked) != 0 {
		t.Fatalf("a second move: %+v, %v, asked %q", again, err, asked)
	}
	reports("a move to the person whose it is", true)

	// A move to a third person at the head read before the last move is
	// refused, and changes nothing here.
	third := registeredPerson(t, ctx, w.Stack, w.Stack.RegistryURL, w.Domain, w.NamespaceKey)
	late := &personSelection{ID: third.Person.StableID, Domain: third.Domain, Keychain: third.Keychain, Show: &bytes.Buffer{}, Address: "someone@example.test",
		Prompt:   func(string) ([]byte, error) { return []byte(personPassphrase), nil },
		Terminal: func() error { return nil },
		Confirm:  func(string) (bool, error) { return true, nil }}
	chain, _ = os.ReadFile(filepath.Join(root, standinghome.InstalledChainFile))
	var stale *refusal
	if out, err := reparentMachineAt(ctx, resolvedHome(t, root), late, resolver, before); !errors.As(err, &stale) || stale.code != "head_conflict" {
		t.Fatalf("a move at a stale head: %+v, %v", out, err)
	}
	if now, err := os.ReadFile(filepath.Join(root, standinghome.InstalledChainFile)); err != nil || !bytes.Equal(now, chain) {
		t.Fatalf("a refused move changed the chain: %v", err)
	}
}

// The moved machine's ordinary request is accepted: before and after it
// moves to another person, it reads its ID statement from its registry,
// signed with its own key, and the statement verifies for its registered
// certificate, the new one after the move (aweb-aegm.25.2, part 3).
func TestAMovedMachineReadsItsStatement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, cross := newSplitSeatWorld(t, ctx)
	resolver := cross.stack.TXTResolver()
	if _, err := keepMachineStatement(ctx, w.machine.Root, resolver); err != nil {
		t.Fatalf("the machine's statement before the move: %v", err)
	}
	personStack := cross.stack
	personStack.RegistryURL = cross.idRegistry
	replaced := registeredPerson(t, ctx, personStack, cross.idRegistry, cross.idDomain, cross.idNamespaceKey)
	person := &personSelection{ID: replaced.Person.StableID, Domain: replaced.Domain, Keychain: replaced.Keychain, Show: &bytes.Buffer{}, Address: "ana.new@example.test",
		Prompt:   func(string) ([]byte, error) { return []byte(personPassphrase), nil },
		Terminal: func() error { return nil },
		Confirm:  func(string) (bool, error) { return true, nil }}
	head, err := machineHead(w.machine)
	if err != nil {
		t.Fatal(err)
	}
	moved, err := reparentMachineAt(ctx, w.machine, person, resolver, head)
	if err != nil || moved.Status != "moved" || moved.HumanID != replaced.Person.StableID || moved.From != w.person.Person.StableID {
		t.Fatalf("move: %+v, %v", moved, err)
	}
	if now, err := machineHead(w.machine); err != nil || now == head {
		t.Fatalf("the machine's head after the move: %s, %v", now, err)
	}
	if expiry, err := keepMachineStatement(ctx, w.machine.Root, resolver); err != nil || !expiry.After(time.Now()) {
		t.Fatalf("the moved machine's statement: %v, %v", expiry, err)
	}

	// Once the person it answers to is revoked, the machine can no longer be
	// moved, and the refusal says what to do instead.
	dir, err := awconfig.HumanRecordDir(replaced.Domain, replaced.Person.StableID)
	if err != nil {
		t.Fatal(err)
	}
	personChain, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil || personChain == nil {
		t.Fatalf("the person's chain: %v", err)
	}
	personHead := leafIDOfChain(t, personChain.Bundle)
	if _, err := cross.registryClient(t, cross.idRegistry).RevokeIDCertificateAt(ctx, cross.idRegistry, replaced.Domain, replaced.Person.StableID, awid.KeySigner(cross.idNamespaceKey), &personHead, nil); err != nil {
		t.Fatalf("revoke the person: %v", err)
	}
	var revoked *refusal
	if out, err := reparentMachine(ctx, w.machine, person, resolver); !errors.As(err, &revoked) || revoked.code != "machine_unverified" ||
		revoked.message != "This machine's ID no longer verifies (revoked), so it can no longer be moved: remove it with aweb machine remove, then add it again with aweb machine add." {
		t.Fatalf("a move once the person is revoked: %+v, %v", out, err)
	}
}
