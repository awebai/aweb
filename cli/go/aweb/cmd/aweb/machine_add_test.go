package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// The founder adds their machine with one confirmation; a no signs nothing
// and the next add goes on with the same identity; an added machine is
// theirs, and is not somebody else's to add.
func TestAFounderAddsTheirMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection, _ := selectedFounder(t, w)
	var asked []string
	var shown bytes.Buffer
	founder := func(answer bool) *personSelection {
		p := noKeychain(t, selection.ID, selection.Domain, &shown)
		p.Address = "ana@example.test"
		p.Terminal = func() error { return nil }
		p.Confirm = func(question string) (bool, error) {
			asked = append(asked, question)
			return answer, nil
		}
		return p
	}

	absent := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := executeMachineAdd(ctx, absent, selection.Registry, resolver); err == nil {
		t.Fatalf("added with nobody at the terminal: %+v", out)
	}
	requireNoFile(t, root)

	var refused *awid.IDCertificateError
	if out, err := executeMachineAdd(ctx, founder(false), selection.Registry, resolver); !errors.As(err, &refused) || refused.Code != "human_approval_required" {
		t.Fatalf("the founder said no: %+v, %v", out, err)
	}
	declined := resolvedHome(t, root)

	out, err := executeMachineAdd(ctx, founder(true), selection.Registry, resolver)
	if err != nil || out.Status != "added" || out.HumanID != selection.ID {
		t.Fatalf("add: %+v, %v", out, err)
	}
	who, err := executeWho(ctx, declined, "", resolver)
	if err != nil || who.ID != out.ID || who.HumanID == nil || *who.HumanID != selection.ID {
		t.Fatalf("the machine declined at first is %+v (%v), want %s", who, err, out.ID)
	}
	question := "Add this machine to ana@example.test? The agents it runs will be yours, and Claude will trust their folders. [y/N] "
	if !slices.Equal(asked, []string{question, question}) || shown.Len() != 0 {
		t.Fatalf("asked %q, and showed %q", asked, shown.String())
	}
	again, err := executeMachineAdd(ctx, absent, selection.Registry, resolver)
	if err != nil || again.Status != "already_added" || again.ID != out.ID {
		t.Fatalf("add again: %+v, %v", again, err)
	}
	other := noKeychain(t, w.person.Person.StableID, w.person.Domain, &bytes.Buffer{})
	var not *refusal
	if _, err := executeMachineAdd(ctx, other, selection.Registry, resolver); !errors.As(err, &not) || not.code != "machine_not_yours" {
		t.Fatalf("somebody else's add: %v", err)
	}
	// The founder is the selected person, so the refusal names her as the
	// founder of her domain, with the command that selects her.
	if first, _, _ := strings.Cut(not.message, "\n"); !strings.Contains(first, "the founder of "+selection.Domain) || strings.Contains(first, "did:") ||
		!strings.Contains(not.message, "\n  aweb auth select --founder-home ") {
		t.Fatalf("somebody else's add names the founder by %q", not.message)
	}
	// Once nobody signed in here holds the ID that added it, the refusal says so.
	selected, err := awconfig.PathInUserState("selected-person", "selected.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(selected); err != nil {
		t.Fatal(err)
	}
	if _, err := executeMachineAdd(ctx, other, selection.Registry, resolver); !errors.As(err, &not) || not.code != "machine_not_yours" ||
		!strings.HasPrefix(not.message, "This machine was added by another person, who is not signed in on this machine") ||
		!strings.Contains(not.message, "\n"+moveOrRemove+"\nDetail: ") ||
		!strings.Contains(not.message, "\nDetail: added by "+selection.ID+"; you are "+w.person.Person.StableID) {
		t.Fatalf("an add once nobody here holds the adder's ID: %v", err)
	}
	if strings.Contains(not.message, "computer") {
		t.Fatalf("the refusal says computer, not the spec's machine:\n%s", not.message)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatal(err)
	}
}

// stoppingResolver answers until stop says no more.
type stoppingResolver struct {
	awid.TXTResolver
	stop func() bool
}

func (r *stoppingResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if r.stop() {
		return nil, errors.New("the add stopped here")
	}
	return r.TXTResolver.LookupTXT(ctx, name)
}

// An add stopped once the person has signed, and the next one stopped once
// the certificate is registered, finish on the third with that certificate
// and no second question.
func TestAStoppedMachineAddFinishesWithoutAskingAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := awconfig.HumanRecordDir(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	received := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(dir)}
	// request is the machine's one request, and what the person has of it.
	request := func() (*awconfig.IDOutgoingRequest, *awid.IDInvitation) {
		made, err := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(root)}.Requests()
		if err != nil || len(made) > 1 {
			t.Fatalf("the machine's requests: %+v, %v", made, err)
		}
		if len(made) == 0 {
			return nil, nil
		}
		invitation, err := awid.FindIDInvitationForRequest(received, made[0].RequestID)
		if err != nil {
			t.Fatal(err)
		}
		return made[0], invitation
	}
	asked := 0
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) {
		asked++
		return true, nil
	}
	add := func(stop func() bool) error {
		_, err := executeMachineAdd(ctx, person, selection.Registry, &stoppingResolver{TXTResolver: w.stack.TXTResolver(), stop: stop})
		return err
	}

	signed := func() bool {
		_, invitation := request()
		return invitation != nil && invitation.Request.State == awid.IDRequestIssued
	}
	if err := add(signed); err == nil || !signed() {
		t.Fatalf("the add stopped once signed: %v, signed %t", err, signed())
	}
	if made, _ := request(); made.Response != "" {
		t.Fatal("the add stopped after its import began")
	}
	err = add(func() bool { made, _ := request(); return made.Response != "" })
	if err == nil || !strings.Contains(err.Error(), "run import again to retry") {
		t.Fatalf("the add stopped once registered: %v", err)
	}
	if err := add(func() bool { return false }); err != nil {
		t.Fatalf("the add that finishes: %v", err)
	}
	if made, _ := request(); made.State != awconfig.IDRequestImported || asked != 1 {
		t.Fatalf("finished %s, asked %d times", made.State, asked)
	}
}

// signInHostedAs signs address in at a hosted service, as `aweb auth login`
// does, keeping the sign-in where `aweb auth login` keeps it
// (founderauth.ProfileHome), and selects it.
func signInHostedAs(t *testing.T, ctx context.Context, w foundedWorld, address string) personlocal.Selection {
	t.Helper()
	o := hostedFounderLoginOptions(t, w)
	origin, err := awid.CanonicalRegistryServerOrigin(o.Origin)
	if err != nil {
		t.Fatal(err)
	}
	o.Address = address
	if o.Home, err = founderauth.ProfileHome(origin, address); err != nil {
		t.Fatal(err)
	}
	p, err := founderauth.Open(o)
	if err != nil {
		t.Fatalf("open the sign-in of %s: %v", address, err)
	}
	defer p.Close()
	if err := p.LoginSession(ctx, func(context.Context) (string, error) { return "68195342", nil }); err != nil {
		t.Fatalf("the sign-in of %s: %v", address, err)
	}
	if enrolled, err := p.Enroll(ctx); err != nil || enrolled.Status != "registered" {
		t.Fatalf("the ID of %s: %+v, %v", address, enrolled, err)
	}
	if err := p.Choose(ctx); err != nil {
		t.Fatalf("select %s: %v", address, err)
	}
	selection, err := personlocal.Selected()
	if err != nil || selection.ID != p.ID() || selection.Address != address {
		t.Fatalf("the selection of %s: %+v, %v", address, selection, err)
	}
	return selection
}

// The stop Juan hit (aweb-adyx.11.20): one sign-in added this machine, and
// another, now in use, cannot add it. The refusal names the person who
// added it by their email, not by a did, and gives the command that switches
// to them; pasted as printed, it does, and the machine is then theirs as it
// was.
func TestAMachineAddedByAnotherSignInNamesThemAndHowToSwitch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	signedIn := func(s personlocal.Selection) *personSelection {
		p := noKeychain(t, s.ID, s.Domain, &bytes.Buffer{})
		p.Address = s.Address
		p.Terminal = func() error { return nil }
		p.Confirm = func(string) (bool, error) { return true, nil }
		return p
	}

	alice := signInHostedAs(t, ctx, w, "alice@example.test")
	added, err := executeMachineAdd(ctx, signedIn(alice), alice.Registry, resolver)
	if err != nil || added.Status != "added" || added.HumanID != alice.ID {
		t.Fatalf("alice adds the machine: %+v, %v", added, err)
	}
	bob := signInHostedAs(t, ctx, w, "bob@example.test")

	_, err = executeMachineAdd(ctx, signedIn(bob), bob.Registry, resolver)
	var not *refusal
	if !errors.As(err, &not) || not.code != "machine_not_yours" {
		t.Fatalf("bob adds alice's machine: %v", err)
	}
	first, _, _ := strings.Cut(not.message, "\n")
	if !strings.Contains(first, "alice@example.test") || !strings.Contains(first, "bob@example.test") || strings.Contains(first, "did:") {
		t.Fatalf("the refusal's first line does not name both people by email, with no did: %q", not.message)
	}
	var command string
	for _, line := range strings.Split(not.message, "\n") {
		if strings.HasPrefix(line, "  aweb auth select ") {
			command = strings.TrimPrefix(line, "  ")
		}
	}
	args := strings.Fields(command)
	if len(args) < 4 || strings.Join(args[:3], " ") != "aweb auth select" || args[len(args)-1] != "alice@example.test" {
		t.Fatalf("the refusal gives no command that selects alice: %q", not.message)
	}
	if !strings.Contains(not.message, "\nDetail: added by "+alice.ID+"; you are "+bob.ID) {
		t.Fatalf("the IDs are not the trailing detail: %q", not.message)
	}

	previous := teamServiceResolver
	teamServiceResolver = resolver
	t.Cleanup(func() { teamServiceResolver = previous })
	var stdout, stderr bytes.Buffer
	if exit := runCLI(args[1:], &stdout, &stderr); exit != 0 {
		t.Fatalf("%s: exit %d\n%s%s", command, exit, stdout.String(), stderr.String())
	}
	if selected, err := personlocal.Selected(); err != nil || selected.ID != alice.ID {
		t.Fatalf("after %s the selection is %+v (%v), want alice", command, selected, err)
	}
	again, err := executeMachineAdd(ctx, signedIn(alice), alice.Registry, resolver)
	if err != nil || again.Status != "already_added" || again.ID != added.ID {
		t.Fatalf("alice adds the machine again: %+v, %v", again, err)
	}
}

// The other way out (walk 0.1.4, aweb-aehn): the person now signed in may
// want this machine for themselves, as Juan did. The refusal names that way
// too: remove the machine, which stops the agents of the person who added it,
// and add it again. Followed as printed, the machine is then theirs.
func TestAMachineAddedByAnotherSignInSaysHowToMakeItYours(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	signedIn := func(s personlocal.Selection) *personSelection {
		p := noKeychain(t, s.ID, s.Domain, &bytes.Buffer{})
		p.Address = s.Address
		p.Terminal = func() error { return nil }
		p.Confirm = func(string) (bool, error) { return true, nil }
		return p
	}
	alice := signInHostedAs(t, ctx, w, "alice@example.test")
	if _, err := executeMachineAdd(ctx, signedIn(alice), alice.Registry, resolver); err != nil {
		t.Fatalf("alice adds the machine: %v", err)
	}
	bob := signInHostedAs(t, ctx, w, "bob@example.test")
	_, err := executeMachineAdd(ctx, signedIn(bob), bob.Registry, resolver)
	var not *refusal
	if !errors.As(err, &not) || not.code != "machine_not_yours" {
		t.Fatalf("bob adds alice's machine: %v", err)
	}
	want := "To use it as bob@example.test instead, remove it first: every agent started on it stops working, alice@example.test's included.\n\n  aweb machine remove\n"
	if !strings.Contains(not.message, want) {
		t.Fatalf("the refusal does not say how bob makes the machine his:\n%s", not.message)
	}
	if strings.Contains(not.message, "computer") {
		t.Fatalf("the refusal says computer, not the spec's machine:\n%s", not.message)
	}
	removed, err := executeMachineRemove(ctx, machineRemover{Terminal: func() error { return nil }, Confirm: func(string) (bool, error) { return true, nil }}, resolver)
	if err != nil || removed.Status != "removed" {
		t.Fatalf("aweb machine remove, as printed: %+v, %v", removed, err)
	}
	added, err := executeMachineAdd(ctx, signedIn(bob), bob.Registry, resolver)
	if err != nil || added.Status != "added" || added.HumanID != bob.ID {
		t.Fatalf("bob adds the machine after removing it: %+v, %v", added, err)
	}
}
