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
	question := "Add this machine, so the agents on it act for ana@example.test? aweb will also run in the background so mail reaches them, and Claude Code will trust their folders. [y/N] "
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

// A machine whose ID is at another registry than the person's says where
// each is and how to sign in with the one that matches (the first-run
// analysis, J17).
func TestAMachineAtAnotherRegistrySaysWhichSignInAddsIt(t *testing.T) {
	root := t.TempDir()
	if err := awconfig.SaveWorktreeIdentityTo(root+"/identity.yaml", &awconfig.WorktreeIdentity{SchemaVersion: 1, DID: "did:key:zMachine", StableID: "did:aw:machine", IdentityScope: "global",
		RegistryURL: "https://registry-a.example.test"}); err != nil {
		t.Fatal(err)
	}
	_, _, err := machineIdentity(context.Background(), root, "https://registry-b.example.test", nil)
	const want = "This machine's ID is registered at https://registry-a.example.test, and yours at https://registry-b.example.test, so it cannot be added for you. " +
		"To add it, sign in with the email address whose ID is registered there:\n\n  aweb auth login EMAIL --registry https://registry-a.example.test"
	var not *refusal
	if !errors.As(err, &not) || not.code != "machine_registry" || not.message != want {
		t.Fatalf("said %v, want %q", err, want)
	}
	keepsTheStandard(t, not.message)
}
