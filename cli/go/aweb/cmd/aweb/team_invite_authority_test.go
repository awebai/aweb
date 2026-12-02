package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// invitationsOf is the issuer home's retained invitations.
func invitationsOf(t *testing.T, home string) []*awid.IDInvitation {
	t.Helper()
	listed, err := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(home)}.Invitations()
	if err != nil {
		t.Fatal(err)
	}
	return listed
}

// A machine under its person prepares a team invite's ID-child link: an
// agent-spawn invitation from its own chain, the link install's invite
// minting records, and the person it answers to.
func TestTeamInviteAuthorityLinksAChildOfTheMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, machineID, _ := w.machineUnderPerson(t, ctx)
	before := len(invitationsOf(t, machine.Root))
	expires := time.Now().Add(3 * time.Hour).UTC().Truncate(time.Second)

	link, human, err := prepareTeamInviteAuthority(ctx, teamInviteAuthorityRequest{Home: machine, Child: inviteCreatesChild, ExpiresAt: expires, Resolver: w.Resolver})
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	record, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(machine.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if link == nil || link.Parent != machineID || link.Domain != w.Domain || link.IssuerHome != machine.Root || link.RegistryURL != record.RegistryURL || link.ChildHome != "" || link.ChildDIDKey != "" {
		t.Fatalf("link %+v", link)
	}
	if human == nil || *human != w.Person.StableID {
		t.Fatalf("nearest human %v, want %s", human, w.Person.StableID)
	}
	invitations := invitationsOf(t, machine.Root)
	if len(invitations) != before+1 {
		t.Fatalf("%d invitations, want %d", len(invitations), before+1)
	}
	inv, err := awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(machine.Root)}.Invitation(link.InvitationID)
	if err != nil || inv == nil {
		t.Fatalf("the linked invitation: %v", err)
	}
	if inv.Kind != "agent" || inv.Purpose != "agent spawn" || inv.Recipient != "agent spawn" || inv.Parent["id"] != machineID || inv.Subject != nil || inv.ExpiresAt != expires.Format(time.RFC3339) {
		t.Fatalf("invitation %+v", inv)
	}
}

// A membership-only invite, and one for another human, carry no ID-child link
// and write no invitation; they still report the issuer's nearest human. One
// for the issuer's own human links a child.
func TestTeamInviteAuthorityLinksOnlyWhenAskedForThisHuman(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, _, _ := w.machineUnderPerson(t, ctx)
	before := len(invitationsOf(t, machine.Root))
	other := awid.ComputeStableID(newKey(t).Public().(ed25519.PublicKey))

	for name, req := range map[string]teamInviteAuthorityRequest{
		"membership only": {Home: machine, Child: inviteMembershipOnly, Resolver: w.Resolver},
		"another human":   {Home: machine, Child: inviteCreatesChild, ForHuman: &other, Resolver: w.Resolver},
	} {
		link, human, err := prepareTeamInviteAuthority(ctx, req)
		if err != nil || link != nil || human == nil || *human != w.Person.StableID {
			t.Fatalf("%s: link %+v, human %v, %v", name, link, human, err)
		}
	}
	if after := len(invitationsOf(t, machine.Root)); after != before {
		t.Fatalf("unlinked invites wrote %d invitations", after-before)
	}
	own := w.Person.StableID
	if link, _, err := prepareTeamInviteAuthority(ctx, teamInviteAuthorityRequest{Home: machine, Child: inviteCreatesChild, ForHuman: &own, Resolver: w.Resolver}); err != nil || link == nil {
		t.Fatalf("for the issuer's own human: %+v, %v", link, err)
	}
}

// An invite whose lifetime has already ended links nothing.
func TestTeamInviteAuthorityRefusesAnEndedLifetime(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, _, _ := w.machineUnderPerson(t, ctx)
	before := len(invitationsOf(t, machine.Root))
	_, _, err := prepareTeamInviteAuthority(ctx, teamInviteAuthorityRequest{Home: machine, Child: inviteCreatesChild, ExpiresAt: time.Now().Add(-time.Minute), Resolver: w.Resolver})
	if !errors.Is(err, awconfig.ErrTeamInviteLifetime) {
		t.Fatalf("an ended lifetime: %v", err)
	}
	if after := len(invitationsOf(t, machine.Root)); after != before {
		t.Fatalf("a refused invite wrote %d invitations", after-before)
	}
}

// An issuer with no chain attributes nothing: a chainless local seat, and a
// registered machine its registry reports as not enrolled, give an invite
// with no ID-child link and no human; neither writes an invitation.
func TestTeamInviteAuthorityWithoutAChainLinksNothing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	seat, _ := localSeat(t, ctx)
	machine, _ := w.registeredMachine(t, ctx)
	for name, home := range map[string]string{"a local seat": seat.Root, "an unenrolled machine": machine.Root} {
		link, human, err := prepareTeamInviteAuthority(ctx, teamInviteAuthorityRequest{Home: resolvedHome(t, home), Child: inviteCreatesChild, Resolver: w.Resolver})
		if err != nil || link != nil || human != nil {
			t.Fatalf("%s: link %+v, human %v, %v", name, link, human, err)
		}
		if n := len(invitationsOf(t, home)); n != 0 {
			t.Fatalf("%s wrote %d invitations", name, n)
		}
	}
}

// The invite is written by the one issuer selection the authority verified:
// if another writer rebinds the issuer's home to another chained machine
// while the authority reads its evidence, nothing is written and nothing is
// linked, rather than an invitation from the new identity under the old
// one's verdict.
func TestTeamInviteAuthorityWritesOnlyForTheVerifiedIssuer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, _, _ := w.machineUnderPerson(t, ctx)
	other, otherID, _ := w.machineUnderPerson(t, ctx)
	before := len(invitationsOf(t, machine.Root))
	rebinding := &rebindingResolver{base: w.Resolver, change: rebindHomeTo(t, machine.Root, other.Root)}

	link, human, err := prepareTeamInviteAuthority(ctx, teamInviteAuthorityRequest{Home: machine, Child: inviteCreatesChild, Resolver: rebinding})
	if !rebinding.done {
		t.Fatal("the authority made no registry lookup, so the home was never rebound")
	}
	if err == nil || link != nil || human != nil {
		t.Fatalf("a rebound issuer: link %+v, human %v, %v", link, human, err)
	}
	if after := len(invitationsOf(t, machine.Root)); after != before {
		t.Fatalf("a rebound issuer wrote %d invitations", after-before)
	}
	current, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(machine.Root, "identity.yaml"))
	if err != nil || current.StableID != otherID {
		t.Fatalf("the rebinding writer's identity was not kept: %+v (%v)", current, err)
	}
}

// rebindHomeTo returns a change that, holding home's lock as a concurrent
// writer would, replaces home's key, identity record and installed chain
// with other's.
func rebindHomeTo(t *testing.T, home, other string) func() {
	t.Helper()
	files := map[string][]byte{}
	for _, name := range []string{"signing.key", standinghome.IdentityFile, standinghome.InstalledChainFile} {
		data, err := os.ReadFile(filepath.Join(other, name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = data
	}
	target := resolvedHome(t, home)
	return func() {
		if err := withHomeLock(target, func() error {
			for name, data := range files {
				if err := os.WriteFile(filepath.Join(home, name), data, 0o600); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
