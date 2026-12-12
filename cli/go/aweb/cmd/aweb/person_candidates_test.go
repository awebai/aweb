package main

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestSelectedPersonsInstalledCandidatesAfterJoin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOutsidePersonTeamWorld(t, ctx)
	person := w.person.Person
	teamID, teamPin := w.op.teamID, w.op.pin(t)
	resolver := w.op.stack.TXTResolver()
	if person.Domain == w.op.domain || awid.SameRegistryOrigin(person.RegistryURL, teamPin) {
		t.Fatal("the person's issuer and registry must differ from the team's")
	}

	invitation := teamInvitation{V: 1, TeamID: teamID, RegistryURL: teamPin,
		CertificateID: w.certificateID, MemberDIDAW: person.StableID, MemberDomain: person.Domain}
	encoded, err := encodeTeamInvitation(invitation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := awconfig.LoadTeamStateFromIdentityHome(w.recordDir(t)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("before join, the person's team state should be absent: %v", err)
	}
	// Run the native install used after hosted admission, against the real
	// registry. Replay must leave one installed entry for this exact team.
	prompts := 0
	p := w.atTerminal(&prompts, &bytes.Buffer{})
	for _, want := range []string{"joined", "already_joined"} {
		joined, err := hostedJoinInstall(ctx, p, encoded, resolver)
		if err != nil || joined.Status != want || joined.Membership != "active" ||
			joined.CertificateID != w.certificateID || joined.TeamID != teamID {
			t.Fatalf("native join install: want %s for the admitted team and certificate, got %+v, %v", want, joined, err)
		}
	}

	// Supply the protected native selection that sign-in normally records.
	// No Desktop selection or custody is needed for the read below.
	selection := personlocal.Selection{Version: 1, Kind: "hosted", Home: t.TempDir(), Origin: w.op.origin,
		ID: person.StableID, Domain: person.Domain, Registry: person.RegistryURL}
	if err := personlocal.Select(selection); err != nil {
		t.Fatal(err)
	}
	agentBefore := treeOf(t, w.agent)
	personDir := w.recordDir(t)
	personBefore := treeOf(t, personDir)

	// Start the first read in an unrelated agent's context. These reads use
	// the selected person's canonical record, without resolving any home.
	t.Chdir(w.agent)
	t.Setenv(standinghome.EnvVar, w.agent)
	t.Setenv("AWEB_IDENTITY_HOME", w.agent)
	atTerminal(t, errors.New("no terminal here"))

	var first personMembership
	t.Run("first read preserves team namespace registry and signed certificate", func(t *testing.T) {
		selected := loadSelectedCandidatePerson(t)
		state, err := awconfig.LoadTeamStateFromIdentityHome(selected.dir)
		if err != nil {
			t.Fatal(err)
		}
		if selected.dir != personDir || !slices.Equal(state.AvailableTeamIDs(), []string{teamID}) {
			t.Fatal("first read did not find exactly the joined team in the selected person's record")
		}
		first, err = readPersonMembership(selected, teamID)
		if err != nil {
			t.Fatal(err)
		}
		if first.domain != w.op.domain || first.teamID != teamID || first.cert.CertificateID != w.certificateID ||
			first.cert.MemberDIDAW != person.StableID || first.cert.MemberDIDKey != person.DIDKey ||
			first.pin != teamPin || first.identityRegistry != person.RegistryURL {
			t.Fatal("first read lost the exact person, team, certificate or registry inputs")
		}
		header, err := awid.EncodeTeamCertificateHeader(first.cert)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := awid.DecodeTeamCertificateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		encodedFile, err := awid.EncodeTeamCertificateFile(decoded)
		if err != nil || !bytes.Equal(encodedFile, first.certBytes) {
			t.Fatalf("the original signed certificate did not survive header encoding: %v", err)
		}
		if _, err := readPersonMembership(selected, awid.BuildTeamID(person.Domain, first.team)); refusalCode(err) != noTeamMembership {
			t.Fatalf("using the identity issuer as team namespace: %v", err)
		}
		if _, err := loadHumanParent(w.op.domain, person.StableID); err == nil {
			t.Fatal("using the team namespace found the person's record")
		}
		if !maps.Equal(treeOf(t, personDir), personBefore) || !maps.Equal(treeOf(t, w.agent), agentBefore) {
			t.Fatal("candidate read changed the person or agent record")
		}
	})

	t.Run("switch yields zero installed candidates despite an active certificate", func(t *testing.T) {
		other := registeredPerson(t, ctx, w.op.stack, person.RegistryURL, person.Domain, w.person.NamespaceKey).Person
		added, err := executeTeamAddMember(ctx, resolvedHome(t, w.op.home), teamAddMemberRequest{
			Team: "crew", Namespace: w.op.domain, DID: other.DIDKey, DIDAW: other.StableID,
			Name: "other-person", Global: true, Registry: teamPin,
		}, resolver)
		if err != nil {
			t.Fatal(err)
		}
		otherInvitation := teamInvitation{RegistryURL: teamPin, TeamID: teamID, CertificateID: added.CertificateID}
		if err := checkMembershipActive(ctx, resolver, otherInvitation, w.op.domain, "crew"); err != nil {
			t.Fatalf("the other person's current registry membership: %v", err)
		}
		otherSelection := selection
		otherSelection.ID, otherSelection.Home = other.StableID, t.TempDir()
		if err := personlocal.Choose(otherSelection); err != nil {
			t.Fatal(err)
		}
		selected := loadSelectedCandidatePerson(t)
		if selected.record.StableID != other.StableID || selected.dir == personDir {
			t.Fatal("the read reused the first person's record after a switch")
		}
		if _, err := awconfig.LoadTeamStateFromIdentityHome(selected.dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the other person's local team state should be absent: %v", err)
		}
		if _, err := readPersonMembership(selected, teamID); refusalCode(err) != noTeamMembership {
			t.Fatalf("the first person's team crossed the switch: %v", err)
		}
		if err := personlocal.Choose(selection); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("registry revocation leaves a stale local candidate", func(t *testing.T) {
		revoked, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.op.home), teamRemoveMemberRequest{
			Team: "crew", Namespace: w.op.domain, CertificateID: w.certificateID, Registry: teamPin,
		}, resolver)
		if err != nil || revoked.Status != "revoked" {
			t.Fatalf("revoke the joined certificate: %+v, %v", revoked, err)
		}
		if err := checkMembershipActive(ctx, resolver, invitation, w.op.domain, "crew"); refusalCode(err) != "membership_not_active" {
			t.Fatalf("current registry membership should be inactive: %v", err)
		}
		stale, err := readPersonMembership(loadSelectedCandidatePerson(t), teamID)
		if err != nil || !stale.same(first) {
			t.Fatalf("the local candidate should still hold the original certificate and pins: %v", err)
		}
	})
}

func loadSelectedCandidatePerson(t *testing.T) *humanParent {
	t.Helper()
	selection, err := personlocal.Selected()
	if err != nil {
		t.Fatal(err)
	}
	person, err := loadHumanParent(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	return person
}
