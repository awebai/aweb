package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// removeMember revokes certificateID in world's team from home.
func (w *teamWorld) removeMember(ctx context.Context, t *testing.T, home, certificateID, registry string) (teamRemoveMemberOutput, error) {
	t.Helper()
	return executeTeamRemoveMember(ctx, resolvedHome(t, home), teamRemoveMemberRequest{
		Team: w.team, Namespace: w.domain, CertificateID: certificateID, Registry: registry,
	}, w.stack.TXTResolver())
}

// wantStatuses requires the registry's own status for each certificate.
func (w *teamWorld) wantStatuses(t *testing.T, ctx context.Context, want map[string]string) {
	t.Helper()
	for id, status := range want {
		if got := certificateStatus(t, ctx, w, id); got != status {
			t.Fatalf("certificate %s is %s at the registry, want %s", id, got, status)
		}
	}
}

// The home holding the team key revokes one exact certificate: the registry
// then holds it revoked and leaves its neighbour active. Revoking it again
// reports already_revoked, the registry's own answer for that state.
func TestIDTeamRemoveMemberRevokesTheExactCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	controller := world.controllerHome(t)
	ada := world.admit(t, ctx, "ada", newKey(t))
	bob := world.admit(t, ctx, "bob", newKey(t))

	out, err := world.removeMember(ctx, t, controller, ada.CertificateID, world.stack.RegistryURL)
	if err != nil {
		t.Fatalf("remove-member: %v", err)
	}
	if !reflect.DeepEqual(out, teamRemoveMemberOutput{Status: "revoked", TeamID: world.teamID, CertificateID: ada.CertificateID}) {
		t.Fatalf("remove-member answered %+v", out)
	}
	world.wantStatuses(t, ctx, map[string]string{ada.CertificateID: "revoked", bob.CertificateID: "active"})

	again, err := world.removeMember(ctx, t, controller, ada.CertificateID, world.stack.RegistryURL)
	if err != nil {
		t.Fatalf("remove-member again: %v", err)
	}
	if again.Status != "already_revoked" || again.CertificateID != ada.CertificateID {
		t.Fatalf("remove-member again answered %+v", again)
	}
	world.wantStatuses(t, ctx, map[string]string{bob.CertificateID: "active"})
}

// A key that is not the team's current key is refused by the registry, and
// the certificate stays active.
func TestIDTeamRemoveMemberRefusesAnotherTeamsKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	ada := world.admit(t, ctx, "ada", newKey(t))
	other := memberHome(t, world.stack.RegistryURL, world.teamID, "", newKey(t), nil)
	keyPath := filepath.Join(other, "team-keys", world.domain, world.team+".key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(keyPath, newKey(t)); err != nil {
		t.Fatal(err)
	}

	_, err := world.removeMember(ctx, t, other, ada.CertificateID, world.stack.RegistryURL)
	if err == nil || !strings.Contains(err.Error(), "Only the team controller can perform this action") {
		t.Fatalf("remove-member with another key: %v, want the registry's refusal", err)
	}
	world.wantStatuses(t, ctx, map[string]string{ada.CertificateID: "active"})
}

// Only the holder of the team key removes members: a home without it is
// refused before any request.
func TestIDTeamRemoveMemberNeedsTheTeamKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	ada := world.admit(t, ctx, "ada", newKey(t))
	stranger := memberHome(t, world.stack.RegistryURL, world.teamID, "", newKey(t), nil)

	_, err := world.removeMember(ctx, t, stranger, ada.CertificateID, world.stack.RegistryURL)
	if err == nil || !strings.Contains(err.Error(), "team controller key") {
		t.Fatalf("remove-member without the team key: %v, want it refused", err)
	}
	world.wantStatuses(t, ctx, map[string]string{ada.CertificateID: "active"})
}

// The team's registry is the one the home records: a --registry naming
// another is refused, and so is a team state the home cannot read. Neither
// selects another registry, and the certificate stays active.
func TestIDTeamRemoveMemberKeepsTheTeamsPin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	controllerKey := newKey(t)
	ada := world.admit(t, ctx, "ada", newKey(t))
	controller := memberHome(t, world.stack.RegistryURL, world.teamID, "lead", controllerKey, world.admit(t, ctx, "lead", controllerKey))
	keyPath := filepath.Join(controller, "team-keys", world.domain, world.team+".key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(keyPath, world.teamKey); err != nil {
		t.Fatal(err)
	}

	_, err := world.removeMember(ctx, t, controller, ada.CertificateID, "https://registry.invalid.example")
	if err == nil || !strings.Contains(err.Error(), "is not the pinned registry") {
		t.Fatalf("remove-member with a crossed --registry: %v, want it refused", err)
	}
	if err := os.WriteFile(filepath.Join(controller, "teams.yaml"), []byte("memberships: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = world.removeMember(ctx, t, controller, ada.CertificateID, "")
	if err == nil || !strings.Contains(err.Error(), "load team state") {
		t.Fatalf("remove-member with unreadable team state: %v, want it refused", err)
	}
	world.wantStatuses(t, ctx, map[string]string{ada.CertificateID: "active"})
}

// A certificate the team does not hold is the registry's 404, an error and
// not a completed revocation.
func TestIDTeamRemoveMemberRefusesAnUnknownCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	controller := world.controllerHome(t)

	_, err := world.removeMember(ctx, t, controller, "00000000-0000-4000-8000-000000000000", world.stack.RegistryURL)
	if err == nil || !strings.Contains(err.Error(), "revoke certificate") {
		t.Fatalf("remove-member of an unknown certificate: %v, want an error", err)
	}
}

// aw's usage rules, and the hosted branch this standing client does not
// carry, are refused before any read.
func TestIDTeamRemoveMemberChecksItsUsage(t *testing.T) {
	home := memberHome(t, "https://registry.example", "crew:example.com", "", newKey(t), nil)
	for _, c := range []struct {
		request teamRemoveMemberRequest
		want    string
	}{
		{teamRemoveMemberRequest{Namespace: "example.com", CertificateID: "c"}, "--team is required"},
		{teamRemoveMemberRequest{Team: "crew", CertificateID: "c"}, "--namespace is required"},
		{teamRemoveMemberRequest{Team: "crew", Namespace: "example.com"}, "--cert-id is required"},
		{teamRemoveMemberRequest{Team: "crew", Namespace: "aweb.ai", CertificateID: "c"}, "hosted"},
	} {
		_, err := executeTeamRemoveMember(context.Background(), resolvedHome(t, home), c.request, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("remove-member %+v: %v, want %q", c.request, err, c.want)
		}
	}
}
