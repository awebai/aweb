package main

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// controllerHome is a standing home that is no member of world's team but
// holds its team key, in aw's format at team-keys/<domain>/<team>.key.
func (w *teamWorld) controllerHome(t *testing.T) string {
	t.Helper()
	home := memberHome(t, w.stack.RegistryURL, w.teamID, "", newKey(t), nil)
	keyPath := filepath.Join(home, "team-keys", w.domain, w.team+".key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(keyPath, w.teamKey); err != nil {
		t.Fatal(err)
	}
	return home
}

// addressed registers key's stable identity and the address name in world's
// namespace, returning the address and the did:aw.
func (w *teamWorld) addressed(t *testing.T, ctx context.Context, name string, key ed25519.PrivateKey) (string, string) {
	t.Helper()
	didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	if _, err := w.registry.RegisterIdentity(ctx, w.stack.RegistryURL, didOf(key), didAW, key); err != nil {
		t.Fatalf("register %s's identity: %v", name, err)
	}
	if _, err := w.registry.RegisterAddressAt(ctx, w.stack.RegistryURL, w.domain, name, didAW, didOf(key), w.namespaceKey); err != nil {
		t.Fatalf("register %s's address: %v", name, err)
	}
	return w.domain + "/" + name, didAW
}

// members reads world's roster as its controller.
func (w *teamWorld) members(t *testing.T, ctx context.Context, controller string) teamMembersOutput {
	t.Helper()
	out, err := executeTeamMembers(ctx, resolvedHome(t, controller), w.teamID, w.stack.RegistryURL, false, w.stack.TXTResolver())
	if err != nil {
		t.Fatalf("members: %v", err)
	}
	return out
}

// The home holding the team key signs a local seat's certificate for its
// did:key and registers it: the registry then lists the seat, and the answer
// says how the seat fetches it.
func TestIDTeamAddMemberAdmitsASeatByItsKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	controller := world.controllerHome(t)
	seat := newKey(t)

	out, err := executeTeamAddMember(ctx, resolvedHome(t, controller), teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, DID: didOf(seat), Name: "seat", Registry: world.stack.RegistryURL,
	}, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add-member: %v", err)
	}
	if out.Status != "added" || out.TeamID != world.teamID || out.Member != didOf(seat) || out.CertificateID == "" {
		t.Fatalf("add-member %+v", out)
	}
	if want := "aweb id team fetch-cert --namespace " + world.domain + " --team crew --cert-id " + out.CertificateID; out.FetchCommand != want {
		t.Fatalf("fetch command %q, want %q", out.FetchCommand, want)
	}
	roster := world.members(t, ctx, controller)
	if len(roster.Members) != 1 || roster.Members[0].Alias != "seat" || roster.Members[0].MemberDIDKey != didOf(seat) ||
		roster.Members[0].IdentityScope != awid.IdentityModeLocal || roster.Members[0].CertificateID != out.CertificateID {
		t.Fatalf("roster %+v, want the local seat", roster.Members)
	}
}

// --member takes the member's key and stable identity from its registered
// address, and the certificate is global.
func TestIDTeamAddMemberAdmitsAnAddressedMember(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	controller := world.controllerHome(t)
	key := newKey(t)
	address, didAW := world.addressed(t, ctx, "alice", key)

	out, err := executeTeamAddMember(ctx, resolvedHome(t, controller), teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, Member: address, Registry: world.stack.RegistryURL,
	}, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add-member --member: %v", err)
	}
	if out.MemberAddress != address || out.Member != address {
		t.Fatalf("add-member %+v", out)
	}
	roster := world.members(t, ctx, controller)
	if len(roster.Members) != 1 || roster.Members[0].MemberAddress != address || roster.Members[0].MemberDIDAW != didAW ||
		roster.Members[0].MemberDIDKey != didOf(key) || roster.Members[0].IdentityScope != awid.IdentityModeGlobal || roster.Members[0].Alias != "alice" {
		t.Fatalf("roster %+v, want alice, global", roster.Members)
	}
}

// An address given with --did must be that member's: one registered to
// another identity is refused, and nothing is registered.
func TestIDTeamAddMemberRefusesAnotherMembersAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	controller := world.controllerHome(t)
	address, _ := world.addressed(t, ctx, "alice", newKey(t))
	other := newKey(t)

	_, err := executeTeamAddMember(ctx, resolvedHome(t, controller), teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, DID: didOf(other), Name: "alice", Global: true,
		DIDAW: awid.ComputeStableID(other.Public().(ed25519.PublicKey)), Address: address, Registry: world.stack.RegistryURL,
	}, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "belongs to") {
		t.Fatalf("add-member with another's address: %v, want it refused", err)
	}
	if roster := world.members(t, ctx, controller); len(roster.Members) != 0 {
		t.Fatalf("a refused add-member registered %+v", roster.Members)
	}
}

// Only the holder of the team key adds members: a home without it is refused
// before anything is signed.
func TestIDTeamAddMemberNeedsTheTeamKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	controller := world.controllerHome(t)
	stranger := memberHome(t, world.stack.RegistryURL, world.teamID, "", newKey(t), nil)

	_, err := executeTeamAddMember(ctx, resolvedHome(t, stranger), teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, DID: didOf(newKey(t)), Name: "seat", Registry: world.stack.RegistryURL,
	}, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "team controller key") {
		t.Fatalf("add-member without the team key: %v, want it refused", err)
	}
	if roster := world.members(t, ctx, controller); len(roster.Members) != 0 {
		t.Fatalf("a refused add-member registered %+v", roster.Members)
	}
}

// aw's usage rules, checked before any read: one of --member and --did, and
// --did names the member.
func TestIDTeamAddMemberChecksItsUsage(t *testing.T) {
	home := memberHome(t, "https://registry.example", "crew:example.com", "", newKey(t), nil)
	for _, c := range []struct {
		request teamAddMemberRequest
		want    string
	}{
		{teamAddMemberRequest{Namespace: "example.com", DID: "did:key:z", Name: "a"}, "--team is required"},
		{teamAddMemberRequest{Team: "crew", DID: "did:key:z", Name: "a"}, "--namespace is required"},
		{teamAddMemberRequest{Team: "crew", Namespace: "example.com"}, "one of --member or --did"},
		{teamAddMemberRequest{Team: "crew", Namespace: "example.com", Member: "example.com/a", DID: "did:key:z"}, "mutually exclusive"},
		{teamAddMemberRequest{Team: "crew", Namespace: "example.com", DID: "did:key:z"}, "--name is required"},
		{teamAddMemberRequest{Team: "crew", Namespace: "example.com", DID: "did:key:z", Name: "a", Address: "example.com/a", DIDAW: "did:aw:z"}, "--address requires --global"},
		{teamAddMemberRequest{Team: "crew", Namespace: "example.com", DID: "did:key:z", Name: "a", Address: "example.com/a", Global: true}, "--did-aw is required"},
	} {
		_, err := executeTeamAddMember(context.Background(), resolvedHome(t, home), c.request, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want %q", c.request, err, c.want)
		}
	}
}
