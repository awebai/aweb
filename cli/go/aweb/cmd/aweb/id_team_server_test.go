package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// serviceOperator is a home that created its team with `aweb id team create`,
// so it holds the namespace controller and the team key, on a stack whose
// aweb API is served under the mount /api at localhost, as a hosted service
// mounts it.
type serviceOperator struct {
	createWorld
	teamID string
	origin string
	base   string
}

func newServiceOperator(t *testing.T, ctx context.Context) serviceOperator {
	t.Helper()
	world := newCreateWorld(t, ctx, "AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api")
	if _, err := world.teamCreate(t, ctx, "crew", world.stack.TXTResolver()); err != nil {
		t.Fatalf("team create: %v", err)
	}
	if !strings.HasSuffix(world.stack.ServerURL, "/api") {
		t.Fatalf("server %s is not served under /api", world.stack.ServerURL)
	}
	return serviceOperator{createWorld: world, teamID: awid.BuildTeamID(world.domain, "crew"), origin: strings.TrimSuffix(world.stack.ServerURL, "/api"), base: world.stack.ServerURL}
}

func (o serviceOperator) request(service string) teamServiceRequest {
	return teamServiceRequest{Name: "crew", Namespace: o.domain, Service: service, Resolver: o.stack.TXTResolver()}
}

// member admits a local seat to the team with the operator's team key and
// returns its standing home, pinned to the team's registry.
func (o serviceOperator) member(t *testing.T, ctx context.Context) string {
	t.Helper()
	teamKey, err := standinghome.LoadTeamKey(o.home, o.domain, "crew")
	if err != nil {
		t.Fatal(err)
	}
	registry := awid.NewAWIDRegistryClient(nil, o.stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(o.stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	world := &teamWorld{stack: o.stack, registry: registry, domain: o.domain, team: "crew", teamID: o.teamID, teamKey: teamKey}
	key := newKey(t)
	return memberHome(t, o.stack.RegistryURL, o.teamID, "seat", key, world.admit(t, ctx, "seat", key))
}

// The team's operator registers the team with its service and publishes the
// team server record naming the service's mounted base, both signed with the
// team key its home holds; show-server reports the record as connect verifies
// it, and a member then connects to that base.
func TestIDTeamServerBindsTheTeamToItsService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	home := resolvedHome(t, op.home)

	registered, err := executeTeamRegister(ctx, home, op.request(op.origin))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if registered.TeamID != op.teamID || registered.ServiceURL != op.origin {
		t.Fatalf("register %+v; want %s registered at the service's origin", registered, op.teamID)
	}
	published, err := executeTeamSetServer(ctx, home, op.request(op.base))
	if err != nil {
		t.Fatalf("set-server: %v", err)
	}
	shown, err := executeTeamShowServer(ctx, home, op.request(""))
	if err != nil {
		t.Fatalf("show-server: %v", err)
	}
	if published.ServerURL != op.base || shown.ServerURL != op.base || shown.Status != "verified" || shown.TeamDIDKey != published.TeamDIDKey {
		t.Fatalf("published %+v, shown %+v; want the verified record naming %s", published, shown, op.base)
	}
	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, op.member(t, ctx)), op.base, op.teamID, op.stack.TXTResolver()); err != nil {
		t.Fatalf("a member's connect to the published base: %v", err)
	}
}

// The service accepts a registration only for its own origin: a --service on
// another origin of the same server is refused by the service.
func TestIDTeamRegisterIsRefusedForAnotherOrigin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	other := strings.Replace(op.origin, "//localhost:", "//127.0.0.1:", 1)
	_, err := executeTeamRegister(ctx, resolvedHome(t, op.home), op.request(other))
	if err == nil || !strings.Contains(err.Error(), "service_url_mismatch") {
		t.Fatalf("register at another origin: %v; want the service's service_url_mismatch", err)
	}
}

// Only the team key the registry pins signs for the team: a home whose team
// key is not the current one is refused before anything is sent.
func TestIDTeamServerRefusesAKeyTheRegistryDoesNotPin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	current, err := standinghome.LoadTeamKey(op.home, op.domain, "crew")
	if err != nil {
		t.Fatal(err)
	}
	if err := standinghome.RemoveTeamKey(op.home, op.domain, "crew", current.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.CreateTeamKey(op.home, op.domain, "crew", newKey(t)); err != nil {
		t.Fatal(err)
	}
	home := resolvedHome(t, op.home)
	for name, run := range map[string]func() error{
		"register":   func() error { _, err := executeTeamRegister(ctx, home, op.request(op.origin)); return err },
		"set-server": func() error { _, err := executeTeamSetServer(ctx, home, op.request(op.base)); return err },
	} {
		if err := run(); err == nil || !strings.Contains(err.Error(), "is not the team key the registry pins") {
			t.Fatalf("%s with another team key: %v", name, err)
		}
	}
	if _, err := executeTeamShowServer(ctx, home, op.request("")); err == nil || !strings.Contains(err.Error(), "no team server record") {
		t.Fatalf("show-server after the refused publish: %v; want no record", err)
	}
}

// Without the team key the home refuses team_key_missing and sends nothing.
func TestIDTeamServerNeedsTheHomesTeamKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	current, err := standinghome.LoadTeamKey(op.home, op.domain, "crew")
	if err != nil {
		t.Fatal(err)
	}
	if err := standinghome.RemoveTeamKey(op.home, op.domain, "crew", current.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	home := resolvedHome(t, op.home)
	for name, run := range map[string]func() error{
		"register":   func() error { _, err := executeTeamRegister(ctx, home, op.request(op.origin)); return err },
		"set-server": func() error { _, err := executeTeamSetServer(ctx, home, op.request(op.base)); return err },
	} {
		var refused *refusal
		if err := run(); err == nil || !errors.As(err, &refused) || refused.code != "team_key_missing" {
			t.Fatalf("%s without the team key: %v; want team_key_missing", name, err)
		}
	}
}

// A record naming another base than the member connects to is not that
// service's: connect refuses it.
func TestIDTeamSetServerNamesTheBaseConnectRequires(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	home := resolvedHome(t, op.home)
	if _, err := executeTeamRegister(ctx, home, op.request(op.origin)); err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamSetServer(ctx, home, op.request(op.origin)); err != nil {
		t.Fatalf("set-server at the origin: %v", err)
	}
	_, err := executeWorkspaceConnect(ctx, resolvedHome(t, op.member(t, ctx)), op.base, op.teamID, op.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "is not the server") {
		t.Fatalf("connect to a base the record does not name: %v", err)
	}
}

// A member's key in the team-key file reads the private team, as members
// may, but it is not the key the registry pins: refused before anything is
// sent.
func TestIDTeamServerRefusesAMembersKeyAsTheTeamKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	current, err := standinghome.LoadTeamKey(op.home, op.domain, "crew")
	if err != nil {
		t.Fatal(err)
	}
	registry := awid.NewAWIDRegistryClient(nil, op.stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(op.stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	world := &teamWorld{stack: op.stack, registry: registry, domain: op.domain, team: "crew", teamID: op.teamID, teamKey: current}
	member := newKey(t)
	world.admit(t, ctx, "seat", member)
	if err := standinghome.RemoveTeamKey(op.home, op.domain, "crew", current.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.CreateTeamKey(op.home, op.domain, "crew", member); err != nil {
		t.Fatal(err)
	}
	home := resolvedHome(t, op.home)
	for name, run := range map[string]func() error{
		"register":   func() error { _, err := executeTeamRegister(ctx, home, op.request(op.origin)); return err },
		"set-server": func() error { _, err := executeTeamSetServer(ctx, home, op.request(op.base)); return err },
	} {
		if err := run(); err == nil || !strings.Contains(err.Error(), "is not the team key the registry pins") {
			t.Fatalf("%s with a member's key: %v", name, err)
		}
	}
}
