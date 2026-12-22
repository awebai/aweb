package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// namespaceOnStack registers a fresh namespace on a real stack and returns
// the stack, the domain and its controller key.
func namespaceOnStack(t *testing.T, ctx context.Context) (realStack, *awid.RegistryClient, string, ed25519.PrivateKey) {
	t.Helper()
	domain := freshDomain(t)
	namespaceKey := newKey(t)
	stack := startRealStack(t, ctx, domain, didOf(namespaceKey), "")
	registry := awid.NewAWIDRegistryClient(nil, stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterNamespaceAt(ctx, stack.RegistryURL, domain, didOf(namespaceKey), namespaceKey); err != nil {
		t.Fatalf("register the namespace: %v", err)
	}
	return stack, registry, domain, namespaceKey
}

// The standing registry binds the initial team key in the namespace
// controller's signed create_team act (546950d831). The frozen aw's client,
// which does not sign that key, is refused; the standing client is accepted,
// and the registry holds the key it signed.
func TestStandingRegistryCreatesATeamWhoseKeyTheControllerSigned(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack, registry, domain, namespaceKey := namespaceOnStack(t, ctx)
	teamKey := newKey(t)

	if _, err := registry.CreateTeam(ctx, stack.RegistryURL, domain, "frozen", "Frozen", didOf(teamKey), namespaceKey); err == nil {
		t.Fatal("this registry accepted a create_team act that does not sign the team key")
	}

	created, err := standingregistry.CreateTeam(ctx, stack.TXTResolver(), stack.RegistryURL, domain, "crew", "Crew", didOf(teamKey), namespaceKey)
	if err != nil {
		t.Fatalf("create the team: %v", err)
	}
	if created.TeamID != awid.BuildTeamID(domain, "crew") || created.TeamDIDKey != didOf(teamKey) {
		t.Fatalf("created %+v, want crew with the signed team key", created)
	}
	read, err := registry.GetTeam(ctx, stack.RegistryURL, domain, "crew", teamKey)
	if err != nil {
		t.Fatalf("read the team back: %v", err)
	}
	if read.TeamDIDKey != didOf(teamKey) || read.Visibility != "private" {
		t.Fatalf("registry holds %+v, want the signed team key, private", read)
	}
}

// A create signed by a key that is not the domain's controller is refused,
// and no team is made.
func TestStandingRegistryCreateIsRefusedForAnotherController(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack, registry, domain, _ := namespaceOnStack(t, ctx)
	teamKey := newKey(t)

	_, err := standingregistry.CreateTeam(ctx, stack.TXTResolver(), stack.RegistryURL, domain, "crew", "Crew", didOf(teamKey), newKey(t))
	if err == nil {
		t.Fatal("a create signed by another key was accepted")
	}
	var refused *awid.RegistryError
	if !errors.As(err, &refused) || refused.StatusCode < 400 {
		t.Fatalf("refusal %v is not a registry answer", err)
	}
	if _, err := registry.GetTeam(ctx, stack.RegistryURL, domain, "crew", teamKey); err == nil {
		t.Fatal("the refused create made a team")
	}
}

// The create is sent only to a registry the domain's _awid record allows:
// the frozen registry, and a registry the record does not name, are refused
// before anything is signed or sent.
func TestStandingRegistryCreateRefusesAnUncheckedRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	domain := freshDomain(t)
	namespaceKey := newKey(t)
	stack := startRealStack(t, ctx, domain, didOf(namespaceKey), "https://registry.elsewhere.example")
	registry := awid.NewAWIDRegistryClient(nil, stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	teamKey := newKey(t)

	if _, err := standingregistry.CreateTeam(ctx, stack.TXTResolver(), registrysel.FrozenOrigin, domain, "crew", "Crew", didOf(teamKey), namespaceKey); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("frozen registry: %v, want a refusal naming it", err)
	}
	_, err := standingregistry.CreateTeam(ctx, stack.TXTResolver(), stack.RegistryURL, domain, "crew", "Crew", didOf(teamKey), namespaceKey)
	if err == nil || !strings.Contains(err.Error(), "registry.elsewhere.example") {
		t.Fatalf("a registry the _awid record does not name: %v, want a refusal naming the record's registry", err)
	}
	var answered *awid.RegistryError
	if errors.As(err, &answered) {
		t.Fatalf("the refusal came from the registry (%v): the request was sent", err)
	}
}
