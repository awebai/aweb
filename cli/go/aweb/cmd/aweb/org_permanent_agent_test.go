package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgdefinition"
)

// A permanent agent is keyed in aweb-org.yaml by its name in the
// organisation's namespace (spec §7:382); its address resolves to the
// registered did:aw at the selected registry. A name with no address there is
// agent_unresolved, and a registry that cannot be read is
// registry_unavailable, never an unresolved agent.
func TestPermanentAgentResolvesItsAddressToItsDIDAW(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack, registry, domain, namespaceKey := namespaceOnStack(t, ctx)
	agentKey := newKey(t)
	didAW := awid.ComputeStableID(agentKey.Public().(ed25519.PublicKey))
	if _, err := registry.RegisterIdentity(ctx, stack.RegistryURL, didOf(agentKey), didAW, agentKey); err != nil {
		t.Fatalf("register the agent: %v", err)
	}
	if _, err := registry.RegisterAddressAt(ctx, stack.RegistryURL, domain, "librarian", didAW, didOf(agentKey), namespaceKey); err != nil {
		t.Fatalf("register the agent's address: %v", err)
	}

	agent, err := orgdefinition.ResolvePermanentAgent(ctx, registry, stack.RegistryURL, domain, "librarian")
	if err != nil {
		t.Fatalf("resolve the agent: %v", err)
	}
	if agent.DIDAW != didAW || agent.Address != domain+"/librarian" {
		t.Fatalf("resolved %+v, want %s/librarian as %s", agent, domain, didAW)
	}

	if _, err := orgdefinition.ResolvePermanentAgent(ctx, registry, stack.RegistryURL, domain, "nobody"); !errors.Is(err, orgdefinition.ErrAgentUnresolved) {
		t.Fatalf("an unregistered name: %v, want agent_unresolved", err)
	}
	if _, err := orgdefinition.ResolvePermanentAgent(ctx, registry, stack.RegistryURL, domain, "Not A Name"); !errors.Is(err, orgdefinition.ErrAgentUnresolved) {
		t.Fatalf("a name that is no address: %v, want agent_unresolved", err)
	}
	_, err = orgdefinition.ResolvePermanentAgent(ctx, awid.NewAWIDRegistryClient(nil, nil), "http://127.0.0.1:1", domain, "librarian")
	if !errors.Is(err, orgdefinition.ErrRegistryUnavailable) || errors.Is(err, orgdefinition.ErrAgentUnresolved) {
		t.Fatalf("an unreachable registry: %v, want registry_unavailable", err)
	}
}
