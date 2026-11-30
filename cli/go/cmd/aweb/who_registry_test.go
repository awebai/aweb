package main

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/idexchange"
	"github.com/awebai/aw/internal/standinghome"
)

// rootChainedSeat registers a namespace on the real stack and has its root
// sign a local agent directly: root -> agent, no_human. It returns the
// agent's standing home and did:key.
func rootChainedSeat(t *testing.T, ctx context.Context) (realStack, string, string) {
	t.Helper()
	domain := freshDomain(t)
	namespaceKey := newKey(t)
	stack := startRealStack(t, ctx, domain, didOf(namespaceKey))
	resolver := stack.TXTResolver()
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterNamespaceAt(ctx, stack.RegistryURL, domain, didOf(namespaceKey), namespaceKey); err != nil {
		t.Fatalf("register the namespace: %v", err)
	}

	seatKey := newKey(t)
	seat := didOf(seatKey)
	// A chainless did:key has no status of its own, so the root's current
	// namespace evidence is read for the seat key's stable did:aw form.
	stable := awid.ComputeStableID(seatKey.Public().(ed25519.PublicKey))
	evidence := idexchange.StatusAt(registry, resolver, stack.RegistryURL).IDChainEvidence(ctx, nil, awid.IDChainSubject{ID: stable, DIDKey: seat}, domain)
	issuance := awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "root-issuance")}
	bundle, err := awid.IssueIDChild(issuance, awid.IDChild{
		ID: seat, Domain: domain, Parent: map[string]any{"kind": "namespace", "id": domain}, Kind: "agent",
	}, nil, evidence, awid.KeySigner(namespaceKey), time.Now())
	if err != nil {
		t.Fatalf("the root issues the seat: %v", err)
	}

	home := filepath.Join(canonicalDir(t), "seat")
	if err := standinghome.WriteMarker(home); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveIdentity(home, standinghome.Identity{DIDKey: seat, Domain: domain, Registry: stack.RegistryURL}); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveInstalledIDChain(home, bundle); err != nil {
		t.Fatal(err)
	}
	return stack, home, seat
}

func resolvedHome(t *testing.T, root string) standinghome.Home {
	t.Helper()
	home, err := standinghome.Resolve(canonicalDir(t), &root)
	if err != nil {
		t.Fatal(err)
	}
	return home
}

// who verifies a root-chained seat on current status from its pinned
// registry and the domain's real DNS record, and shows the chain.
func TestWhoVerifiesAChainOnTheRealRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack, root, seat := rootChainedSeat(t, ctx)

	answer, err := executeWho(ctx, resolvedHome(t, root), "", stack.TXTResolver())
	if err != nil {
		t.Fatalf("who: %v", err)
	}
	if answer.Outcome != "no_human" || answer.IdentityValid == nil || !*answer.IdentityValid {
		t.Fatalf("who %+v, want a valid no_human chain", answer)
	}
	if answer.ID != seat || len(answer.Chain) != 1 || answer.Chain[0].ID != seat || answer.Chain[0].Kind != "agent" {
		t.Fatalf("who chain %+v, want the seat alone", answer)
	}
}

// --registry must name the home's pinned registry; any other origin is
// refused before a request.
func TestWhoRefusesARegistryOtherThanThePin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack, root, _ := rootChainedSeat(t, ctx)
	server, requests := countingServer(t)

	_, err := executeWho(ctx, resolvedHome(t, root), server.URL, stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "pinned registry") {
		t.Fatalf("want a pinned-registry refusal, got %v", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the other registry", got)
	}
}
