package main

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// rootChainedSeat registers a namespace on the real stack and has its root
// sign a local agent directly: root -> agent, no_human. It returns the
// agent's standing home and did:key.
func rootChainedSeat(t *testing.T, ctx context.Context) (realStack, string, string) {
	stack, home, seat, _, _ := rootChainedSeatIn(t, ctx)
	return stack, home, seat
}

// rootChainedSeatIn is rootChainedSeat that also returns the seat's domain and
// the namespace controller its _awid record names.
func rootChainedSeatIn(t *testing.T, ctx context.Context) (realStack, string, string, string, string) {
	t.Helper()
	domain := freshDomain(t)
	namespaceKey := newKey(t)
	stack := startRealStack(t, ctx, domain, didOf(namespaceKey), "")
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
	writeIdentity(t, home, awconfig.WorktreeIdentity{DID: seat, RegistryURL: stack.RegistryURL})
	if err := awconfig.SaveInstalledIDChain(home, bundle); err != nil {
		t.Fatal(err)
	}
	return stack, home, seat, domain, didOf(namespaceKey)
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

// A registered machine: its did:aw genesis, the root's certificate and the
// registration of that exact leaf, all on the real registry. who checks its
// enrollment there and verifies the chain.
// registeredMachine is a machine identity registered on the real stack: its
// own did:aw genesis, the namespace root's certificate for it, and the
// registration of that exact leaf, in a standing home that holds its key.
type registeredMachine struct {
	Stack  realStack
	Domain string
	Home   string
	DIDKey string
	DIDAW  string
	Key    ed25519.PrivateKey
}

func newRegisteredMachine(t *testing.T, ctx context.Context) registeredMachine {
	t.Helper()
	domain := freshDomain(t)
	namespaceKey := newKey(t)
	stack := startRealStack(t, ctx, domain, didOf(namespaceKey), "")
	resolver := stack.TXTResolver()
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterNamespaceAt(ctx, stack.RegistryURL, domain, didOf(namespaceKey), namespaceKey); err != nil {
		t.Fatalf("register the namespace: %v", err)
	}
	return rootIssuedMachine(t, ctx, stack, domain, namespaceKey)
}

// rootIssuedMachine is a machine registered at stack and issued directly by
// domain's namespace key, with no human above it.
func rootIssuedMachine(t *testing.T, ctx context.Context, stack realStack, domain string, namespaceKey ed25519.PrivateKey) registeredMachine {
	t.Helper()
	resolver := stack.TXTResolver()
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	machineKey := newKey(t)
	didKey := didOf(machineKey)
	didAW := awid.ComputeStableID(machineKey.Public().(ed25519.PublicKey))
	if _, err := registry.RegisterIdentity(ctx, stack.RegistryURL, didKey, didAW, machineKey); err != nil {
		t.Fatalf("machine genesis: %v", err)
	}
	evidence := idexchange.StatusAt(registry, resolver, stack.RegistryURL).IDChainEvidence(ctx, nil, awid.IDChainSubject{ID: didAW, DIDKey: didKey}, domain)
	bundle, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "root-issuance")}, awid.IDChild{
		ID: didAW, Domain: domain, Parent: map[string]any{"kind": "namespace", "id": domain}, Kind: "agent",
	}, nil, evidence, awid.KeySigner(namespaceKey), time.Now())
	if err != nil {
		t.Fatalf("the root issues the machine: %v", err)
	}
	if _, err := registry.RegisterIDCertificateAt(ctx, stack.RegistryURL, bundle, awid.KeySigner(machineKey), nil, nil); err != nil {
		t.Fatalf("register the machine's leaf: %v", err)
	}
	home := filepath.Join(canonicalDir(t), "machine")
	if err := standinghome.WriteMarker(home); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKeyExclusive(filepath.Join(home, "signing.key"), machineKey); err != nil {
		t.Fatal(err)
	}
	writeIdentity(t, home, awconfig.WorktreeIdentity{DID: didKey, StableID: didAW, RegistryURL: stack.RegistryURL})
	if err := awconfig.SaveInstalledIDChain(home, bundle); err != nil {
		t.Fatal(err)
	}
	return registeredMachine{Stack: stack, Domain: domain, Home: home, DIDKey: didKey, DIDAW: didAW, Key: machineKey}
}

func TestWhoVerifiesARegisteredMachineOnTheRealRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	machine := newRegisteredMachine(t, ctx)
	domain, home, didAW, resolver := machine.Domain, machine.Home, machine.DIDAW, machine.Stack.TXTResolver()

	answer, err := executeWho(ctx, resolvedHome(t, home), "", resolver)
	if err != nil {
		t.Fatalf("who: %v", err)
	}
	if answer.ID != didAW || answer.Outcome != "no_human" || answer.IdentityValid == nil || !*answer.IdentityValid {
		t.Fatalf("who %+v, want the registered machine valid with no_human", answer)
	}
	if len(answer.Chain) != 1 || answer.Chain[0].ID != didAW {
		t.Fatalf("who chain %+v", answer.Chain)
	}

	// Without its local chain file, the registered machine is read from status
	// alone: the domain comes from its own enrollment at the pin, as in aw.
	if err := os.Remove(filepath.Join(home, standinghome.InstalledChainFile)); err != nil {
		t.Fatal(err)
	}
	statusOnly, err := executeWho(ctx, resolvedHome(t, home), "", resolver)
	if err != nil {
		t.Fatalf("who without the local chain: %v", err)
	}
	if statusOnly.ID != didAW || statusOnly.Domain != domain || statusOnly.Outcome != "no_human" || statusOnly.IdentityValid == nil || !*statusOnly.IdentityValid {
		t.Fatalf("who without the local chain %+v, want the registered machine valid with no_human in %s", statusOnly, domain)
	}
}

// frozenPinHome is a did:aw home with no chain pinned to the frozen registry.
func frozenPinHome(t *testing.T) standinghome.Home {
	t.Helper()
	key := newKey(t)
	root := filepath.Join(canonicalDir(t), "global")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	writeIdentity(t, root, awconfig.WorktreeIdentity{
		DID: didOf(key), StableID: awid.ComputeStableID(key.Public().(ed25519.PublicKey)), RegistryURL: registrysel.FrozenOrigin,
	})
	return resolvedHome(t, root)
}

// A frozen pin is refused before any request. A chained home whose domain's
// _awid record names the frozen registry, or another registry than the pin,
// is refused after DNS and before any registry request.
func TestWhoRefusesAFrozenOrForeignRegistryBeforeAnyRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if _, err := executeWho(ctx, frozenPinHome(t), "", &awid.NetTXTResolver{}); err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("a frozen pin: want a frozen refusal, got %v", err)
	}

	_, root, seat, domain, controller := rootChainedSeatIn(t, ctx)
	server, requests := countingServer(t)
	writeIdentity(t, root, awconfig.WorktreeIdentity{DID: seat, RegistryURL: server.URL})
	for _, tc := range []struct {
		name, dnsRegistry, want string
	}{
		{"frozen registry in DNS", registrysel.FrozenOrigin, "frozen"},
		{"another registry in DNS", "https://registry.other.test", "names the registry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The same domain, served by a zone that names tc.dnsRegistry.
			zone := startRealStack(t, ctx, domain, controller, tc.dnsRegistry)
			_, err := executeWho(ctx, resolvedHome(t, root), "", zone.TXTResolver())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want a refusal containing %q, got %v", tc.want, err)
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the pinned registry", got)
	}
}
