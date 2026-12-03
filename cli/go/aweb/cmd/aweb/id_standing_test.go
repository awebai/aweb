package main

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
)

// crossIssuerWorld is the real two-registry stack: identities in idDomain at
// the first registry, and teamDomain served by a second real registry with its
// own database, signer and feed (scripts/test-egress/aweb_fixture.py,
// AW_COMMAND_TEAM_REGISTRY_DOMAIN).
type crossIssuerWorld struct {
	stack            realStack
	idDomain         string
	idNamespaceKey   ed25519.PrivateKey
	teamDomain       string
	teamNamespaceKey ed25519.PrivateKey
	receipts         string
	identityRegistry *awid.RegistryClient
}

func newCrossIssuerWorld(t *testing.T, ctx context.Context, env ...string) *crossIssuerWorld {
	t.Helper()
	idDomain, teamDomain := freshDomain(t), freshDomain(t)
	idNamespaceKey, teamNamespaceKey := newKey(t), newKey(t)
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	settings := append([]string{
		"AW_COMMAND_STANDING=true",
		"AW_COMMAND_HTTP_RECEIPTS=" + receipts,
		"AW_COMMAND_TEAM_REGISTRY_DOMAIN=" + teamDomain,
		"AW_COMMAND_TEAM_REGISTRY_CONTROLLER=" + didOf(teamNamespaceKey),
	}, env...)
	stack := startRealStack(t, ctx, idDomain, didOf(idNamespaceKey), "", settings...)
	if stack.TeamRegistryURL == "" || awid.SameRegistryOrigin(stack.TeamRegistryURL, stack.RegistryURL) {
		t.Fatalf("the fixture serves no second team registry: %+v", stack)
	}
	registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterNamespaceAt(ctx, stack.RegistryURL, idDomain, didOf(idNamespaceKey), idNamespaceKey); err != nil {
		t.Fatalf("register the identity namespace: %v", err)
	}
	return &crossIssuerWorld{
		stack: stack, idDomain: idDomain, idNamespaceKey: idNamespaceKey,
		teamDomain: teamDomain, teamNamespaceKey: teamNamespaceKey,
		receipts: receipts, identityRegistry: registry,
	}
}

// registeredMember is a did:aw whose own ID certificate, issued by the
// identity namespace's root, is registered at the identity registry: the
// member is its own nearest registered identity. It returns the identity
// record and installed chain its home would hold.
func (w *crossIssuerWorld) registeredMember(t *testing.T, ctx context.Context, key ed25519.PrivateKey) (*awconfig.WorktreeIdentity, map[string]any) {
	t.Helper()
	didKey := didOf(key)
	didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	if _, err := w.identityRegistry.RegisterIdentity(ctx, w.stack.RegistryURL, didKey, didAW, key); err != nil {
		t.Fatalf("member genesis: %v", err)
	}
	evidence := idexchange.StatusAt(w.identityRegistry, w.stack.TXTResolver(), w.stack.RegistryURL).IDChainEvidence(ctx, nil, awid.IDChainSubject{ID: didAW, DIDKey: didKey}, w.idDomain)
	bundle, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "root-issuance")}, awid.IDChild{
		ID: didAW, Domain: w.idDomain, Parent: map[string]any{"kind": "namespace", "id": w.idDomain}, Kind: "agent",
	}, nil, evidence, awid.KeySigner(w.idNamespaceKey), time.Now())
	if err != nil {
		t.Fatalf("the root issues the member: %v", err)
	}
	if _, err := w.identityRegistry.RegisterIDCertificateAt(ctx, w.stack.RegistryURL, bundle, awid.KeySigner(key), nil, nil); err != nil {
		t.Fatalf("register the member's ID certificate: %v", err)
	}
	return &awconfig.WorktreeIdentity{DID: didKey, StableID: didAW, RegistryURL: w.stack.RegistryURL}, bundle
}

// fullReads counts the holder-authenticated mapping reads at the identity
// registry, the one place the ID statement is issued.
func (w *crossIssuerWorld) fullReads(t *testing.T, didAW string) int {
	t.Helper()
	count := 0
	for _, r := range readStandingReceipts(t, w.receipts) {
		if r.Service == "registry" && r.Method == http.MethodGet && r.Path == "/v1/did/"+didAW+"/full" {
			count++
		}
	}
	return count
}

// The holder acquires its ID statement from its identity's own registry,
// bound to the digest of its installed ID certificate and its own key, and
// reuses it: one /full read serves both uses.
func TestIDStatementSourceAcquiresFromTheIdentityRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx)
	key := newKey(t)
	identity, chain := world.registeredMember(t, ctx, key)
	source := newIDStatementSource(identity, chain, key, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil))
	setup := world.fullReads(t, identity.StableID)

	first, required, err := source.Statement(ctx, world.stack.TeamRegistryURL)
	if err != nil || !required {
		t.Fatalf("cross-issuer statement: required=%v err=%v", required, err)
	}
	digest, err := awid.IDCertificateSHA256(chain["certificates"].([]any)[0].(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	registryKey, err := world.identityRegistry.RegistrySigningKey(ctx, world.stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := awid.VerifyMemberStanding(first, world.stack.RegistryURL, registryKey, digest, identity.DID, time.Now()); err != nil {
		t.Fatalf("the acquired statement does not bind the member's ID certificate and key: %v", err)
	}
	second, required, err := source.Statement(ctx, world.stack.TeamRegistryURL)
	if err != nil || !required || string(second) != string(first) {
		t.Fatalf("reuse: required=%v err=%v same=%v", required, err, string(second) == string(first))
	}
	if reads := world.fullReads(t, identity.StableID) - setup; reads != 1 {
		t.Fatalf("%d /full reads for two uses; want one", reads)
	}

	// After a refusal the next use acquires again.
	source.Renew()
	if _, _, err := source.Statement(ctx, world.stack.TeamRegistryURL); err != nil {
		t.Fatalf("renewed statement: %v", err)
	}
	if reads := world.fullReads(t, identity.StableID) - setup; reads != 2 {
		t.Fatalf("%d /full reads after a renewal; want two", reads)
	}
}

// When the team's registry is the identity's own, the team statement covers
// admission: the source supplies nothing and reads nothing.
func TestIDStatementSourceIsSilentForTheSameIssuer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx)
	key := newKey(t)
	identity, chain := world.registeredMember(t, ctx, key)
	source := newIDStatementSource(identity, chain, key, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil))
	setup := world.fullReads(t, identity.StableID)

	raw, required, err := source.Statement(ctx, world.stack.RegistryURL)
	if err != nil || required || raw != nil {
		t.Fatalf("same issuer: raw=%s required=%v err=%v", raw, required, err)
	}
	if reads := world.fullReads(t, identity.StableID) - setup; reads != 0 {
		t.Fatalf("%d /full reads for a same-issuer member", reads)
	}
}

// A local seat's nearest registered identity is its machine, whose key the
// seat does not hold: the seat cannot authenticate the machine's /full read,
// so the source refuses, before any request, rather than present the team
// statement alone.
func TestIDStatementSourceRefusesASeatUnderARegisteredParent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx)
	machineKey := newKey(t)
	_, machineChain := world.registeredMember(t, ctx, machineKey)
	seatKey := newKey(t)
	seat := &awconfig.WorktreeIdentity{DID: didOf(seatKey), RegistryURL: world.stack.RegistryURL}
	source := newIDStatementSource(seat, machineChain, seatKey, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil))
	machine := awid.ComputeStableID(machineKey.Public().(ed25519.PublicKey))
	setup := world.fullReads(t, machine)

	_, _, err := source.Statement(ctx, world.stack.TeamRegistryURL)
	if err == nil || !strings.Contains(err.Error(), "held by another identity") {
		t.Fatalf("want the registered-parent refusal, got %v", err)
	}
	if reads := world.fullReads(t, machine) - setup; reads != 0 {
		t.Fatalf("%d /full reads for a seat that holds no registered key", reads)
	}
}

// A statement for another ID certificate than the installed one is refused:
// the installed chain names a certificate the registry no longer attests.
func TestIDStatementSourceRefusesAStatementForAnotherCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx)
	key := newKey(t)
	identity, chain := world.registeredMember(t, ctx, key)
	// The same identity, re-issued by the root but never registered: its
	// digest is not the registered certificate's.
	evidence := idexchange.StatusAt(world.identityRegistry, world.stack.TXTResolver(), world.stack.RegistryURL).IDChainEvidence(ctx, chain, awid.IDChainSubject{ID: identity.StableID, DIDKey: identity.DID}, world.idDomain)
	stale, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "reissue")}, awid.IDChild{
		ID: identity.StableID, Domain: world.idDomain, Parent: map[string]any{"kind": "namespace", "id": world.idDomain}, Kind: "agent",
	}, nil, evidence, awid.KeySigner(world.idNamespaceKey), time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	source := newIDStatementSource(identity, stale, key, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil))

	_, _, err = source.Statement(ctx, world.stack.TeamRegistryURL)
	if err == nil || !strings.Contains(err.Error(), "does not bind") {
		t.Fatalf("want a binding refusal, got %v", err)
	}
}
