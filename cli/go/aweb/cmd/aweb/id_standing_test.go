package main

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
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
	// As newTeamWorld: the fixture CA for helpers on the default client.
	t.Setenv("SSL_CERT_FILE", stack.RegistryCAFile)
	t.Setenv("GODEBUG", strings.Trim(os.Getenv("GODEBUG")+",x509sslcertoverrideplatform=1", ","))
	previous := http.DefaultClient
	http.DefaultClient = stack.RegistryHTTPClient(t)
	t.Cleanup(func() { http.DefaultClient = previous })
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

// crossIssuerMember is a registered member admitted to a team whose domain the
// second registry serves: its identity and team select different registries.
type crossIssuerMember struct {
	key      ed25519.PrivateKey
	identity *awconfig.WorktreeIdentity
	chain    map[string]any
	cert     *awid.TeamCertificate
}

func (w *crossIssuerWorld) admitToTeamRegistry(t *testing.T, ctx context.Context, alias string) crossIssuerMember {
	t.Helper()
	teams := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), w.stack.TXTResolver())
	if err := teams.Resolver.TrustRegistryOrigin(w.stack.TeamRegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := teams.RegisterNamespaceAt(ctx, w.stack.TeamRegistryURL, w.teamDomain, didOf(w.teamNamespaceKey), w.teamNamespaceKey); err != nil {
		t.Fatalf("register the team namespace at the team registry: %v", err)
	}
	teamKey := newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, w.stack.TXTResolver(), w.stack.TeamRegistryURL, w.teamDomain, "crew", "Crew", didOf(teamKey), w.teamNamespaceKey); err != nil {
		t.Fatalf("create the team at the team registry: %v", err)
	}
	// The server sends its service token only to its own registry, so it can
	// read this team at the second registry only when the team is public.
	if _, err := teams.SetTeamVisibility(ctx, w.stack.TeamRegistryURL, w.teamDomain, "crew", "public", teamKey); err != nil {
		t.Fatalf("make the team public: %v", err)
	}
	key := newKey(t)
	identity, chain := w.registeredMember(t, ctx, key)
	// The team registry accepts a member address only from its own address
	// table, so the certificate names the member's did:aw and no address.
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
		Team: awid.BuildTeamID(w.teamDomain, "crew"), MemberDIDKey: identity.DID, MemberDIDAW: identity.StableID,
		Alias: alias, IdentityScope: awid.IdentityModeGlobal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := teams.RegisterCertificate(ctx, w.stack.TeamRegistryURL, w.teamDomain, "crew", cert, teamKey); err != nil {
		t.Fatalf("register %s's certificate at the team registry: %v", alias, err)
	}
	return crossIssuerMember{key: key, identity: identity, chain: chain, cert: cert}
}

// ordinaryClient is the aweb team client's request path, its source composed
// as signedTeamClient composes it: the team statement, verified from the
// team registry, then the holder's ID statement.
func (w *crossIssuerWorld) ordinaryClient(t *testing.T, ctx context.Context, member crossIssuerMember, identity awid.IDStatementSource) *awid.Client {
	t.Helper()
	teams := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), nil)
	if err := teams.Resolver.TrustRegistryOrigin(w.stack.TeamRegistryURL); err != nil {
		t.Fatal(err)
	}
	_, statement, err := teams.FetchTeamCertificateStanding(ctx, w.stack.TeamRegistryURL, w.teamDomain, "crew", member.cert.CertificateID, member.key)
	if err != nil {
		t.Fatalf("fetch the team statement: %v", err)
	}
	registryKey, err := teams.RegistrySigningKey(ctx, w.stack.TeamRegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	client, err := awid.NewWithCertificate(w.stack.ServerURL, member.key, member.cert)
	if err != nil {
		t.Fatal(err)
	}
	client.SetMemberStandingSource(&teamStandingSource{
		signed:   standinghome.SignedService{Service: standinghome.Service{Registry: w.stack.TeamRegistryURL}, Certificate: member.cert, SigningKey: member.key},
		cached:   &awid.CachedMemberStanding{Statement: string(statement), RegistryKey: registryKey},
		identity: identity,
		registry: teams,
	})
	return client
}

// serverReceipts are the server's recorded outcomes for method and path.
func (w *crossIssuerWorld) serverReceipts(t *testing.T, method, path string) []standingReceipt {
	t.Helper()
	var out []standingReceipt
	for _, r := range readStandingReceipts(t, w.receipts) {
		if r.Service == "server" && r.Method == method && r.Path == path {
			out = append(out, r)
		}
	}
	return out
}

// Cross-issuer connect carries [ID statement] only as the source of the handle
// it records (docs/team-auth-envelope-v2.md, "Ordinary member standing"). A
// connect without it records no handle, so the member's ordinary [team, ID]
// request is refused; after a connect that carries it, the same request is
// admitted.
func TestCrossIssuerConnectRecordsTheIDHandle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx, "AWEB_MEMBER_STANDING=true")
	member := world.admitToTeamRegistry(t, ctx, "seat")
	source := newIDStatementSource(member.identity, member.chain, member.key, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil))
	body := connectRequest{Hostname: "test-host", WorkspacePath: t.TempDir()}

	if _, err := postConnect(ctx, world.stack.ServerURL, member.key, member.cert, body, nil, world.stack.TeamRegistryURL); err != nil {
		t.Fatalf("connect without the ID statement: %v", err)
	}
	if err := world.ordinaryClient(t, ctx, member, source).Do(ctx, http.MethodGet, "/v1/workspaces/team", nil, nil); err == nil {
		t.Fatal("an ordinary request was admitted with no handle recorded at connect")
	}
	for _, r := range world.serverReceipts(t, http.MethodGet, "/v1/workspaces/team") {
		if r.Status == http.StatusOK {
			t.Fatalf("admitted without a recorded handle: %+v", r)
		}
	}

	if _, err := postConnect(ctx, world.stack.ServerURL, member.key, member.cert, body, source, world.stack.TeamRegistryURL); err != nil {
		t.Fatalf("connect with the ID statement: %v", err)
	}
	connects := world.serverReceipts(t, http.MethodPost, "/v1/connect")
	if len(connects) != 2 || connects[0].Count != 0 || connects[1].Count != 1 || connects[1].Status != http.StatusOK {
		t.Fatalf("connect receipts %+v; want a statement-free connect, then one carrying exactly the ID statement", connects)
	}
	if err := world.ordinaryClient(t, ctx, member, source).Do(ctx, http.MethodGet, "/v1/workspaces/team", nil, nil); err != nil {
		t.Fatalf("ordinary request after the handle was recorded: %v", err)
	}
	reads := world.serverReceipts(t, http.MethodGet, "/v1/workspaces/team")
	if last := reads[len(reads)-1]; last.Status != http.StatusOK || last.Count != 2 {
		t.Fatalf("ordinary receipt %+v; want 200 carrying the team and ID statements", last)
	}
}
