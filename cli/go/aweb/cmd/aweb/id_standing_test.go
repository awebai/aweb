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
	teamNamespaced   bool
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
	return w.registeredMemberAt(t, ctx, key, w.stack.RegistryURL, w.idDomain, w.idNamespaceKey)
}

// registeredMemberAt is registeredMember in domain at registry, under the
// domain's namespace key.
func (w *crossIssuerWorld) registeredMemberAt(t *testing.T, ctx context.Context, key ed25519.PrivateKey, registry, domain string, namespaceKey ed25519.PrivateKey) (*awconfig.WorktreeIdentity, map[string]any) {
	t.Helper()
	client := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), w.stack.TXTResolver())
	if err := client.Resolver.TrustRegistryOrigin(registry); err != nil {
		t.Fatal(err)
	}
	didKey := didOf(key)
	didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	if _, err := client.RegisterIdentity(ctx, registry, didKey, didAW, key); err != nil {
		t.Fatalf("member genesis: %v", err)
	}
	evidence := idexchange.StatusAt(client, w.stack.TXTResolver(), registry).IDChainEvidence(ctx, nil, awid.IDChainSubject{ID: didAW, DIDKey: didKey}, domain)
	bundle, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "root-issuance")}, awid.IDChild{
		ID: didAW, Domain: domain, Parent: map[string]any{"kind": "namespace", "id": domain}, Kind: "agent",
	}, nil, evidence, awid.KeySigner(namespaceKey), time.Now())
	if err != nil {
		t.Fatalf("the root issues the member: %v", err)
	}
	if _, err := client.RegisterIDCertificateAt(ctx, registry, bundle, awid.KeySigner(key), nil, nil); err != nil {
		t.Fatalf("register the member's ID certificate: %v", err)
	}
	return &awconfig.WorktreeIdentity{DID: didKey, StableID: didAW, RegistryURL: registry}, bundle
}

// teamNamespace registers the team domain at the team registry, once.
func (w *crossIssuerWorld) teamNamespace(t *testing.T, ctx context.Context) {
	t.Helper()
	if w.teamNamespaced {
		return
	}
	teams := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), w.stack.TXTResolver())
	if err := teams.Resolver.TrustRegistryOrigin(w.stack.TeamRegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := teams.RegisterNamespaceAt(ctx, w.stack.TeamRegistryURL, w.teamDomain, didOf(w.teamNamespaceKey), w.teamNamespaceKey); err != nil {
		t.Fatalf("register the team namespace at the team registry: %v", err)
	}
	w.teamNamespaced = true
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
	source := newIDStatementSource(identity, chain, key, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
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
	source := newIDStatementSource(identity, chain, key, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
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
	source := newIDStatementSource(seat, machineChain, seatKey, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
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
	stale := world.reissued(t, ctx, identity, chain)
	source := newIDStatementSource(identity, stale, key, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())

	_, _, err := source.Statement(ctx, world.stack.TeamRegistryURL)
	if err == nil || !strings.Contains(err.Error(), "does not bind") {
		t.Fatalf("want a binding refusal, got %v", err)
	}
}

// reissued is identity's ID certificate issued again by the root but never
// registered: its digest is not the registered certificate's.
func (w *crossIssuerWorld) reissued(t *testing.T, ctx context.Context, identity *awconfig.WorktreeIdentity, chain map[string]any) map[string]any {
	t.Helper()
	evidence := idexchange.StatusAt(w.identityRegistry, w.stack.TXTResolver(), w.stack.RegistryURL).IDChainEvidence(ctx, chain, awid.IDChainSubject{ID: identity.StableID, DIDKey: identity.DID}, w.idDomain)
	stale, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "reissue")}, awid.IDChild{
		ID: identity.StableID, Domain: w.idDomain, Parent: map[string]any{"kind": "namespace", "id": w.idDomain}, Kind: "agent",
	}, nil, evidence, awid.KeySigner(w.idNamespaceKey), time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return stale
}

// teamRegistryReads counts the holder-authenticated mapping reads at the
// team registry.
func (w *crossIssuerWorld) teamRegistryReads(t *testing.T, didAW string) int {
	t.Helper()
	count := 0
	for _, r := range readStandingReceipts(t, w.receipts) {
		if r.Service == "team_registry" && r.Method == http.MethodGet && r.Path == "/v1/did/"+didAW+"/full" {
			count++
		}
	}
	return count
}

// The identity's pin is used only as its domain's _awid record allows: an
// identity registered in the team domain, whose record names the team
// registry, is refused before any /full read when its home pins the other
// registry, and acquires from the pin the record names.
func TestIDStatementSourceRefusesAPinItsDomainDoesNotName(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx)
	world.teamNamespace(t, ctx)
	key := newKey(t)
	identity, chain := world.registeredMemberAt(t, ctx, key, world.stack.TeamRegistryURL, world.teamDomain, world.teamNamespaceKey)
	client := awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil)
	setup := world.fullReads(t, identity.StableID) + world.teamRegistryReads(t, identity.StableID)

	// The substituted pin is the first registry, and the team is served
	// by the second, so the pins differ and the statement is required.
	substituted := newIDStatementSource(identity, chain, key, world.stack.RegistryURL, client, world.stack.TXTResolver())
	_, required, err := substituted.Statement(ctx, world.stack.TeamRegistryURL)
	if err == nil || !required || !strings.Contains(err.Error(), "not this home's pinned registry") {
		t.Fatalf("a pin the identity's domain does not name: required=%v err=%v", required, err)
	}
	if reads := world.fullReads(t, identity.StableID) + world.teamRegistryReads(t, identity.StableID) - setup; reads != 0 {
		t.Fatalf("%d /full reads under a refused pin", reads)
	}

	// The pin the record names, with the team served by the first registry.
	pinned := newIDStatementSource(identity, chain, key, world.stack.TeamRegistryURL, client, world.stack.TXTResolver())
	if _, required, err := pinned.Statement(ctx, world.stack.RegistryURL); err != nil || !required {
		t.Fatalf("the pin the record names: required=%v err=%v", required, err)
	}
	if reads := world.teamRegistryReads(t, identity.StableID) - setup; reads != 1 {
		t.Fatalf("%d /full reads at the named registry; want one", reads)
	}
}

// crossIssuerMember is a registered member admitted to a team whose domain the
// second registry serves: its identity and team select different registries.
type crossIssuerMember struct {
	key      ed25519.PrivateKey
	identity *awconfig.WorktreeIdentity
	chain    map[string]any
	cert     *awid.TeamCertificate
	teamKey  ed25519.PrivateKey
}

func (w *crossIssuerWorld) admitToTeamRegistry(t *testing.T, ctx context.Context, alias string) crossIssuerMember {
	t.Helper()
	teams := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), w.stack.TXTResolver())
	if err := teams.Resolver.TrustRegistryOrigin(w.stack.TeamRegistryURL); err != nil {
		t.Fatal(err)
	}
	w.teamNamespace(t, ctx)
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
	return crossIssuerMember{key: key, identity: identity, chain: chain, cert: cert, teamKey: teamKey}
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
	source := newIDStatementSource(member.identity, member.chain, member.key, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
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

// servedTeam registers the cross-issuer team with the mounted service and
// publishes its server record at the team registry.
func (w *crossIssuerWorld) servedTeam(t *testing.T, ctx context.Context, member crossIssuerMember) string {
	t.Helper()
	teamID := awid.BuildTeamID(w.teamDomain, "crew")
	registerTeamService(t, w.stack.ServerURL, teamID, member.teamKey)
	teams := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), w.stack.TXTResolver())
	if err := teams.Resolver.TrustRegistryOrigin(w.stack.TeamRegistryURL); err != nil {
		t.Fatal(err)
	}
	record := awid.NewTeamServerRecord(teamID, didOf(member.teamKey), w.stack.ServerURL, time.Now())
	signature, err := awid.SignTeamServerRecord(member.teamKey, record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := teams.PublishTeamServerRecord(ctx, w.stack.TeamRegistryURL, w.teamDomain, "crew", record, signature); err != nil {
		t.Fatalf("publish the team server record at the team registry: %v", err)
	}
	return teamID
}

// recordedHome is the member's standing home as its records stand once
// admitted: identity.yaml names its did:aw at identity, the installed chain is
// its own registered ID certificate, and the team membership pins team. The
// files are written here: no supported first install yet records a team pin
// that differs from the identity's (standinghome.AdmissionRegistry), so this
// home is a precondition, not evidence of how one is produced.
func recordedHome(t *testing.T, member crossIssuerMember, teamID, identity, team string) standinghome.Home {
	t.Helper()
	root := memberHome(t, team, teamID, member.cert.Alias, member.key, member.cert)
	writeIdentity(t, root, awconfig.WorktreeIdentity{DID: member.identity.DID, StableID: member.identity.StableID, RegistryURL: identity})
	if err := awconfig.SaveInstalledIDChain(root, member.chain); err != nil {
		t.Fatal(err)
	}
	return resolvedHome(t, root)
}

// A member that is its own nearest registered identity, in a team another
// registry serves, connects with its ID statement alone, and its ordinary
// command client then carries [team, ID]: each statement read from its own
// pin, the team's from the membership's and the ID's from the identity's.
func TestCrossIssuerRecordedHomeConnectsAndCarriesBothStatements(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api")
	member := world.admitToTeamRegistry(t, ctx, "seat")
	teamID := world.servedTeam(t, ctx, member)
	previous := identityPinResolver
	identityPinResolver = world.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previous })
	home := recordedHome(t, member, teamID, world.stack.RegistryURL, world.stack.TeamRegistryURL)
	setup := world.fullReads(t, member.identity.StableID)

	if _, err := executeWorkspaceConnect(ctx, home, world.stack.ServerURL, teamID, world.stack.TXTResolver()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	connects := world.serverReceipts(t, http.MethodPost, "/api/v1/connect")
	if len(connects) != 1 || connects[0].Count != 1 || connects[0].Status != http.StatusOK {
		t.Fatalf("connect receipts %+v; want one admitted connect carrying the ID statement alone", connects)
	}

	c, service, err := newTeamClient(ctx, home, "")
	if err != nil {
		t.Fatalf("the ordinary client: %v", err)
	}
	if service.Registry != world.stack.TeamRegistryURL || service.IdentityRegistry != world.stack.RegistryURL {
		t.Fatalf("service %+v; want the team's pin and the identity's pin", service)
	}
	if _, err := c.Inbox(ctx, awid.InboxParams{Limit: 1}); err != nil {
		t.Fatalf("an ordinary request: %v", err)
	}
	reads := world.serverReceipts(t, http.MethodGet, "/api/v1/messages/inbox")
	if len(reads) != 1 || reads[0].Status != http.StatusOK || reads[0].Count != 2 {
		t.Fatalf("ordinary receipts %+v; want one admitted request carrying the team and ID statements", reads)
	}
	if got := world.fullReads(t, member.identity.StableID) - setup; got < 1 {
		t.Fatalf("%d /full reads at the identity registry", got)
	}
}

// The ID statement an ordinary client acquires is kept in the membership's
// record, so the next client, as the next command would, reuses it: one /full
// read serves both. What it reuses is checked again, and what it publishes is
// checked against the selection as it stands under the home's lock.
func TestCrossIssuerIDStatementIsReusedAcrossClients(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api")
	member := world.admitToTeamRegistry(t, ctx, "seat")
	teamID := world.servedTeam(t, ctx, member)
	previous := identityPinResolver
	identityPinResolver = world.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previous })
	home := recordedHome(t, member, teamID, world.stack.RegistryURL, world.stack.TeamRegistryURL)
	if _, err := executeWorkspaceConnect(ctx, home, world.stack.ServerURL, teamID, world.stack.TXTResolver()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	inbox := func(label string) {
		t.Helper()
		c, _, err := newTeamClient(ctx, home, "")
		if err != nil {
			t.Fatalf("%s: the ordinary client: %v", label, err)
		}
		if _, err := c.Inbox(ctx, awid.InboxParams{Limit: 1}); err != nil {
			t.Fatalf("%s: an ordinary request: %v", label, err)
		}
	}
	stored := func() *awid.CachedMemberStanding {
		t.Helper()
		state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
		if err != nil {
			t.Fatal(err)
		}
		return state.Membership(teamID).IdentityStanding
	}
	base := world.fullReads(t, member.identity.StableID)

	inbox("first client")
	inbox("second client")
	if reads := world.fullReads(t, member.identity.StableID) - base; reads != 1 {
		t.Fatalf("%d /full reads for two clients; want one", reads)
	}
	kept := stored()
	if kept == nil {
		t.Fatal("the membership keeps no ID statement")
	}
	digest, err := awid.IDCertificateSHA256(member.chain["certificates"].([]any)[0].(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	registryKey, err := world.identityRegistry.RegistrySigningKey(ctx, world.stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	if kept.RegistryKey != registryKey {
		t.Fatalf("kept registry key %s, want the identity registry's %s", kept.RegistryKey, registryKey)
	}
	if _, err := awid.VerifyMemberStanding([]byte(kept.Statement), world.stack.RegistryURL, registryKey, digest, member.identity.DID, time.Now()); err != nil {
		t.Fatalf("the kept statement does not bind the installed ID certificate and key: %v", err)
	}

	t.Run("another registry key is not reusable evidence", func(t *testing.T) {
		state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
		if err != nil {
			t.Fatal(err)
		}
		poisoned := *kept
		poisoned.RegistryKey = didOf(newKey(t))
		state.Membership(teamID).IdentityStanding = &poisoned
		if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
			t.Fatal(err)
		}
		before := world.fullReads(t, member.identity.StableID)
		inbox("over poisoned evidence")
		if reads := world.fullReads(t, member.identity.StableID) - before; reads != 1 {
			t.Fatalf("%d /full reads over poisoned evidence; want one", reads)
		}
		if again := stored(); again == nil || again.RegistryKey != registryKey {
			t.Fatalf("kept %+v after renewal; want the identity registry's key", again)
		}
	})
	t.Run("publication rechecks the installed ID certificate", func(t *testing.T) {
		selected, err := standinghome.LoadSignedService(home, teamID)
		if err != nil {
			t.Fatal(err)
		}
		if err := awconfig.SaveInstalledIDChain(home.Root, world.reissued(t, ctx, member.identity, member.chain)); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := awconfig.SaveInstalledIDChain(home.Root, member.chain); err != nil {
				t.Error(err)
			}
		}()
		if err := standinghome.StoreIdentityStanding(home, selected, selected.Membership.IdentityStanding); err == nil {
			t.Fatal("published a statement over a changed ID certificate")
		}
	})
	t.Run("evidence for another identity is not published", func(t *testing.T) {
		selected, err := standinghome.LoadSignedService(home, teamID)
		if err != nil {
			t.Fatal(err)
		}
		otherKey := newKey(t)
		other, otherChain := world.registeredMember(t, ctx, otherKey)
		source := newIDStatementSource(other, otherChain, otherKey, world.stack.RegistryURL, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
		raw, _, err := source.Statement(ctx, world.stack.TeamRegistryURL)
		if err != nil {
			t.Fatal(err)
		}
		if err := standinghome.StoreIdentityStanding(home, selected, &awid.CachedMemberStanding{Statement: string(raw), RegistryKey: registryKey}); err == nil {
			t.Fatal("published another identity's statement")
		}
	})
	t.Run("a reinstalled certificate keeps no ID statement", func(t *testing.T) {
		state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
		if err != nil {
			t.Fatal(err)
		}
		if err := upsertTeamMembership(home.Root, member.cert, state.Membership(teamID).CertPath, world.stack.TeamRegistryURL); err != nil {
			t.Fatal(err)
		}
		if again := stored(); again != nil {
			t.Fatalf("a reinstall kept the ID statement %+v", again)
		}
	})
}
