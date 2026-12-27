package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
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

// crossIssuerWorld is the real two-registry stack: the server's own registry,
// where teamDomain is registered and teams are created, private by default,
// and a second real registry, with its own database, signer and feed, that
// serves idDomain, where members' identities are registered
// (scripts/test-egress/aweb_fixture.py, whose AW_COMMAND_TEAM_REGISTRY_DOMAIN
// names the domain the second registry serves). A member's ID issuer is
// therefore not its team's, and the server reads its team with its own
// registry credential.
type crossIssuerWorld struct {
	stack            realStack
	idRegistry       string
	idDomain         string
	idNamespaceKey   ed25519.PrivateKey
	teamRegistry     string
	teamDomain       string
	teamNamespaceKey ed25519.PrivateKey
	receipts         string
	identityRegistry *awid.RegistryClient
}

// idRegistryService is the identity registry's name in the fixture's
// request receipts.
const idRegistryService = "team_registry"

func newCrossIssuerWorld(t *testing.T, ctx context.Context, env ...string) *crossIssuerWorld {
	t.Helper()
	idDomain, teamDomain := freshDomain(t), freshDomain(t)
	idNamespaceKey, teamNamespaceKey := newKey(t), newKey(t)
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	settings := append([]string{
		"AW_COMMAND_STANDING=true",
		"AW_COMMAND_HTTP_RECEIPTS=" + receipts,
		"AW_COMMAND_TEAM_REGISTRY_DOMAIN=" + idDomain,
		"AW_COMMAND_TEAM_REGISTRY_CONTROLLER=" + didOf(idNamespaceKey),
	}, env...)
	stack := startRealStack(t, ctx, teamDomain, didOf(teamNamespaceKey), "", settings...)
	if stack.TeamRegistryURL == "" || awid.SameRegistryOrigin(stack.TeamRegistryURL, stack.RegistryURL) {
		t.Fatalf("the fixture serves no second registry: %+v", stack)
	}
	// As newTeamWorld: the fixture CA for helpers on the default client.
	t.Setenv("SSL_CERT_FILE", stack.RegistryCAFile)
	t.Setenv("GODEBUG", strings.Trim(os.Getenv("GODEBUG")+",x509sslcertoverrideplatform=1", ","))
	previous := http.DefaultClient
	http.DefaultClient = stack.RegistryHTTPClient(t)
	t.Cleanup(func() { http.DefaultClient = previous })
	world := &crossIssuerWorld{
		stack:      stack,
		idRegistry: stack.TeamRegistryURL, idDomain: idDomain, idNamespaceKey: idNamespaceKey,
		teamRegistry: stack.RegistryURL, teamDomain: teamDomain, teamNamespaceKey: teamNamespaceKey,
		receipts: receipts,
	}
	world.identityRegistry = world.registryClient(t, world.idRegistry)
	if _, err := world.identityRegistry.RegisterNamespaceAt(ctx, world.idRegistry, idDomain, didOf(idNamespaceKey), idNamespaceKey); err != nil {
		t.Fatalf("register the identity namespace: %v", err)
	}
	if _, err := world.registryClient(t, world.teamRegistry).RegisterNamespaceAt(ctx, world.teamRegistry, teamDomain, didOf(teamNamespaceKey), teamNamespaceKey); err != nil {
		t.Fatalf("register the team namespace: %v", err)
	}
	return world
}

// registryClient is a client of the fixture's registry at origin, resolving
// the stack's zone.
func (w *crossIssuerWorld) registryClient(t *testing.T, origin string) *awid.RegistryClient {
	t.Helper()
	client := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), w.stack.TXTResolver())
	if err := client.Resolver.TrustRegistryOrigin(origin); err != nil {
		t.Fatal(err)
	}
	return client
}

// registeredMember is a did:aw whose own ID certificate, issued by the
// identity namespace's root, is registered at the identity registry: the
// member is its own nearest registered identity. It returns the identity
// record and installed chain its home would hold.
func (w *crossIssuerWorld) registeredMember(t *testing.T, ctx context.Context, key ed25519.PrivateKey) (*awconfig.WorktreeIdentity, map[string]any) {
	t.Helper()
	client := w.identityRegistry
	didKey := didOf(key)
	didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	if _, err := client.RegisterIdentity(ctx, w.idRegistry, didKey, didAW, key); err != nil {
		t.Fatalf("member genesis: %v", err)
	}
	evidence := idexchange.StatusAt(client, w.stack.TXTResolver(), w.idRegistry).IDChainEvidence(ctx, nil, awid.IDChainSubject{ID: didAW, DIDKey: didKey}, w.idDomain)
	bundle, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "root-issuance")}, awid.IDChild{
		ID: didAW, Domain: w.idDomain, Parent: map[string]any{"kind": "namespace", "id": w.idDomain}, Kind: "agent",
	}, nil, evidence, awid.KeySigner(w.idNamespaceKey), time.Now())
	if err != nil {
		t.Fatalf("the root issues the member: %v", err)
	}
	if _, err := client.RegisterIDCertificateAt(ctx, w.idRegistry, bundle, awid.KeySigner(key), nil, nil); err != nil {
		t.Fatalf("register the member's ID certificate: %v", err)
	}
	return &awconfig.WorktreeIdentity{DID: didKey, StableID: didAW, RegistryURL: w.idRegistry}, bundle
}

// fullReads counts the holder-authenticated mapping reads at the identity
// registry, the one place the ID statement is issued.
func (w *crossIssuerWorld) fullReads(t *testing.T, didAW string) int {
	t.Helper()
	return w.registryFullReads(t, idRegistryService, didAW)
}

// registryFullReads counts the holder-authenticated mapping reads at the
// registry the fixture's receipts name service.
func (w *crossIssuerWorld) registryFullReads(t *testing.T, service, didAW string) int {
	t.Helper()
	count := 0
	for _, r := range readStandingReceipts(t, w.receipts) {
		if r.Service == service && r.Method == http.MethodGet && r.Path == "/v1/did/"+didAW+"/full" {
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
	source := newIDStatementSource(identity, chain, key, world.idRegistry, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
	setup := world.fullReads(t, identity.StableID)

	first, required, err := source.Statement(ctx, world.teamRegistry)
	if err != nil || !required {
		t.Fatalf("cross-issuer statement: required=%v err=%v", required, err)
	}
	digest, err := awid.IDCertificateSHA256(chain["certificates"].([]any)[0].(map[string]any))
	if err != nil {
		t.Fatal(err)
	}
	registryKey, err := world.identityRegistry.RegistrySigningKey(ctx, world.idRegistry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := awid.VerifyMemberStanding(first, world.idRegistry, registryKey, digest, identity.DID, time.Now()); err != nil {
		t.Fatalf("the acquired statement does not bind the member's ID certificate and key: %v", err)
	}
	second, required, err := source.Statement(ctx, world.teamRegistry)
	if err != nil || !required || string(second) != string(first) {
		t.Fatalf("reuse: required=%v err=%v same=%v", required, err, string(second) == string(first))
	}
	if reads := world.fullReads(t, identity.StableID) - setup; reads != 1 {
		t.Fatalf("%d /full reads for two uses; want one", reads)
	}

	// After a refusal the next use acquires again.
	source.Renew()
	if _, _, err := source.Statement(ctx, world.teamRegistry); err != nil {
		t.Fatalf("renewed statement: %v", err)
	}
	if reads := world.fullReads(t, identity.StableID) - setup; reads != 2 {
		t.Fatalf("%d /full reads after a renewal; want two", reads)
	}
}

// The registry that refuses a controller's request in the older form still
// answers every read a member makes, which carries no signed payload: a private
// team, its members and one of them, one certificate's standing and status, and
// the member's ID statement.
func TestARegistryThatRefusesTheOlderControllerFormStillAnswersReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx)
	registry, origin, domain := world.identityRegistry, world.idRegistry, world.idDomain
	key, teamKey := newKey(t), newKey(t)
	identity, _ := world.registeredMember(t, ctx, key)
	if _, err := standingregistry.CreateTeam(ctx, world.stack.TXTResolver(), origin, domain, "crew", "Crew", didOf(teamKey), world.idNamespaceKey); err != nil {
		t.Fatalf("create the team: %v", err)
	}
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
		Team: awid.BuildTeamID(domain, "crew"), MemberDIDKey: identity.DID, Alias: "seat", IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterCertificate(ctx, origin, domain, "crew", cert, teamKey); err != nil {
		t.Fatalf("register the certificate: %v", err)
	}

	timestamp := time.Now().UTC().Format(time.RFC3339)
	canonical := `{"domain":"` + domain + `","operation":"delete_team","team_name":"crew","timestamp":"` + timestamp + `"}`
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, origin+"/v1/namespaces/"+domain+"/teams/crew", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "DIDKey "+didOf(world.idNamespaceKey)+" "+base64.RawStdEncoding.EncodeToString(ed25519.Sign(world.idNamespaceKey, []byte(canonical))))
	request.Header.Set("X-AWEB-Timestamp", timestamp)
	response, err := world.stack.RegistryHTTPClient(t).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	refusal, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusUnauthorized || !strings.Contains(string(refusal), "covering_request_required") {
		t.Fatalf("the older form: %d %s, want the refusal", response.StatusCode, refusal)
	}

	team, err := registry.GetTeam(ctx, origin, domain, "crew", key)
	if err != nil || team.Visibility != "private" {
		t.Fatalf("the private team: %+v, %v", team, err)
	}
	members, err := registry.ListCertificates(ctx, origin, domain, "crew", true, key)
	if err != nil || len(members) != 1 || members[0].CertificateID != cert.CertificateID {
		t.Fatalf("its members: %+v, %v", members, err)
	}
	member, err := registry.ResolveTeamMember(ctx, origin, domain, "crew", "seat", key)
	if err != nil || member.MemberDIDKey != identity.DID {
		t.Fatalf("one member: %+v, %v", member, err)
	}
	_, standing, err := registry.FetchTeamCertificateStanding(ctx, origin, domain, "crew", cert.CertificateID, key)
	if err != nil || len(standing) == 0 {
		t.Fatalf("one certificate's standing: %s, %v", standing, err)
	}
	status, err := registry.GetTeamCertificateStatus(ctx, origin, domain, "crew", cert.CertificateID)
	if err != nil || status.Status != "active" {
		t.Fatalf("one certificate's status: %+v, %v", status, err)
	}
	full, err := registry.GetDIDFull(ctx, origin, identity.StableID, key)
	if err != nil || len(full.Standing) == 0 {
		t.Fatalf("the ID statement: %+v, %v", full, err)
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
	source := newIDStatementSource(identity, chain, key, world.idRegistry, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
	setup := world.fullReads(t, identity.StableID)

	raw, required, err := source.Statement(ctx, world.idRegistry)
	if err != nil || required || raw != nil {
		t.Fatalf("same issuer: raw=%s required=%v err=%v", raw, required, err)
	}
	if reads := world.fullReads(t, identity.StableID) - setup; reads != 0 {
		t.Fatalf("%d /full reads for a same-issuer member", reads)
	}
}

// A local seat's nearest registered identity is its machine, whose key the
// seat does not hold: the seat cannot authenticate the machine's /full read,
// so the source supplies nothing and reads nothing. A service that checks
// member standing refuses the seat (standing_invalid); one that does not
// admits it on its team certificate (aweb-adyx.43.3). The first version
// refused here, which kept the seat from any service.
func TestIDStatementSourceSuppliesNothingForASeatUnderARegisteredParent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx)
	machineKey := newKey(t)
	_, machineChain := world.registeredMember(t, ctx, machineKey)
	seatKey := newKey(t)
	seat := &awconfig.WorktreeIdentity{DID: didOf(seatKey), RegistryURL: world.idRegistry}
	source := newIDStatementSource(seat, seatChainUnder(t, machineChain, machineKey, seatKey), seatKey, world.idRegistry, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
	machine := awid.ComputeStableID(machineKey.Public().(ed25519.PublicKey))
	setup := world.fullReads(t, machine)

	raw, required, err := source.Statement(ctx, world.teamRegistry)
	if err != nil || required || raw != nil {
		t.Fatalf("a seat under its machine: raw=%s required=%v err=%v; want nothing supplied", raw, required, err)
	}
	if reads := world.fullReads(t, machine) - setup; reads != 0 {
		t.Fatalf("%d /full reads for a seat that holds no registered key", reads)
	}
}

// seatChainUnder is machineChain with a local seat's leaf, at seatKey, issued
// by the machine's key: the chain a seat under its machine installs.
func seatChainUnder(t *testing.T, machineChain map[string]any, machineKey, seatKey ed25519.PrivateKey) map[string]any {
	t.Helper()
	chain, err := awid.IDChainFromBundle(machineChain)
	if err != nil {
		t.Fatal(err)
	}
	machine := chain.Leaf()
	certificate := map[string]any{"v": 1, "type": "aweb.id-certificate", "id": didOf(seatKey), "domain": machine.Fields()["domain"],
		"parent": map[string]any{"kind": "identity", "id": machine.ID()}, "kind": "agent",
		"issuer_key": didOf(machineKey), "issued_at": time.Now().UTC().Format(time.RFC3339)}
	payload, err := awid.IDCertificateSigningBytes(certificate)
	if err != nil {
		t.Fatal(err)
	}
	signed := map[string]any{"certificate": certificate, "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(machineKey, payload))}
	certificates := append([]any{}, chain.SignedCertificates()...)
	return map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": append(certificates, signed)}
}

// A registered home whose installed chain is another identity's, not its
// own (its leaf is not the home), is refused before any request: it is not a
// seat under its machine, and supplies no silence.
func TestIDStatementSourceRefusesAForeignChain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx)
	otherKey := newKey(t)
	_, otherChain := world.registeredMember(t, ctx, otherKey)
	key := newKey(t)
	identity := &awconfig.WorktreeIdentity{DID: didOf(key), StableID: awid.ComputeStableID(key.Public().(ed25519.PublicKey)), RegistryURL: world.idRegistry}
	source := newIDStatementSource(identity, otherChain, key, world.idRegistry, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
	other := awid.ComputeStableID(otherKey.Public().(ed25519.PublicKey))
	setup := world.fullReads(t, other)

	if _, _, err := source.Statement(ctx, world.teamRegistry); err == nil || !strings.Contains(err.Error(), "is not this identity") {
		t.Fatalf("a home with another identity's chain: %v; want a refusal", err)
	}
	if reads := world.fullReads(t, other) - setup; reads != 0 {
		t.Fatalf("%d /full reads for a home whose chain is not its own", reads)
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
	source := newIDStatementSource(identity, stale, key, world.idRegistry, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())

	_, _, err := source.Statement(ctx, world.teamRegistry)
	if err == nil || !strings.Contains(err.Error(), "does not bind") {
		t.Fatalf("want a binding refusal, got %v", err)
	}
}

// reissued is identity's ID certificate issued again by the root but never
// registered: its digest is not the registered certificate's.
func (w *crossIssuerWorld) reissued(t *testing.T, ctx context.Context, identity *awconfig.WorktreeIdentity, chain map[string]any) map[string]any {
	t.Helper()
	evidence := idexchange.StatusAt(w.identityRegistry, w.stack.TXTResolver(), w.idRegistry).IDChainEvidence(ctx, chain, awid.IDChainSubject{ID: identity.StableID, DIDKey: identity.DID}, w.idDomain)
	stale, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "reissue")}, awid.IDChild{
		ID: identity.StableID, Domain: w.idDomain, Parent: map[string]any{"kind": "namespace", "id": w.idDomain}, Kind: "agent",
	}, nil, evidence, awid.KeySigner(w.idNamespaceKey), time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return stale
}

// The identity's pin is used only as its domain's _awid record allows: an
// identity whose domain's record names the identity registry is refused
// before any /full read when its home pins the team's registry instead, and
// acquires from the pin the record names.
func TestIDStatementSourceRefusesAPinItsDomainDoesNotName(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx)
	key := newKey(t)
	identity, chain := world.registeredMember(t, ctx, key)
	client := awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil)
	reads := func() int {
		return world.fullReads(t, identity.StableID) + world.registryFullReads(t, "registry", identity.StableID)
	}
	setup := reads()

	// The substituted pin is the team's registry, and the team is taken to
	// be served by the identity registry, so the pins differ and the
	// statement is required.
	substituted := newIDStatementSource(identity, chain, key, world.teamRegistry, client, world.stack.TXTResolver())
	_, required, err := substituted.Statement(ctx, world.idRegistry)
	if err == nil || !required || !strings.Contains(err.Error(), "not this home's pinned registry") {
		t.Fatalf("a pin the identity's domain does not name: required=%v err=%v", required, err)
	}
	if got := reads() - setup; got != 0 {
		t.Fatalf("%d /full reads under a refused pin", got)
	}

	pinned := newIDStatementSource(identity, chain, key, world.idRegistry, client, world.stack.TXTResolver())
	if _, required, err := pinned.Statement(ctx, world.teamRegistry); err != nil || !required {
		t.Fatalf("the pin the record names: required=%v err=%v", required, err)
	}
	if got := world.fullReads(t, identity.StableID) - setup; got != 1 {
		t.Fatalf("%d /full reads at the named registry; want one", got)
	}
}

// crossIssuerMember is a registered member admitted to a team at the
// server's own registry: its identity and team select different registries.
type crossIssuerMember struct {
	key      ed25519.PrivateKey
	identity *awconfig.WorktreeIdentity
	chain    map[string]any
	cert     *awid.TeamCertificate
	teamKey  ed25519.PrivateKey
}

// admitToTeam creates the team crew in the team domain, private as created,
// and admits a new registered member to it as alias.
func (w *crossIssuerWorld) admitToTeam(t *testing.T, ctx context.Context, alias string) crossIssuerMember {
	t.Helper()
	teamKey := newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, w.stack.TXTResolver(), w.teamRegistry, w.teamDomain, "crew", "Crew", didOf(teamKey), w.teamNamespaceKey); err != nil {
		t.Fatalf("create the team: %v", err)
	}
	key := newKey(t)
	identity, chain := w.registeredMember(t, ctx, key)
	return w.admit(t, ctx, alias, crossIssuerMember{key: key, identity: identity, chain: chain, teamKey: teamKey})
}

// admit gives member, whose identity is registered, its certificate as alias of
// the team that member.teamKey signs for.
func (w *crossIssuerWorld) admit(t *testing.T, ctx context.Context, alias string, member crossIssuerMember) crossIssuerMember {
	t.Helper()
	// The team registry accepts a member address only from its own address
	// table, so the certificate names the member's did:aw and no address.
	cert, err := awid.SignTeamCertificate(member.teamKey, awid.TeamCertificateFields{
		Team: awid.BuildTeamID(w.teamDomain, "crew"), MemberDIDKey: member.identity.DID, MemberDIDAW: member.identity.StableID,
		Alias: alias, IdentityScope: awid.IdentityModeGlobal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registryClient(t, w.teamRegistry).RegisterCertificate(ctx, w.teamRegistry, w.teamDomain, "crew", cert, member.teamKey); err != nil {
		t.Fatalf("register %s's certificate: %v", alias, err)
	}
	member.cert = cert
	return member
}

// ordinaryClient is the aweb team client's request path, its source composed
// as signedTeamClient composes it: the team statement, verified from the
// team registry, then the holder's ID statement.
func (w *crossIssuerWorld) ordinaryClient(t *testing.T, ctx context.Context, member crossIssuerMember, identity awid.IDStatementSource) *awid.Client {
	t.Helper()
	teams := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), nil)
	if err := teams.Resolver.TrustRegistryOrigin(w.teamRegistry); err != nil {
		t.Fatal(err)
	}
	_, statement, err := teams.FetchTeamCertificateStanding(ctx, w.teamRegistry, w.teamDomain, "crew", member.cert.CertificateID, member.key)
	if err != nil {
		t.Fatalf("fetch the team statement: %v", err)
	}
	registryKey, err := teams.RegistrySigningKey(ctx, w.teamRegistry)
	if err != nil {
		t.Fatal(err)
	}
	client, err := awid.NewWithCertificate(w.stack.ServerURL, member.key, member.cert)
	if err != nil {
		t.Fatal(err)
	}
	client.SetMemberStandingSource(&teamStandingSource{
		signed:   standinghome.SignedService{Service: standinghome.Service{Registry: w.teamRegistry, Team: member.cert.Team}, Certificate: member.cert, SigningKey: member.key},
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
	member := world.admitToTeam(t, ctx, "seat")
	source := newIDStatementSource(member.identity, member.chain, member.key, world.idRegistry, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
	body := connectRequest{Hostname: "test-host", WorkspacePath: t.TempDir()}

	if _, err := postConnect(ctx, world.stack.ServerURL, member.key, member.cert, member.chain, body, nil, world.teamRegistry); err != nil {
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

	if _, err := postConnect(ctx, world.stack.ServerURL, member.key, member.cert, member.chain, body, source, world.teamRegistry); err != nil {
		t.Fatalf("connect with the ID statement: %v", err)
	}
	connects := world.serverReceipts(t, http.MethodPost, "/v1/connect")
	if len(connects) != 2 || connects[0].Count != 0 || connects[1].Count != 1 || connects[1].Status != http.StatusOK {
		t.Fatalf("connect receipts %+v; want a statement-free connect, then one carrying exactly the ID statement", connects)
	}
	header, err := awid.EncodeIDChainHeader(member.chain)
	if err != nil {
		t.Fatal(err)
	}
	carried := sha256.Sum256([]byte(header))
	if connects[1].IDChain != hex.EncodeToString(carried[:]) {
		t.Fatalf("connect receipt %+v; want it to carry the member's installed ID chain", connects[1])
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
	teams := w.registryClient(t, w.teamRegistry)
	record := awid.NewTeamServerRecord(teamID, didOf(member.teamKey), w.stack.ServerURL, time.Now())
	signature, err := awid.SignTeamServerRecord(member.teamKey, record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := teams.PublishTeamServerRecord(ctx, w.teamRegistry, w.teamDomain, "crew", record, signature); err != nil {
		t.Fatalf("publish the team server record: %v", err)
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
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api")
	member := world.admitToTeam(t, ctx, "seat")
	teamID := world.servedTeam(t, ctx, member)
	previous := identityPinResolver
	identityPinResolver = world.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previous })
	home := recordedHome(t, member, teamID, world.idRegistry, world.teamRegistry)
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
	if service.Registry != world.teamRegistry || service.IdentityRegistry != world.idRegistry {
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
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api")
	member := world.admitToTeam(t, ctx, "seat")
	teamID := world.servedTeam(t, ctx, member)
	previous := identityPinResolver
	identityPinResolver = world.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previous })
	home := recordedHome(t, member, teamID, world.idRegistry, world.teamRegistry)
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
	registryKey, err := world.identityRegistry.RegistrySigningKey(ctx, world.idRegistry)
	if err != nil {
		t.Fatal(err)
	}
	if kept.RegistryKey != registryKey {
		t.Fatalf("kept registry key %s, want the identity registry's %s", kept.RegistryKey, registryKey)
	}
	if _, err := awid.VerifyMemberStanding([]byte(kept.Statement), world.idRegistry, registryKey, digest, member.identity.DID, time.Now()); err != nil {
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
		source := newIDStatementSource(other, otherChain, otherKey, world.idRegistry, awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), nil), world.stack.TXTResolver())
		raw, _, err := source.Statement(ctx, world.teamRegistry)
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
		if err := upsertTeamMembership(home.Root, member.cert, state.Membership(teamID).CertPath, world.teamRegistry); err != nil {
			t.Fatal(err)
		}
		if again := stored(); again != nil {
			t.Fatalf("a reinstall kept the ID statement %+v", again)
		}
	})
}

// The server reads a team's key with its own registry credential, which it
// sends only to its own registry (awid.registry.RegistryClient). A team
// that another registry holds private is therefore refused at connect, even
// to a member that registry admitted: the server's read of the team is
// refused there, and no other credential or visibility is substituted.
func TestCrossIssuerConnectRefusesAPrivateTeamAtAnotherRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx, "AWEB_MEMBER_STANDING=true")
	teams := world.registryClient(t, world.idRegistry)
	teamKey := newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, world.stack.TXTResolver(), world.idRegistry, world.idDomain, "crew", "Crew", didOf(teamKey), world.idNamespaceKey); err != nil {
		t.Fatalf("create the team at the other registry: %v", err)
	}
	key := newKey(t)
	identity, _ := world.registeredMember(t, ctx, key)
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
		Team: awid.BuildTeamID(world.idDomain, "crew"), MemberDIDKey: identity.DID, MemberDIDAW: identity.StableID,
		Alias: "seat", IdentityScope: awid.IdentityModeGlobal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := teams.RegisterCertificate(ctx, world.idRegistry, world.idDomain, "crew", cert, teamKey); err != nil {
		t.Fatalf("register the member's certificate: %v", err)
	}

	body := connectRequest{Hostname: "test-host", WorkspacePath: t.TempDir()}
	if _, err := postConnect(ctx, world.stack.ServerURL, key, cert, nil, body, nil, world.idRegistry); err == nil {
		t.Fatal("connect to a private team at another registry was admitted")
	}
	connects := world.serverReceipts(t, http.MethodPost, "/v1/connect")
	if len(connects) != 1 || connects[0].Status == http.StatusOK {
		t.Fatalf("connect receipts %+v; want one refused connect", connects)
	}
	refused := false
	for _, r := range readStandingReceipts(t, world.receipts) {
		if r.Service == idRegistryService && r.Method == http.MethodGet && r.Path == "/v1/namespaces/"+world.idDomain+"/teams/crew" {
			if r.Status != http.StatusForbidden {
				t.Fatalf("the server's read of the private team: %+v; want 403", r)
			}
			refused = true
		}
	}
	if !refused {
		t.Fatal("the server never read the team at its registry")
	}
}

// Another process holding the home while an ordinary client acquires the ID
// statement only skips publishing it: the statement, verified for this
// process's installed certificate and key, serves the request all the same
// (aweb-adyx.25.6, the ID side of aweb-adyx.25.5). Once the home is free, the
// next client acquires and publishes it.
func TestCrossIssuerIDStatementIsUsedWhenAnotherProcessHoldsTheHome(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api")
	member := world.admitToTeam(t, ctx, "seat")
	teamID := world.servedTeam(t, ctx, member)
	previous := identityPinResolver
	identityPinResolver = world.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previous })
	home := recordedHome(t, member, teamID, world.idRegistry, world.teamRegistry)
	if _, err := executeWorkspaceConnect(ctx, home, world.stack.ServerURL, teamID, world.stack.TXTResolver()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	stored := func() *awid.CachedMemberStanding {
		t.Helper()
		state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
		if err != nil {
			t.Fatal(err)
		}
		return state.Membership(teamID).IdentityStanding
	}
	inbox := func() error {
		c, _, err := newTeamClient(ctx, home, "")
		if err != nil {
			return err
		}
		_, err = c.Inbox(ctx, awid.InboxParams{Limit: 1})
		return err
	}
	if stored() != nil {
		t.Fatal("the connected home already keeps an ID statement")
	}

	reader, err := awconfig.TryLockShared(filepath.Join(home.Root, standinghome.MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	err = inbox()
	_ = reader.Close()
	if err != nil {
		t.Fatalf("an ordinary request while another process holds the home: %v", err)
	}
	if stored() != nil {
		t.Fatal("published under another process's lock")
	}
	if err := inbox(); err != nil {
		t.Fatalf("an ordinary request once the home is free: %v", err)
	}
	if stored() == nil {
		t.Fatal("the statement was not published once the home was free")
	}
}
