package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// teamWorld is a real AWID with one registered namespace and one private
// team, whose key this test holds.
type teamWorld struct {
	stack        realStack
	registry     *awid.RegistryClient
	domain, team string
	teamID       string
	teamKey      ed25519.PrivateKey
	namespaceKey ed25519.PrivateKey
	// serverRecords counts the team server records published, so each is
	// issued a second after the last.
	serverRecords int
}

func newTeamWorld(t *testing.T, ctx context.Context, env ...string) *teamWorld {
	t.Helper()
	return newTeamWorldIn(t, ctx, freshDomain(t), env...)
}

// trustStackRegistry makes this test process, and the commands it runs,
// trust the certificate authority of the stack's HTTPS registry.
func trustStackRegistry(t *testing.T, stack realStack) {
	t.Helper()
	t.Setenv("SSL_CERT_FILE", stack.RegistryCAFile)
	// The module's Go 1.26 language version retains the older platform-root
	// default, even with a Go 1.27 compiler. Opt the test into file-based CA
	// verification; older Linux toolchains already use SSL_CERT_FILE.
	t.Setenv("GODEBUG", strings.Trim(os.Getenv("GODEBUG")+",x509sslcertoverrideplatform=1", ","))
	if client := stack.RegistryHTTPClient(t); client != nil {
		previous := http.DefaultClient
		http.DefaultClient = client
		t.Cleanup(func() { http.DefaultClient = previous })
	}
}

// newTeamWorldIn is newTeamWorld for the namespace domain.
func newTeamWorldIn(t *testing.T, ctx context.Context, domain string, env ...string) *teamWorld {
	t.Helper()
	namespaceKey := newKey(t)
	settings := append([]string{"AW_COMMAND_STANDING=true"}, env...)
	stack := startRealStack(t, ctx, domain, didOf(namespaceKey), "", settings...)
	trustStackRegistry(t, stack)
	registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterNamespaceAt(ctx, stack.RegistryURL, domain, didOf(namespaceKey), namespaceKey); err != nil {
		t.Fatalf("register the namespace: %v", err)
	}
	teamKey := newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, stack.TXTResolver(), stack.RegistryURL, domain, "crew", "Crew", didOf(teamKey), namespaceKey); err != nil {
		t.Fatalf("create the team: %v", err)
	}
	return &teamWorld{stack: stack, registry: registry, domain: domain, team: "crew", teamID: awid.BuildTeamID(domain, "crew"), teamKey: teamKey, namespaceKey: namespaceKey}
}

// revoke ends cert in the team, so that its member can be admitted again.
func (w *teamWorld) revoke(t *testing.T, ctx context.Context, cert *awid.TeamCertificate) {
	t.Helper()
	if err := w.registry.RevokeCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, cert.CertificateID, w.teamKey); err != nil {
		t.Fatal(err)
	}
}

// admit signs and registers a local member certificate for key.
func (w *teamWorld) admit(t *testing.T, ctx context.Context, alias string, key ed25519.PrivateKey) *awid.TeamCertificate {
	t.Helper()
	cert, err := awid.SignTeamCertificate(w.teamKey, awid.TeamCertificateFields{
		Team: w.teamID, MemberDIDKey: didOf(key), Alias: alias, IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registry.RegisterCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, cert, w.teamKey); err != nil {
		t.Fatalf("register %s's certificate: %v", alias, err)
	}
	return cert
}

// memberHome is a standing home for an ordinary local seat: identity.yaml
// carries no registry, and cert, when given, is its one membership, recorded
// in teams.yaml with registry as that membership's registry, in aw's formats.
func memberHome(t *testing.T, registry, teamID, alias string, key ed25519.PrivateKey, cert *awid.TeamCertificate) string {
	t.Helper()
	root := filepath.Join(canonicalDir(t), "seat")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(filepath.Join(root, "signing.key"), key); err != nil {
		t.Fatal(err)
	}
	writeIdentity(t, root, awconfig.WorktreeIdentity{DID: didOf(key)})
	if cert == nil {
		return root
	}
	certPath, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(root, teamID, cert)
	if err != nil {
		t.Fatal(err)
	}
	state := &awconfig.TeamState{ActiveTeam: teamID, Memberships: []awconfig.TeamMembership{{
		TeamID: teamID, Alias: alias, CertPath: certPath, RegistryURL: registry,
		JoinedAt: "2026-11-30T00:00:00Z",
	}}}
	if err := awconfig.SaveTeamStateToIdentityHome(root, state); err != nil {
		t.Fatal(err)
	}
	return root
}

type teamListAnswer struct {
	ActiveTeam  string `json:"active_team"`
	Memberships []struct {
		TeamID        string `json:"team_id"`
		Alias         string `json:"alias"`
		Active        bool   `json:"active"`
		RegistryURL   string `json:"registry_url"`
		AwebURL       string `json:"aweb_url"`
		CertificateID string `json:"certificate_id"`
		WorkspaceID   string `json:"workspace_id"`
		IdentityScope string `json:"identity_scope"`
	} `json:"memberships"`
}

// id team list answers from the home's recorded team state and certificates,
// with no request.
func TestIDTeamListReadsTheHomeWithoutNetwork(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	server, requests := countingServer(t)
	key := newKey(t)
	teamKey := newKey(t)
	teamID := awid.BuildTeamID("list.example", "crew")
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
		Team: teamID, MemberDIDKey: didOf(key), Alias: "seat", IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	home := memberHome(t, server.URL, teamID, "seat", key, cert)
	bin := buildAweb(t, ctx)

	run := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, "--identity-home", home, "id", "team", "list", "--json")
	if run.exit != 0 {
		t.Fatalf("id team list exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
	var answer teamListAnswer
	if err := json.Unmarshal(run.stdout, &answer); err != nil {
		t.Fatalf("decode %q: %v", run.stdout, err)
	}
	if answer.ActiveTeam != teamID || len(answer.Memberships) != 1 {
		t.Fatalf("list %+v, want the one membership in %s", answer, teamID)
	}
	got := answer.Memberships[0]
	if got.TeamID != teamID || got.Alias != "seat" || !got.Active || got.CertificateID != cert.CertificateID || got.IdentityScope != awid.IdentityModeLocal {
		t.Fatalf("membership %+v, want seat in %s with certificate %s", got, teamID, cert.CertificateID)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("id team list made %d requests, want none", n)
	}
}

func aliases(answer teamMembersOutput) []string {
	var out []string
	for _, member := range answer.Members {
		out = append(out, member.Alias)
	}
	return out
}

// A member reads its private team's certificate roster from its pinned
// registry, signing the read with its own key. A revoked certificate is left
// out.
func TestIDTeamMembersReadsThePrivateTeamFromThePinnedRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	seatKey := newKey(t)
	seat := world.admit(t, ctx, "seat", seatKey)
	world.admit(t, ctx, "peer", newKey(t))
	gone := world.admit(t, ctx, "gone", newKey(t))
	if err := world.registry.RevokeCertificate(ctx, world.stack.RegistryURL, world.domain, world.team, gone.CertificateID, world.teamKey); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	home := memberHome(t, world.stack.RegistryURL, world.teamID, "seat", seatKey, seat)

	answer, err := executeTeamMembers(ctx, resolvedHome(t, home), world.teamID, "", false, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("members: %v", err)
	}
	if answer.TeamID != world.teamID || strings.Join(aliases(answer), ",") != "peer,seat" {
		t.Fatalf("members %+v, want peer and seat of %s", answer, world.teamID)
	}
	for _, member := range answer.Members {
		if member.TeamID != world.teamID || member.CertificateID == "" || member.MemberDIDKey == "" || member.IssuedAt == "" || member.RevokedAt != "" {
			t.Fatalf("member %+v lacks a contract field or is revoked", member)
		}
	}
}

// A home that is not a member but holds the team key, in aw's format at
// team-keys/<domain>/<team>.key, reads the private team as its controller.
// With no membership there is no recorded registry for the team, so the
// controller names it with --registry. Without that key the registry refuses
// the read.
func TestIDTeamMembersReadsAsTheControllerWithTheHomesTeamKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	world.admit(t, ctx, "seat", newKey(t))
	home := memberHome(t, world.stack.RegistryURL, world.teamID, "", newKey(t), nil)
	read := func() (teamMembersOutput, error) {
		return executeTeamMembers(ctx, resolvedHome(t, home), world.teamID, world.stack.RegistryURL, false, world.stack.TXTResolver())
	}

	if refused, err := read(); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("a home with no credential for the team read it: %+v, %v", refused, err)
	}

	keyPath := filepath.Join(home, "team-keys", world.domain, world.team+".key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(keyPath, world.teamKey); err != nil {
		t.Fatal(err)
	}
	answer, err := read()
	if err != nil {
		t.Fatalf("members as the controller: %v", err)
	}
	if strings.Join(aliases(answer), ",") != "seat" {
		t.Fatalf("members %+v, want seat", answer)
	}
}

// --registry must name the home's pinned registry; any other origin is
// refused before a request.
func TestIDTeamMembersRefusesARegistryOtherThanThePin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pinned, _ := countingServer(t)
	other, requests := countingServer(t)
	key := newKey(t)
	teamID := awid.BuildTeamID("pin.example", "crew")
	cert, err := awid.SignTeamCertificate(newKey(t), awid.TeamCertificateFields{
		Team: teamID, MemberDIDKey: didOf(key), Alias: "seat", IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	home := memberHome(t, pinned.URL, teamID, "seat", key, cert)
	bin := buildAweb(t, ctx)

	run := runAweb(t, ctx, bin, canonicalDir(t), other.URL, nil,
		"--identity-home", home, "id", "team", "members", "--team-id", teamID, "--registry", other.URL, "--json")
	if run.exit == 0 || !strings.Contains(string(run.stdout)+string(run.stderr), "pinned registry") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s, want a pinned-registry refusal", run.exit, run.stdout, run.stderr)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the refused read made %d requests to the other registry", n)
	}
}

// With no membership for the team, no identity address in its domain and no
// --registry, there is no registry to read, and nothing is sent.
func TestIDTeamMembersRefusesATeamWithNoRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	server, requests := countingServer(t)
	home := memberHome(t, server.URL, "", "", newKey(t), nil)
	bin := buildAweb(t, ctx)

	run := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil,
		"--identity-home", home, "id", "team", "members", "--team-id", awid.BuildTeamID("none.example", "crew"), "--json")
	if run.exit == 0 || !strings.Contains(string(run.stdout)+string(run.stderr), "--registry") {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s, want a refusal naming --registry", run.exit, run.stdout, run.stderr)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the refused read made %d requests", n)
	}
}

// An addressless local seat whose exact membership records no registry reads
// its team through the identity's own pin, as aw's team route does
// (cli/go/cmd/aw/registry_authority.go:114-131 at 8a93651be7).
func TestIDTeamMembersUsesTheIdentityPinOfAnAddresslessMember(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	seatKey := newKey(t)
	seat := world.admit(t, ctx, "seat", seatKey)
	home := memberHome(t, "", world.teamID, "seat", seatKey, seat)
	writeIdentity(t, home, awconfig.WorktreeIdentity{DID: didOf(seatKey), RegistryURL: world.stack.RegistryURL})

	answer, err := executeTeamMembers(ctx, resolvedHome(t, home), world.teamID, "", false, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("members: %v", err)
	}
	if strings.Join(aliases(answer), ",") != "seat" {
		t.Fatalf("members %+v, want seat", answer)
	}
}

// memberNamed admits a local seat to the team under alias and returns its
// standing home, pinned to the team's registry.
func (w *teamWorld) memberNamed(t *testing.T, ctx context.Context, alias string) string {
	t.Helper()
	key := newKey(t)
	return memberHome(t, w.stack.RegistryURL, w.teamID, alias, key, w.admit(t, ctx, alias, key))
}
