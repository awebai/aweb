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

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
)

// boundMember is a standing member home bound the way workspace connect
// binds it, in aw's formats: its team membership and workspace.yaml both
// name service as the team's service.
func boundMember(t *testing.T, w *teamWorld, alias string, key ed25519.PrivateKey, cert *awid.TeamCertificate, service string) standinghome.Home {
	t.Helper()
	root := memberHome(t, w.stack.RegistryURL, w.teamID, alias, key, cert)
	state, err := awconfig.LoadTeamStateFromIdentityHome(root)
	if err != nil {
		t.Fatal(err)
	}
	state.Memberships[0].AwebURL = service
	if err := awconfig.SaveTeamStateToIdentityHome(root, state); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveWorktreeWorkspaceTo(filepath.Join(root, "workspace.yaml"), &awconfig.WorktreeWorkspace{
		AwebURL: service,
		Memberships: []awconfig.WorktreeMembership{{
			TeamID: w.teamID, Alias: alias, CertPath: state.Memberships[0].CertPath,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	return resolvedHome(t, root)
}

// connectMember makes the request aw's connect makes
// (cli/go/cmd/aw/init_connect.go postConnectClient): a certificate-signed
// POST /v1/connect to the real service, so the server knows the member.
func connectMember(t *testing.T, ctx context.Context, service string, key ed25519.PrivateKey, cert *awid.TeamCertificate) {
	t.Helper()
	client, err := awid.NewWithCertificate(service, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.DoRaw(ctx, http.MethodPost, "/v1/connect", "application/json",
		map[string]string{"hostname": "test-host", "workspace_path": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.Fatalf("POST /v1/connect returned %d", resp.StatusCode)
	}
}

// The client signs with the home's team certificate and sends to the home's
// checked service, and the real server accepts it.
func TestTeamClientIsAcceptedByTheRealService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	t.Setenv("AWEB_URL", "http://127.0.0.1:1")
	t.Setenv("AWID_REGISTRY_URL", "http://127.0.0.1:1")
	w := newTeamWorld(t, ctx)
	key := newKey(t)
	cert := w.admit(t, ctx, "alice", key)
	connectMember(t, ctx, w.stack.ServerURL, key, cert)
	home := boundMember(t, w, "alice", key, cert, w.stack.ServerURL)

	c, service, err := newTeamClient(ctx, home, "")
	if err != nil {
		t.Fatal(err)
	}
	if service.Base != w.stack.ServerURL || service.Team != w.teamID {
		t.Fatalf("service %+v", service)
	}
	if _, err := c.Inbox(ctx, awid.InboxParams{Limit: 1}); err != nil {
		t.Fatalf("the real service refused the client's signed request: %v", err)
	}
}

// A certificate recorded for another key, or for another team, is refused
// before any request.
func TestTeamClientRefusesACertificateItCannotPresent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	server, requests := countingServer(t)

	key, other := newKey(t), newKey(t)
	foreign := boundMember(t, w, "alice", key, w.admit(t, ctx, "bob", other), server.URL)
	if _, _, err := newTeamClient(ctx, foreign, ""); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Fatalf("a certificate for another key: %v", err)
	}

	cert, err := awid.SignTeamCertificate(w.teamKey, awid.TeamCertificateFields{
		Team: awid.BuildTeamID(w.domain, "other"), MemberDIDKey: didOf(key), Alias: "alice", IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	// aw's writer refuses to file a certificate under another team, so the
	// crossed file is written as a tampered home would hold it.
	crossed := boundMember(t, w, "alice", key, w.admit(t, ctx, "alice", key), server.URL)
	state, err := awconfig.LoadTeamStateFromIdentityHome(crossed.Root)
	if err != nil {
		t.Fatal(err)
	}
	certPath, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: crossed.Root}, state.Memberships[0].CertPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveTeamCertificate(certPath, cert); err != nil {
		t.Fatal(err)
	}
	if _, _, err := newTeamClient(ctx, crossed, ""); err == nil || !strings.Contains(err.Error(), "for team") {
		t.Fatalf("a certificate for another team: %v", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}

// A home that is not bound to a service is refused by the shared reader
// before any request.
func TestTeamClientRefusesAnUnboundHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	root := memberHome(t, "https://api.awdid.org", "crew:example.org", "alice", newKey(t), nil)
	if _, _, err := newTeamClient(ctx, resolvedHome(t, root), ""); err == nil {
		t.Fatal("built a client for a home with no service binding")
	}
}

// A membership changed after the binding was checked is refused: the client
// uses only credentials whose binding still matches the checked service and
// registry.
func TestTeamClientRefusesACredentialChangedAfterTheCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	server, requests := countingServer(t)
	key := newKey(t)
	home := boundMember(t, w, "alice", key, w.admit(t, ctx, "alice", key), w.stack.ServerURL)
	afterBindingRead = func() {
		state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
		if err != nil {
			t.Fatal(err)
		}
		state.Memberships[0].AwebURL = server.URL
		if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterBindingRead = nil })
	if _, _, err := newTeamClient(ctx, home, ""); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("a membership changed after the check: %v", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the other service", got)
	}
}

// The home's recorded DID must be its signing key's: an identity record for
// another key is refused before any request.
func TestTeamClientRefusesAnIdentityRecordForAnotherKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	key := newKey(t)
	home := boundMember(t, w, "alice", key, w.admit(t, ctx, "alice", key), w.stack.ServerURL)
	writeIdentity(t, home.Root, awconfig.WorktreeIdentity{DID: didOf(newKey(t))})
	if _, _, err := newTeamClient(ctx, home, ""); err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatalf("an identity record for another key: %v", err)
	}
}

// The installed chain is read through the standing record reader: a link in
// its place is refused, never read as no chain.
func TestTeamClientRefusesALinkedChain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	key := newKey(t)
	home := boundMember(t, w, "alice", key, w.admit(t, ctx, "alice", key), w.stack.ServerURL)
	if err := os.Symlink(filepath.Join(canonicalDir(t), "missing.json"), filepath.Join(home.Root, standinghome.InstalledChainFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := newTeamClient(ctx, home, ""); err == nil {
		t.Fatal("built a client with a linked chain")
	}
}

// With an unconfirmed team key, which would send the reconfirmation to the
// registry, a linked chain is still refused before any request: every local
// credential check runs before the network.
func TestTeamClientRefusesALinkedChainBeforeReconfirmation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	registry, registryRequests := countingServer(t)
	service, serviceRequests := countingServer(t)
	key := newKey(t)
	cert := w.admit(t, ctx, "alice", key)
	home := boundMember(t, w, "alice", key, cert, service.URL)
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	state.Memberships[0].RegistryURL = registry.URL
	state.Memberships[0].TeamKey = &awid.TeamKeyEvidence{DIDKey: cert.TeamDIDKey, State: awid.TeamKeyUnconfirmed}
	if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(canonicalDir(t), "missing.json"), filepath.Join(home.Root, standinghome.InstalledChainFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := newTeamClient(ctx, home, ""); err == nil {
		t.Fatal("built a client with a linked chain")
	}
	if got := registryRequests.Load() + serviceRequests.Load(); got != 0 {
		t.Fatalf("%d requests were sent before the linked chain was refused", got)
	}
}
