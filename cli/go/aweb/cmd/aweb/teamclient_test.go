package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// boundMember is a standing member home bound the way workspace connect
// binds it, in aw's formats: its team membership and workspace.yaml both
// name service as the team's service.
func boundMember(t *testing.T, w *teamWorld, alias string, key ed25519.PrivateKey, cert *awid.TeamCertificate, service string) standinghome.Home {
	return bindMember(t, w, alias, key, cert, service, true)
}

// The acquisition tests start before any statement has been obtained.
func boundMemberWithoutStanding(t *testing.T, w *teamWorld, alias string, key ed25519.PrivateKey, cert *awid.TeamCertificate, service string) standinghome.Home {
	return bindMember(t, w, alias, key, cert, service, false)
}

func bindMember(t *testing.T, w *teamWorld, alias string, key ed25519.PrivateKey, cert *awid.TeamCertificate, service string, acquire bool) standinghome.Home {
	t.Helper()
	root := memberHome(t, w.stack.RegistryURL, w.teamID, alias, key, cert)
	bindHome(t, root, w.teamID, alias, service)
	home := resolvedHome(t, root)
	if acquire {
		// Ordinary command fixtures hold evidence obtained from the actual
		// issuer, rather than needing a statement-free client exception.
		// Deliberately crossed credentials remain invalid fixtures for the
		// caller's pre-network refusal checks.
		selected, err := standinghome.LoadSignedService(home, w.teamID)
		if err != nil {
			var mismatch *standinghome.CertificateKeyMismatchError
			if !errors.As(err, &mismatch) {
				t.Fatal(err)
			}
		}
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			source := &teamStandingSource{home: home, signed: selected, registry: w.registry}
			if _, err := source.Statements(ctx); err != nil {
				t.Fatalf("acquire fixture's real member standing: %v", err)
			}
		}
	}
	return home
}

// bindHome binds a member home's one membership to service, as workspace
// connect writes it: the membership and workspace.yaml both name it.
func bindHome(t *testing.T, root, teamID, alias, service string) {
	t.Helper()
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
			TeamID: teamID, Alias: alias, CertPath: state.Memberships[0].CertPath,
		}},
	}); err != nil {
		t.Fatal(err)
	}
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

// The client is built only from what the home's locked reading returned:
// a membership pointed at another service and a certificate swapped once the
// reading is over are never used. The client still signs with the
// certificate it read and sends to the service it checked, which accepts
// it, and the other service receives nothing. A swap during the reading is
// refused there (TestLoadSignedServiceIsNotChangedDuringTheReading).
func TestTeamClientUsesOnlyWhatItReadUnderTheLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	server, requests := countingServer(t)
	key := newKey(t)
	cert := w.admit(t, ctx, "alice", key)
	connectMember(t, ctx, w.stack.ServerURL, key, cert)
	home := boundMember(t, w, "alice", key, cert, w.stack.ServerURL)
	afterBindingRead = func() {
		state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
		if err != nil {
			t.Fatal(err)
		}
		state.Memberships[0].AwebURL = server.URL
		if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
			t.Fatal(err)
		}
		if _, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(home.Root, w.teamID, w.admit(t, ctx, "mallory", newKey(t))); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterBindingRead = nil })

	c, service, err := newTeamClient(ctx, home, "")
	if err != nil {
		t.Fatalf("newTeamClient: %v", err)
	}
	if service.Base != w.stack.ServerURL {
		t.Fatalf("service %+v, want the checked %s", service, w.stack.ServerURL)
	}
	if _, err := c.Inbox(ctx, awid.InboxParams{Limit: 1}); err != nil {
		t.Fatalf("the checked service refused the client: %v", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the other service", got)
	}
}

// Team key evidence is recorded in teams.yaml under the standing home's
// lock: while another writer holds it, the reconfirmation is refused and
// teams.yaml is unchanged; once it is free, the evidence is recorded.
func TestTeamClientRecordsTeamKeyEvidenceUnderTheHomeLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	key := newKey(t)
	cert := w.admit(t, ctx, "alice", key)
	home := boundMember(t, w, "alice", key, cert, w.stack.ServerURL)
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	state.Memberships[0].TeamKey = &awid.TeamKeyEvidence{DIDKey: cert.TeamDIDKey, State: awid.TeamKeyUnconfirmed}
	if err := awconfig.SaveTeamStateToIdentityHome(home.Root, state); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { afterBindingRead = nil })
	teamsPath := filepath.Join(home.Root, "teams.yaml")
	before, err := os.ReadFile(teamsPath)
	if err != nil {
		t.Fatal(err)
	}

	// Another writer takes the home once the reading is over, before the
	// reconfirmation records anything.
	var lock interface{ Close() error }
	afterBindingRead = func() {
		if lock, err = awconfig.TryLockExistingExclusive(filepath.Join(home.Root, standinghome.MarkerFile)); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err = newTeamClient(ctx, home, "")
	afterBindingRead = nil
	if lock != nil {
		lock.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("reconfirmation while another writer holds the home: %v, want it refused", err)
	}
	if after, err := os.ReadFile(teamsPath); err != nil || string(after) != string(before) {
		t.Fatalf("teams.yaml changed while another writer held the home (%v)", err)
	}

	if _, _, err := newTeamClient(ctx, home, ""); err != nil {
		t.Fatalf("reconfirmation once the home is free: %v", err)
	}
	state, err = awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	if evidence := state.Memberships[0].TeamKey; evidence == nil || evidence.State != awid.TeamKeyConfirmed || evidence.DIDKey != cert.TeamDIDKey {
		t.Fatalf("team key evidence %+v, want it confirmed", evidence)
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
