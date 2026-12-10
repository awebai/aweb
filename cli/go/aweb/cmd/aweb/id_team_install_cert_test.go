package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// pinnedSeat is a fresh standing home for key, its identity pinned to
// registry, with no team state: a seat before its first admission.
func pinnedSeat(t *testing.T, registry string, key ed25519.PrivateKey) string {
	t.Helper()
	root := filepath.Join(canonicalDir(t), "seat")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(filepath.Join(root, "signing.key"), key); err != nil {
		t.Fatal(err)
	}
	writeIdentity(t, root, awconfig.WorktreeIdentity{DID: didOf(key), RegistryURL: registry})
	return root
}

// homeFiles is every file under home with its bytes.
func homeFiles(t *testing.T, home string) map[string]string {
	t.Helper()
	files := map[string]string{}
	if err := filepath.WalkDir(home, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(home, path)
		files[rel] = string(data)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

func sortedKeys(files map[string]string) []string {
	keys := make([]string, 0, len(files))
	for key := range files {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// wantUnchanged checks home holds exactly the files it held before.
func wantUnchanged(t *testing.T, home string, before map[string]string) {
	t.Helper()
	after := homeFiles(t, home)
	if strings.Join(sortedKeys(after), ",") != strings.Join(sortedKeys(before), ",") {
		t.Fatalf("a refused install changed the home: %v -> %v", sortedKeys(before), sortedKeys(after))
	}
	for name, data := range before {
		if after[name] != data {
			t.Fatalf("a refused install changed %s", name)
		}
	}
}

// addSeat adds key to world's team through add-member, as the controller
// does, and returns the certificate id.
func (w *teamWorld) addSeat(t *testing.T, ctx context.Context, alias string, key ed25519.PrivateKey) string {
	t.Helper()
	out, err := executeTeamAddMember(ctx, resolvedHome(t, w.controllerHome(t)), teamAddMemberRequest{
		Team: w.team, Namespace: w.domain, DID: didOf(key), Name: alias, Registry: w.stack.RegistryURL,
	}, w.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add-member %s: %v", alias, err)
	}
	return out.CertificateID
}

// A fresh seat pinned to its registry, with no team state, fetches the
// certificate the controller added for its key: the certificate and its
// membership are recorded as aw records them, with no service yet, and the
// seat then connects and reads its team's roster.
func TestIDTeamFetchCertAdmitsAFreshSeat(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	key := newKey(t)
	certID := world.addSeat(t, ctx, "seat", key)
	home := pinnedSeat(t, world.stack.RegistryURL, key)

	out, err := executeTeamFetchCert(ctx, resolvedHome(t, home), world.domain, world.team, certID, false, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("fetch-cert: %v", err)
	}
	if out.Status != "installed" || out.TeamID != world.teamID || out.Alias != "seat" || out.CertificateID != certID ||
		out.CertPath != awconfig.TeamCertificateRelativePath(world.teamID) {
		t.Fatalf("fetch-cert %+v", out)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := awid.CanonicalRegistryServerOrigin(world.stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	membership := state.Membership(world.teamID)
	if state.ActiveTeam != world.teamID || membership == nil || membership.Alias != "seat" || membership.RegistryURL != pin || membership.AwebURL != "" ||
		membership.CertPath != awconfig.TeamCertificateRelativePath(world.teamID) {
		t.Fatalf("teams.yaml %+v, want seat's membership pinned to %s with no service", state, pin)
	}
	installed, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(home, world.teamID)
	if err != nil || installed.CertificateID != certID {
		t.Fatalf("installed certificate %+v, %v", installed, err)
	}

	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), world.stack.ServerURL, world.teamID, world.stack.TXTResolver()); err != nil {
		t.Fatalf("connect after admission: %v", err)
	}
	status, err := executeWorkspaceStatus(ctx, resolvedHome(t, home), 50)
	if err != nil || status.SelectedTeam != world.teamID || status.Workspace.Alias != "seat" {
		t.Fatalf("status after admission %+v, %v", status, err)
	}
}

// Fetching the same certificate again is already_installed and changes
// nothing: a connected seat keeps its service binding.
func TestIDTeamFetchCertAgainKeepsTheBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	key := newKey(t)
	certID := world.addSeat(t, ctx, "seat", key)
	home := pinnedSeat(t, world.stack.RegistryURL, key)
	if _, err := executeTeamFetchCert(ctx, resolvedHome(t, home), world.domain, world.team, certID, false, world.stack.TXTResolver()); err != nil {
		t.Fatalf("fetch-cert: %v", err)
	}
	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), world.stack.ServerURL, world.teamID, world.stack.TXTResolver()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	before := homeFiles(t, home)

	out, err := executeTeamFetchCert(ctx, resolvedHome(t, home), world.domain, world.team, certID, false, world.stack.TXTResolver())
	if err != nil || out.Status != "already_installed" {
		t.Fatalf("fetch-cert again: %+v, %v", out, err)
	}
	wantUnchanged(t, home, before)
	if _, err := standinghome.LoadService(resolvedHome(t, home), world.teamID); err != nil {
		t.Fatalf("the binding after a rerun: %v", err)
	}
}

// install-cert installs a certificate file the seat was given, under the
// same checks.
func TestIDTeamInstallCertInstallsAFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	file := filepath.Join(canonicalDir(t), "seat.pem")
	if err := awid.SaveTeamCertificate(file, cert); err != nil {
		t.Fatal(err)
	}
	home := pinnedSeat(t, world.stack.RegistryURL, key)

	out, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("install-cert: %v", err)
	}
	if out.Status != "installed" || out.TeamID != world.teamID || out.CertificateID != cert.CertificateID || out.DIDKey != didOf(key) || out.IdentityHome != home {
		t.Fatalf("install-cert %+v", out)
	}
}

// Each certificate the seat may not take is refused with aw's code, and the
// home is left exactly as it was.
func TestIDTeamInstallCertRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	sign := func(t *testing.T, key ed25519.PrivateKey, alias string) *awid.TeamCertificate {
		cert, err := awid.SignTeamCertificate(world.teamKey, awid.TeamCertificateFields{
			Team: world.teamID, MemberDIDKey: didOf(key), Alias: alias, IdentityScope: awid.IdentityModeLocal,
		})
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	install := func(t *testing.T, home string, cert *awid.TeamCertificate) error {
		file := filepath.Join(canonicalDir(t), "given.pem")
		if err := awid.SaveTeamCertificate(file, cert); err != nil {
			t.Fatal(err)
		}
		_, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
		return err
	}
	refused := func(t *testing.T, home string, cert *awid.TeamCertificate, code string) {
		t.Helper()
		before := homeFiles(t, home)
		err := install(t, home, cert)
		if refusalCode(err) != code {
			t.Fatalf("install: %v (code %q), want %s", err, refusalCode(err), code)
		}
		wantUnchanged(t, home, before)
	}

	t.Run("another member's certificate", func(t *testing.T) {
		refused(t, pinnedSeat(t, world.stack.RegistryURL, newKey(t)), world.admit(t, ctx, "other", newKey(t)), "member_mismatch")
	})
	t.Run("a revoked certificate", func(t *testing.T) {
		key := newKey(t)
		cert := world.admit(t, ctx, "revoked", key)
		if err := world.registry.RevokeCertificate(ctx, world.stack.RegistryURL, world.domain, world.team, cert.CertificateID, world.teamKey); err != nil {
			t.Fatal(err)
		}
		refused(t, pinnedSeat(t, world.stack.RegistryURL, key), cert, "certificate_revoked")
	})
	t.Run("an unregistered certificate", func(t *testing.T) {
		key := newKey(t)
		refused(t, pinnedSeat(t, world.stack.RegistryURL, key), sign(t, key, "unregistered"), "certificate_unregistered")
	})
	t.Run("another certificate for the team", func(t *testing.T) {
		key := newKey(t)
		home := pinnedSeat(t, world.stack.RegistryURL, key)
		if err := install(t, home, world.admit(t, ctx, "first", key)); err != nil {
			t.Fatalf("first install: %v", err)
		}
		refused(t, home, world.admit(t, ctx, "second", key), "certificate_conflict")
	})
	t.Run("a local identity of another team", func(t *testing.T) {
		key := newKey(t)
		home := pinnedSeat(t, world.stack.RegistryURL, key)
		other := awid.BuildTeamID(world.domain, "other")
		if err := awconfig.SaveTeamStateToIdentityHome(home, &awconfig.TeamState{ActiveTeam: other, Memberships: []awconfig.TeamMembership{{
			TeamID: other, Alias: "seat", CertPath: awconfig.TeamCertificateRelativePath(other), RegistryURL: world.stack.RegistryURL,
		}}}); err != nil {
			t.Fatal(err)
		}
		refused(t, home, world.admit(t, ctx, "seat", key), "certificate_conflict")
	})
}

// A seat whose identity records no registry is refused before any request:
// no flag, environment or discovery supplies the pin.
func TestIDTeamInstallCertNeedsThePin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	file := filepath.Join(canonicalDir(t), "seat.pem")
	if err := awid.SaveTeamCertificate(file, cert); err != nil {
		t.Fatal(err)
	}
	home := pinnedSeat(t, "", key)
	before := homeFiles(t, home)
	t.Setenv("AWID_REGISTRY_URL", world.stack.RegistryURL)

	if _, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver()); err == nil || !strings.Contains(err.Error(), "records no registry") {
		t.Fatalf("install with no pin: %v, want it refused", err)
	}
	wantUnchanged(t, home, before)
}

// The install writes under the standing home's lock: while another writer
// holds it, the install is refused and writes nothing.
func TestIDTeamInstallCertWaitsForNoWriter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	file := filepath.Join(canonicalDir(t), "seat.pem")
	if err := awid.SaveTeamCertificate(file, cert); err != nil {
		t.Fatal(err)
	}
	home := pinnedSeat(t, world.stack.RegistryURL, key)
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(home, standinghome.MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	before := homeFiles(t, home)
	_, err = executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
	lock.Close()
	if err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("install while another writer holds the home: %v, want it refused", err)
	}
	wantUnchanged(t, home, before)
	if _, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver()); err != nil {
		t.Fatalf("install once the writer is done: %v", err)
	}
}

// An install interrupted between the certificate and the membership is
// completed by the same command run again, as aw's credential update
// completes it.
func TestIDTeamInstallCertCompletesAnInterruptedInstall(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	file := filepath.Join(canonicalDir(t), "seat.pem")
	if err := awid.SaveTeamCertificate(file, cert); err != nil {
		t.Fatal(err)
	}
	home := pinnedSeat(t, world.stack.RegistryURL, key)
	saveAdmittedTeamState = func(string, *awconfig.TeamState) error { return errors.New("interrupted") }
	_, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
	saveAdmittedTeamState = awconfig.SaveTeamStateToIdentityHome
	if err == nil {
		t.Fatal("the interrupted install reported success")
	}
	if state, err := awconfig.ReadCredentialState(home); err != nil || state.Marker == nil || state.Committed() {
		t.Fatalf("after the interruption, credential state %+v, %v; want an update in progress", state, err)
	}

	out, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("the same install again: %v", err)
	}
	if out.Status != "already_installed" {
		t.Fatalf("the completing install %+v", out)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil || state.Membership(world.teamID) == nil {
		t.Fatalf("membership after completion: %+v, %v", state, err)
	}
	if credentials, err := awconfig.ReadCredentialState(home); err != nil || (credentials.Marker != nil && !credentials.Committed()) {
		t.Fatalf("after completion, credential state %+v, %v", credentials, err)
	}
}

// Through the built binary: install-cert takes only an explicit
// --identity-home. Refusals keep exit 2 in both modes: --json returns the
// typed envelope, and a human call prints the message on stderr.
func TestIDTeamInstallCertThroughTheBinary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	key := newKey(t)
	home := pinnedSeat(t, "https://registry.example", key)
	cert, err := awid.SignTeamCertificate(newKey(t), awid.TeamCertificateFields{
		Team: "crew:example.com", MemberDIDKey: didOf(newKey(t)), Alias: "other", IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(canonicalDir(t), "other.pem")
	if err := awid.SaveTeamCertificate(file, cert); err != nil {
		t.Fatal(err)
	}
	bin := buildAweb(t, ctx)
	before := homeFiles(t, home)

	for _, refusal := range []struct {
		name, code, message string
		args, env           []string
	}{
		{
			name:    "without explicit home",
			code:    "error",
			message: "install-cert requires an explicit --identity-home: the home whose identity the certificate names",
			args:    []string{"id", "team", "install-cert", "--certificate", file},
			env:     []string{"AWEB_IDENTITY_HOME=" + home},
		},
		{
			name: "another member's certificate",
			code: "member_mismatch",
			message: fmt.Sprintf("the certificate names member %s %s (%s), not this home's identity %s %s (%s)",
				cert.MemberDIDKey, cert.MemberDIDAW, cert.IdentityScope, didOf(key), "", awid.IdentityModeLocal),
			args: []string{"--identity-home", home, "id", "team", "install-cert", "--certificate", file},
		},
	} {
		for _, mode := range []string{"json", "human"} {
			t.Run(refusal.name+"/"+mode, func(t *testing.T) {
				args := append([]string(nil), refusal.args...)
				if mode == "json" {
					args = append([]string{"--json"}, args...)
				}
				run := runAweb(t, ctx, bin, canonicalDir(t), "https://unused.example", refusal.env, args...)
				if run.exit != 2 {
					t.Fatalf("exit %d, want 2; stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
				}
				if mode == "json" {
					var answer cliErrorEnvelope
					if err := json.Unmarshal(run.stdout, &answer); err != nil {
						t.Fatalf("stdout is not one error envelope: %v: %s", err, run.stdout)
					}
					if answer.Error.Code != refusal.code || answer.Error.Message != refusal.message {
						t.Errorf("error=%+v, want code %s and message %q", answer.Error, refusal.code, refusal.message)
					}
					if len(run.stderr) != 0 {
						t.Errorf("typed refusal also wrote stderr: %s", run.stderr)
					}
				} else {
					if len(run.stdout) != 0 {
						t.Errorf("human refusal wrote stdout: %s", run.stdout)
					}
					if got := string(run.stderr); got != refusal.message+"\n" {
						t.Errorf("human refusal=%q, want %q", got, refusal.message+"\n")
					}
				}
				wantUnchanged(t, home, before)
			})
		}
	}
}

// A seat whose certificate was renewed fetches the new one with --force, as
// with aw (awid-sot.md:1240-1243): without it the different certificate is
// certificate_conflict and nothing changes; with it the replacement passes
// the same checks and is written under the same lock, keeping the seat's
// service. --force does not take a certificate the checks refuse.
func TestIDTeamFetchCertForceReplacesARenewedCertificate(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	key := newKey(t)
	first := world.addSeat(t, ctx, "seat", key)
	home := pinnedSeat(t, world.stack.RegistryURL, key)
	if _, err := executeTeamFetchCert(ctx, resolvedHome(t, home), world.domain, world.team, first, false, world.stack.TXTResolver()); err != nil {
		t.Fatalf("fetch-cert: %v", err)
	}
	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), world.stack.ServerURL, world.teamID, world.stack.TXTResolver()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	// The controller renews the seat: the first certificate is revoked and
	// another issued for the same key and alias.
	if err := world.registry.RevokeCertificate(ctx, world.stack.RegistryURL, world.domain, world.team, first, world.teamKey); err != nil {
		t.Fatal(err)
	}
	renewed := world.addSeat(t, ctx, "seat", key)

	before := homeFiles(t, home)
	_, err := executeTeamFetchCert(ctx, resolvedHome(t, home), world.domain, world.team, renewed, false, world.stack.TXTResolver())
	if refusalCode(err) != "certificate_conflict" {
		t.Fatalf("fetch of the renewed certificate without --force: %v, want certificate_conflict", err)
	}
	wantUnchanged(t, home, before)

	// The registry refuses to serve a revoked certificate, as aw meets it.
	if _, err := executeTeamFetchCert(ctx, resolvedHome(t, home), world.domain, world.team, first, true, world.stack.TXTResolver()); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("fetch --force of a revoked certificate: %v, want it refused", err)
	}
	wantUnchanged(t, home, before)

	out, err := executeTeamFetchCert(ctx, resolvedHome(t, home), world.domain, world.team, renewed, true, world.stack.TXTResolver())
	if err != nil || out.Status != "installed" || out.CertificateID != renewed {
		t.Fatalf("fetch --force of the renewed certificate: %+v, %v", out, err)
	}
	installed, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(home, world.teamID)
	if err != nil || installed.CertificateID != renewed {
		t.Fatalf("installed certificate %+v, %v, want %s", installed, err, renewed)
	}
	if _, err := standinghome.LoadSignedService(resolvedHome(t, home), world.teamID); err != nil {
		t.Fatalf("the binding after the replacement: %v", err)
	}
	status, err := executeWorkspaceStatus(ctx, resolvedHome(t, home), 50)
	if err != nil || status.Workspace.Alias != "seat" {
		t.Fatalf("status under the renewed certificate: %+v, %v", status, err)
	}
}

// An install interrupted while the certificate was still in the atomic
// writer's staging file is completed by the same command: the staging file
// is not another team's certificate.
func TestIDTeamInstallCertCompletesAnInstallInterruptedWhileStaging(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	file := filepath.Join(canonicalDir(t), "seat.pem")
	if err := awid.SaveTeamCertificate(file, cert); err != nil {
		t.Fatal(err)
	}
	home := pinnedSeat(t, world.stack.RegistryURL, key)
	saveAdmittedCertificate = func(path string, cert *awid.TeamCertificate) error {
		encoded, err := awid.EncodeTeamCertificateFile(cert)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), ".tmp.4242"), encoded, 0o600); err != nil {
			return err
		}
		return errors.New("interrupted while staging")
	}
	_, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
	saveAdmittedCertificate = awid.SaveTeamCertificate
	if err == nil {
		t.Fatal("the interrupted install reported success")
	}
	if state, err := awconfig.ReadCredentialState(home); err != nil || state.Marker == nil || state.Committed() {
		t.Fatalf("after the interruption, credential state %+v, %v; want an update in progress", state, err)
	}

	out, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
	if err != nil || out.Status != "installed" {
		t.Fatalf("the same install again: %+v, %v", out, err)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil || state.Membership(world.teamID) == nil {
		t.Fatalf("membership after completion: %+v, %v", state, err)
	}
	if credentials, err := awconfig.ReadCredentialState(home); err != nil || (credentials.Marker != nil && !credentials.Committed()) {
		t.Fatalf("after completion, credential state %+v, %v", credentials, err)
	}
}

// A membership's recorded cert_path is where its certificate is, read as
// aw's stored-path reader reads it (including aw's .aw/ spelling): an exact
// rerun of that certificate, kept at a path other than the one install
// would choose, is already_installed and changes nothing, recorded spelling
// included, for a local and a global identity.
func TestIDTeamInstallCertRerunUsesTheRecordedPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	for _, c := range []struct {
		global   bool
		recorded string
	}{{false, "team-certs/kept.pem"}, {true, "team-certs/kept.pem"}, {false, ".aw/team-certs/kept.pem"}} {
		global, recorded := c.global, c.recorded
		key := newKey(t)
		fields := awid.TeamCertificateFields{Team: world.teamID, MemberDIDKey: didOf(key), Alias: "local-" + strings.Trim(strings.ReplaceAll(recorded, "/", "-"), ".-"), IdentityScope: awid.IdentityModeLocal}
		identity := awconfig.WorktreeIdentity{DID: didOf(key), RegistryURL: world.stack.RegistryURL}
		if global {
			fields.Alias, fields.IdentityScope = "global", awid.IdentityModeGlobal
			fields.MemberDIDAW = awid.ComputeStableID(key.Public().(ed25519.PublicKey))
			identity.StableID = fields.MemberDIDAW
		}
		cert, err := awid.SignTeamCertificate(world.teamKey, fields)
		if err != nil {
			t.Fatal(err)
		}
		if err := world.registry.RegisterCertificate(ctx, world.stack.RegistryURL, world.domain, world.team, cert, world.teamKey); err != nil {
			t.Fatal(err)
		}
		home := pinnedSeat(t, world.stack.RegistryURL, key)
		writeIdentity(t, home, identity)
		if err := os.MkdirAll(filepath.Join(home, "team-certs"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := awid.SaveTeamCertificate(filepath.Join(home, "team-certs", "kept.pem"), cert); err != nil {
			t.Fatal(err)
		}
		pin, err := awid.CanonicalRegistryServerOrigin(world.stack.RegistryURL)
		if err != nil {
			t.Fatal(err)
		}
		if err := awconfig.SaveTeamStateToIdentityHome(home, &awconfig.TeamState{ActiveTeam: world.teamID, Memberships: []awconfig.TeamMembership{{
			TeamID: world.teamID, Alias: fields.Alias, CertPath: recorded, RegistryURL: pin, JoinedAt: "2026-11-30T00:00:00Z",
		}}}); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(canonicalDir(t), "given.pem")
		if err := awid.SaveTeamCertificate(file, cert); err != nil {
			t.Fatal(err)
		}
		// The home was written by hand, so aw's credential locks are taken
		// for the first time here, which creates their files (§3.1 entries);
		// every record must be unchanged.
		for _, lock := range []string{"credential-update.lock", "credential-reader.lock"} {
			if err := os.WriteFile(filepath.Join(home, lock), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		before := homeFiles(t, home)

		out, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
		if err != nil || out.Status != "already_installed" {
			t.Fatalf("global=%v %s: rerun at the recorded path: %+v, %v", global, recorded, out, err)
		}
		wantUnchanged(t, home, before)
	}
}

// --force replaces only this membership's own certificate under team-certs:
// a recorded cert_path naming another record of the home, or another
// membership's certificate, is refused even with --force, and the home is
// left as it was.
func TestIDTeamFetchCertForceStaysOnTheMembershipsCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	pin, err := awid.CanonicalRegistryServerOrigin(world.stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	other := awid.BuildTeamID(world.domain, "other")
	otherCert, err := awid.SignTeamCertificate(newKey(t), awid.TeamCertificateFields{Team: other, MemberDIDKey: didOf(newKey(t)), Alias: "seat", IdentityScope: awid.IdentityModeGlobal})
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct {
		name     string
		recorded string
	}{
		{"another record of the home", "identity.yaml"},
		{"another membership's certificate", awconfig.TeamCertificateRelativePath(other)},
	} {
		alias := fmt.Sprintf("seat%d", i)
		t.Run(c.name, func(t *testing.T) {
			key := newKey(t)
			didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
			out, err := executeTeamAddMember(ctx, resolvedHome(t, world.controllerHome(t)), teamAddMemberRequest{
				Team: world.team, Namespace: world.domain, DID: didOf(key), Name: alias, Global: true, DIDAW: didAW, Registry: world.stack.RegistryURL,
			}, world.stack.TXTResolver())
			if err != nil {
				t.Fatalf("add-member: %v", err)
			}
			home := pinnedSeat(t, world.stack.RegistryURL, key)
			writeIdentity(t, home, awconfig.WorktreeIdentity{DID: didOf(key), StableID: didAW, RegistryURL: world.stack.RegistryURL})
			if _, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(home, other, otherCert); err != nil {
				t.Fatal(err)
			}
			if err := awconfig.SaveTeamStateToIdentityHome(home, &awconfig.TeamState{ActiveTeam: world.teamID, Memberships: []awconfig.TeamMembership{
				{TeamID: world.teamID, Alias: alias, CertPath: c.recorded, RegistryURL: pin},
				{TeamID: other, Alias: "seat", CertPath: awconfig.TeamCertificateRelativePath(other), RegistryURL: pin},
			}}); err != nil {
				t.Fatal(err)
			}
			for _, lock := range []string{"credential-update.lock", "credential-reader.lock"} {
				if err := os.WriteFile(filepath.Join(home, lock), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before := homeFiles(t, home)

			_, err = executeTeamFetchCert(ctx, resolvedHome(t, home), world.domain, world.team, out.CertificateID, true, world.stack.TXTResolver())
			if refusalCode(err) != "certificate_conflict" {
				t.Fatalf("fetch --force onto %s: %v (code %q), want certificate_conflict", c.recorded, err, refusalCode(err))
			}
			wantUnchanged(t, home, before)
		})
	}
}

// install-cert's conflict does not name fetch-cert's --force.
func TestIDTeamInstallCertConflictNamesNoForeignFlag(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	key := newKey(t)
	home := pinnedSeat(t, world.stack.RegistryURL, key)
	for i, alias := range []string{"first", "second"} {
		file := filepath.Join(canonicalDir(t), alias+".pem")
		if err := awid.SaveTeamCertificate(file, world.admit(t, ctx, alias, key)); err != nil {
			t.Fatal(err)
		}
		_, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
		if i == 0 && err != nil {
			t.Fatalf("first install: %v", err)
		}
		if i == 1 && (refusalCode(err) != "certificate_conflict" || strings.Contains(err.Error(), "--force")) {
			t.Fatalf("install-cert conflict: %v", err)
		}
	}
}

// Where a certificate is kept is decided by the filesystem's identity of the
// file, not by how teams.yaml spells its path: two names for one file (here
// hard links, which every filesystem has; a case-insensitive volume gives
// the same with case) are one destination.
func TestIDTeamInstallCertComparesDestinationsAsFiles(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	pin, err := awid.CanonicalRegistryServerOrigin(world.stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	other := awid.BuildTeamID(world.domain, "other")
	certs := filepath.FromSlash("team-certs")
	globalSeat := func(t *testing.T, alias string) (string, *awid.TeamCertificate, string) {
		key := newKey(t)
		didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
		cert, err := awid.SignTeamCertificate(world.teamKey, awid.TeamCertificateFields{
			Team: world.teamID, MemberDIDKey: didOf(key), MemberDIDAW: didAW, Alias: alias, IdentityScope: awid.IdentityModeGlobal,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := world.registry.RegisterCertificate(ctx, world.stack.RegistryURL, world.domain, world.team, cert, world.teamKey); err != nil {
			t.Fatal(err)
		}
		home := pinnedSeat(t, world.stack.RegistryURL, key)
		writeIdentity(t, home, awconfig.WorktreeIdentity{DID: didOf(key), StableID: didAW, RegistryURL: world.stack.RegistryURL})
		if err := os.MkdirAll(filepath.Join(home, certs), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, lock := range []string{"credential-update.lock", "credential-reader.lock"} {
			if err := os.WriteFile(filepath.Join(home, lock), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		file := filepath.Join(canonicalDir(t), alias+".pem")
		if err := awid.SaveTeamCertificate(file, cert); err != nil {
			t.Fatal(err)
		}
		return home, cert, file
	}
	record := func(t *testing.T, home string, memberships ...awconfig.TeamMembership) {
		if err := awconfig.SaveTeamStateToIdentityHome(home, &awconfig.TeamState{ActiveTeam: memberships[0].TeamID, Memberships: memberships}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("a local home holding its certificate under two names", func(t *testing.T) {
		key := newKey(t)
		cert := world.admit(t, ctx, "linked", key)
		home := pinnedSeat(t, world.stack.RegistryURL, key)
		if err := os.MkdirAll(filepath.Join(home, certs), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, lock := range []string{"credential-update.lock", "credential-reader.lock"} {
			if err := os.WriteFile(filepath.Join(home, lock), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		file := filepath.Join(canonicalDir(t), "linked.pem")
		if err := awid.SaveTeamCertificate(file, cert); err != nil {
			t.Fatal(err)
		}
		own := awconfig.TeamCertificateRelativePath(world.teamID)
		if err := awid.SaveTeamCertificate(filepath.Join(home, filepath.FromSlash(own)), cert); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(home, filepath.FromSlash(own)), filepath.Join(home, certs, "alias.pem")); err != nil {
			t.Fatal(err)
		}
		record(t, home, awconfig.TeamMembership{TeamID: world.teamID, Alias: "linked", CertPath: "team-certs/alias.pem", RegistryURL: pin})
		before := homeFiles(t, home)
		// Two entries for one certificate would leave the old certificate
		// under the other name after a renewal, so a local home with them
		// is refused before anything is written.
		_, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
		if refusalCode(err) != "certificate_conflict" {
			t.Fatalf("install with the certificate under two names: %v (code %q), want certificate_conflict", err, refusalCode(err))
		}
		wantUnchanged(t, home, before)
	})
	t.Run("a local rerun spelling its own entry in another case, where the volume ignores case", func(t *testing.T) {
		key := newKey(t)
		cert := world.admit(t, ctx, "cased-local", key)
		home := pinnedSeat(t, world.stack.RegistryURL, key)
		for _, lock := range []string{"credential-update.lock", "credential-reader.lock"} {
			if err := os.WriteFile(filepath.Join(home, lock), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		file := filepath.Join(canonicalDir(t), "cased-local.pem")
		if err := awid.SaveTeamCertificate(file, cert); err != nil {
			t.Fatal(err)
		}
		own := awconfig.TeamCertificateRelativePath(world.teamID)
		if err := awid.SaveTeamCertificate(filepath.Join(home, filepath.FromSlash(own)), cert); err != nil {
			t.Fatal(err)
		}
		upper := "team-certs/" + strings.ToUpper(filepath.Base(own))
		if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(upper))); err != nil {
			t.Skip("this volume distinguishes case")
		}
		record(t, home, awconfig.TeamMembership{TeamID: world.teamID, Alias: "cased-local", CertPath: upper, RegistryURL: pin})
		before := homeFiles(t, home)
		out, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
		if err != nil || out.Status != "already_installed" {
			t.Fatalf("case-only rerun: %+v, %v", out, err)
		}
		wantUnchanged(t, home, before)
	})
	t.Run("a destination another membership uses, under another name", func(t *testing.T) {
		home, cert, _ := globalSeat(t, "shared")
		theirs := awconfig.TeamCertificateRelativePath(other)
		if err := os.WriteFile(filepath.Join(home, filepath.FromSlash(theirs)), []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(home, filepath.FromSlash(theirs)), filepath.Join(home, certs, "mine.pem")); err != nil {
			t.Fatal(err)
		}
		record(t, home,
			awconfig.TeamMembership{TeamID: world.teamID, Alias: "shared", CertPath: "team-certs/mine.pem", RegistryURL: pin},
			awconfig.TeamMembership{TeamID: other, Alias: "shared", CertPath: theirs, RegistryURL: pin})
		before := homeFiles(t, home)
		_, err := executeTeamFetchCert(ctx, resolvedHome(t, home), world.domain, world.team, cert.CertificateID, true, world.stack.TXTResolver())
		if refusalCode(err) != "certificate_conflict" {
			t.Fatalf("fetch --force onto another membership's file: %v (code %q), want certificate_conflict", err, refusalCode(err))
		}
		wantUnchanged(t, home, before)
	})
	t.Run("another membership's file in another case, where the volume ignores case", func(t *testing.T) {
		home, cert, _ := globalSeat(t, "cased")
		theirs := awconfig.TeamCertificateRelativePath(other)
		if err := os.WriteFile(filepath.Join(home, filepath.FromSlash(theirs)), []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		upper := "team-certs/" + strings.ToUpper(filepath.Base(theirs))
		if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(upper))); err != nil {
			t.Skip("this volume distinguishes case; the hard-link case covers the same check")
		}
		record(t, home,
			awconfig.TeamMembership{TeamID: world.teamID, Alias: "cased", CertPath: upper, RegistryURL: pin},
			awconfig.TeamMembership{TeamID: other, Alias: "cased", CertPath: theirs, RegistryURL: pin})
		before := homeFiles(t, home)
		_, err := executeTeamFetchCert(ctx, resolvedHome(t, home), world.domain, world.team, cert.CertificateID, true, world.stack.TXTResolver())
		if refusalCode(err) != "certificate_conflict" {
			t.Fatalf("fetch --force onto another membership's file in another case: %v (code %q), want certificate_conflict", err, refusalCode(err))
		}
		wantUnchanged(t, home, before)
	})
	t.Run("distinct files for two memberships", func(t *testing.T) {
		home, cert, file := globalSeat(t, "distinct")
		otherCert, err := awid.SignTeamCertificate(newKey(t), awid.TeamCertificateFields{Team: other, MemberDIDKey: cert.MemberDIDKey, MemberDIDAW: cert.MemberDIDAW, Alias: "distinct", IdentityScope: awid.IdentityModeGlobal})
		if err != nil {
			t.Fatal(err)
		}
		theirs, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(home, other, otherCert)
		if err != nil {
			t.Fatal(err)
		}
		record(t, home, awconfig.TeamMembership{TeamID: other, Alias: "distinct", CertPath: theirs, RegistryURL: pin})
		out, err := executeTeamInstallCert(ctx, resolvedHome(t, home), file, world.stack.TXTResolver())
		if err != nil || out.Status != "installed" {
			t.Fatalf("install beside another membership's distinct file: %+v, %v", out, err)
		}
		if kept, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(home, other); err != nil || kept.CertificateID != otherCert.CertificateID {
			t.Fatalf("the other membership's certificate after the install: %+v, %v", kept, err)
		}
	})
}
