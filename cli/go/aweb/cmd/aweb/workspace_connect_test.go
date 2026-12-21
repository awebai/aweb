package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// serviceTeam is a team world whose team the real aweb server has admitted.
type serviceTeam struct {
	*teamWorld
}

// newServiceTeam serves the stack's aweb API under the mount /api at
// localhost, registers the team with that service, signed by the team key as
// aw's id team register signs it (cli/go/cmd/aw/id_team.go
// executeTeamRegisterWithTarget at 8a93651be7), and publishes the team's
// server record naming the mounted base.
func newServiceTeam(t *testing.T, ctx context.Context) *serviceTeam {
	t.Helper()
	world := newTeamWorld(t, ctx, "AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api")
	if !strings.HasSuffix(world.stack.ServerURL, "/api") || !strings.Contains(world.stack.ServerURL, "//localhost:") {
		t.Fatalf("server %s is not the mounted localhost base", world.stack.ServerURL)
	}
	registerTeamService(t, world.stack.ServerURL, world.teamID, world.teamKey)
	world.publishServer(t, ctx, world.stack.ServerURL)
	return &serviceTeam{teamWorld: world}
}

// registerTeamService registers teamID with the service at the mounted
// serverURL, signed by the team key as aw's id team register signs it.
func registerTeamService(t *testing.T, serverURL, teamID string, teamKey ed25519.PrivateKey) {
	t.Helper()
	origin := strings.TrimSuffix(serverURL, "/api")
	timestamp := time.Now().UTC().Format(time.RFC3339)
	payload := map[string]any{
		"operation":    "team_service_register",
		"awid_team_id": teamID,
		"service_url":  origin,
		"dry_run":      false,
		"timestamp":    timestamp,
	}
	canonical, err := awid.CanonicalJSONValue(payload)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"awid_team_id":         teamID,
		"service_url":          origin,
		"dry_run":              false,
		"timestamp":            timestamp,
		"controller_signature": signaturewire.SignStd(teamKey, []byte(canonical)),
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(serverURL+"/v1/teams/service-register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("register the team with the service: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var detail bytes.Buffer
		_, _ = detail.ReadFrom(resp.Body)
		t.Fatalf("register the team with the service: %d %s", resp.StatusCode, detail.String())
	}
}

// publishServer publishes the team's server record, signed by the team key,
// naming serverURL.
func (w *teamWorld) publishServer(t *testing.T, ctx context.Context, serverURL string) {
	t.Helper()
	// A later record must be strictly newer, at whole seconds.
	w.serverRecords++
	record := awid.NewTeamServerRecord(w.teamID, didOf(w.teamKey), serverURL, time.Now().Add(time.Duration(w.serverRecords)*time.Second))
	signature, err := awid.SignTeamServerRecord(w.teamKey, record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.registry.PublishTeamServerRecord(ctx, w.stack.RegistryURL, w.domain, w.team, record, signature); err != nil {
		t.Fatalf("publish the team server record: %v", err)
	}
}

// seat admits a local member and returns its standing home and key, with the
// membership pinned to the team's registry.
func (w *serviceTeam) seat(t *testing.T, ctx context.Context, alias string) (string, ed25519.PrivateKey) {
	t.Helper()
	key := newKey(t)
	cert := w.admit(t, ctx, alias, key)
	return memberHome(t, w.stack.RegistryURL, w.teamID, alias, key, cert), key
}

// A member connects to its team's service at the mounted base its verified
// team server record names: the server admits it, and the home then holds the
// binding aw writes on connect, which the shared reader
// standinghome.LoadService accepts for every later signed request.
func TestWorkspaceConnectBindsTheHomeToItsTeamsService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	home, _ := world.seat(t, ctx, "seat")

	out, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), world.stack.ServerURL, world.teamID, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if out.Status != "connected" || out.TeamID != world.teamID || out.Alias != "seat" || out.WorkspaceID == "" {
		t.Fatalf("connect %+v, want seat connected to %s with a workspace", out, world.teamID)
	}
	service, err := standinghome.LoadService(resolvedHome(t, home), world.teamID)
	if err != nil {
		t.Fatalf("the connected home's binding: %v", err)
	}
	base, _, err := awid.CanonicalTeamServerURL(world.stack.ServerURL)
	if err != nil {
		t.Fatal(err)
	}
	if service.Base != base || !awid.SameRegistryOrigin(service.Registry, world.stack.RegistryURL) {
		t.Fatalf("binding %+v, want %s pinned to %s", service, base, world.stack.RegistryURL)
	}
}

// Without --service, connect takes the service from the team's verified
// server record: the one place that names the team's choice, and the one
// --service would have to equal anyway (aweb-aegn.14).
func TestWorkspaceConnectTakesTheServiceFromTheVerifiedRecord(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	home, _ := world.seat(t, ctx, "seat")

	out, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), "", world.teamID, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("connect without --service: %v", err)
	}
	base, _, err := awid.CanonicalTeamServerURL(world.stack.ServerURL)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != "connected" || out.TeamID != world.teamID || out.AwebURL != base {
		t.Fatalf("connect %+v, want %s connected at %s", out, world.teamID, base)
	}
	service, err := standinghome.LoadService(resolvedHome(t, home), world.teamID)
	if err != nil {
		t.Fatalf("the connected home's binding: %v", err)
	}
	if service.Base != base {
		t.Fatalf("binding %+v, want %s", service, base)
	}
}

// Without --service and with no published server record, connect says there
// is no verified service for the team, and sends nothing.
func TestWorkspaceConnectWithoutARecordSaysNoServiceIsVerified(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx)
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	home := memberHome(t, world.stack.RegistryURL, world.teamID, "seat", key, cert)

	_, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), "", world.teamID, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "no team server record is published for "+world.teamID) {
		t.Fatalf("connect without --service or record: %v, want no verified service", err)
	}
	wantUnbound(t, home)
}

// candidateService is a service at localhost that counts what it receives.
func candidateService(t *testing.T) (string, func() int32) {
	t.Helper()
	server, requests := countingServer(t)
	return strings.Replace(server.URL, "127.0.0.1", "localhost", 1), requests.Load
}

// wantUnbound checks the home holds no service binding.
func wantUnbound(t *testing.T, home string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(home, "workspace.yaml")); !os.IsNotExist(err) {
		t.Fatalf("a refused connect wrote workspace.yaml: %v", err)
	}
}

// --service must equal the verified record's base exactly, mount included:
// the same origin at another mount is refused, and the candidate receives
// nothing.
func TestWorkspaceConnectRefusesTheSameOriginAtAnotherMount(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	candidate, requests := candidateService(t)
	world.publishServer(t, ctx, candidate+"/api")
	home, _ := world.seat(t, ctx, "seat")

	_, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), candidate, world.teamID, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "verified team server record") {
		t.Fatalf("connect to %s: %v, want a refusal by the verified record", candidate, err)
	}
	if n := requests(); n != 0 {
		t.Fatalf("the refused candidate received %d requests", n)
	}
	wantUnbound(t, home)
}

// A service the team's record does not name is refused, and receives nothing.
func TestWorkspaceConnectRefusesAServiceTheTeamDidNotChoose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	candidate, requests := candidateService(t)
	home, _ := world.seat(t, ctx, "seat")

	_, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), candidate+"/api", world.teamID, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "verified team server record") {
		t.Fatalf("connect to %s/api: %v, want a refusal by the verified record", candidate, err)
	}
	if n := requests(); n != 0 {
		t.Fatalf("the refused candidate received %d requests", n)
	}
	wantUnbound(t, home)
}

// A home bound to one service is refused a connect to another before any
// request, and its binding is left as it was.
func TestWorkspaceConnectRefusesAHomeBoundToAnotherService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	candidate, requests := candidateService(t)
	world.publishServer(t, ctx, candidate+"/api")
	home, _ := world.seat(t, ctx, "seat")
	workspacePath := filepath.Join(home, "workspace.yaml")
	bound := &awconfig.WorktreeWorkspace{AwebURL: world.stack.ServerURL, Memberships: []awconfig.WorktreeMembership{{
		TeamID: world.teamID, Alias: "seat", WorkspaceID: "ws-earlier", CertPath: awconfig.TeamCertificateRelativePath(world.teamID),
	}}}
	if err := awconfig.SaveWorktreeWorkspaceTo(workspacePath, bound); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(workspacePath)
	if err != nil {
		t.Fatal(err)
	}

	_, err = executeWorkspaceConnect(ctx, resolvedHome(t, home), candidate+"/api", world.teamID, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "bound to another service") {
		t.Fatalf("connect to %s/api: %v, want a refusal by the existing binding", candidate, err)
	}
	if n := requests(); n != 0 {
		t.Fatalf("the refused candidate received %d requests", n)
	}
	after, err := os.ReadFile(workspacePath)
	if err != nil || string(after) != string(before) {
		t.Fatalf("the refused connect changed workspace.yaml: %v", err)
	}
}

// An update interrupted between its two writes is never read as a binding,
// and the same connect completes it.
func TestWorkspaceConnectCompletesAnInterruptedUpdate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	home, _ := world.seat(t, ctx, "seat")
	interrupted := errors.New("interrupted before workspace.yaml")
	saveConnectedWorkspace = func(string, *awconfig.WorktreeWorkspace) error { return interrupted }
	t.Cleanup(func() { saveConnectedWorkspace = awconfig.SaveWorktreeWorkspaceTo })

	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), world.stack.ServerURL, world.teamID, world.stack.TXTResolver()); !errors.Is(err, interrupted) {
		t.Fatalf("interrupted connect: %v", err)
	}
	if _, err := standinghome.LoadService(resolvedHome(t, home), world.teamID); err == nil || !strings.Contains(err.Error(), "mid-update") {
		t.Fatalf("the partial binding was read: %v", err)
	}

	saveConnectedWorkspace = awconfig.SaveWorktreeWorkspaceTo
	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), world.stack.ServerURL, world.teamID, world.stack.TXTResolver()); err != nil {
		t.Fatalf("the same connect again: %v", err)
	}
	if _, err := standinghome.LoadService(resolvedHome(t, home), world.teamID); err != nil {
		t.Fatalf("the completed binding: %v", err)
	}
}

// wantNothingWritten checks a refused connect left no binding and no
// credential update behind.
func wantNothingWritten(t *testing.T, home string) {
	t.Helper()
	for _, name := range []string{"workspace.yaml", "credential-update.json", "credential-generation.json"} {
		if _, err := os.Stat(filepath.Join(home, name)); !os.IsNotExist(err) {
			t.Fatalf("a refused connect wrote %s: %v", name, err)
		}
	}
}

// An identity and a membership that pin different registries are refused
// before anything is sent or written, by the binding reader's own rule.
func TestWorkspaceConnectRefusesCrossedRegistryPins(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	home, key := world.seat(t, ctx, "seat")
	writeIdentity(t, home, awconfig.WorktreeIdentity{DID: didOf(key), RegistryURL: "https://registry.elsewhere.example"})

	_, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), world.stack.ServerURL, world.teamID, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "crossed") {
		t.Fatalf("crossed pins: %v, want the reader's crossed-registry refusal", err)
	}
	wantNothingWritten(t, home)
}

// A membership that already records another service is refused before any
// request, and is left as it was.
func TestWorkspaceConnectRefusesAMembershipBoundToAnotherService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	candidate, requests := candidateService(t)
	home, _ := world.seat(t, ctx, "seat")
	state, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership(world.teamID).AwebURL = candidate + "/api"
	if err := awconfig.SaveTeamStateToIdentityHome(home, state); err != nil {
		t.Fatal(err)
	}

	_, err = executeWorkspaceConnect(ctx, resolvedHome(t, home), world.stack.ServerURL, world.teamID, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "already records another service") {
		t.Fatalf("connect: %v, want the membership's recorded service to refuse it", err)
	}
	if n := requests(); n != 0 {
		t.Fatalf("the recorded service received %d requests", n)
	}
	after, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil || after.Membership(world.teamID).AwebURL != candidate+"/api" {
		t.Fatalf("the refused connect changed the membership: %v", err)
	}
	wantNothingWritten(t, home)
}

// The certificate stored where the membership names must be for that team;
// another team's certificate there is refused before anything is signed.
func TestWorkspaceConnectRefusesAnotherTeamsCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	home, key := world.seat(t, ctx, "seat")
	other, err := awid.SignTeamCertificate(world.teamKey, awid.TeamCertificateFields{
		Team: awid.BuildTeamID(world.domain, "other"), MemberDIDKey: didOf(key), Alias: "seat", IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	certPath, err := awconfig.TeamCertificatePathFromIdentityHome(home, world.teamID)
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveTeamCertificate(certPath, other); err != nil {
		t.Fatal(err)
	}

	_, err = executeWorkspaceConnect(ctx, resolvedHome(t, home), world.stack.ServerURL, world.teamID, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "is for team") {
		t.Fatalf("connect: %v, want the certificate's team to refuse it", err)
	}
	wantNothingWritten(t, home)
}

// A certificate replaced at the same path after the request was signed is
// not recorded as the binding: the selection checked before the request must
// still be the home's when the binding is written.
func TestWorkspaceConnectRefusesACertificateReplacedWhileConnecting(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newServiceTeam(t, ctx)
	home, key := world.seat(t, ctx, "seat")
	afterConnectSent = func() {
		replaced, err := awid.SignTeamCertificate(world.teamKey, awid.TeamCertificateFields{
			Team: world.teamID, MemberDIDKey: didOf(key), Alias: "seat", IdentityScope: awid.IdentityModeLocal,
		})
		if err != nil {
			t.Fatal(err)
		}
		certPath, err := awconfig.TeamCertificatePathFromIdentityHome(home, world.teamID)
		if err != nil {
			t.Fatal(err)
		}
		if err := awid.SaveTeamCertificate(certPath, replaced); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterConnectSent = nil })

	_, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), world.stack.ServerURL, world.teamID, world.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "changed while connecting") {
		t.Fatalf("connect: %v, want the replaced certificate refused", err)
	}
	if _, err := os.Stat(filepath.Join(home, "workspace.yaml")); !os.IsNotExist(err) {
		t.Fatalf("a binding was recorded for the replaced certificate: %v", err)
	}
	if _, err := standinghome.LoadService(resolvedHome(t, home), world.teamID); err == nil {
		t.Fatal("the home reads a binding after the refused connect")
	}
}
