package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/signaturewire"
	"github.com/awebai/aw/internal/standinghome"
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
	origin := strings.TrimSuffix(world.stack.ServerURL, "/api")
	timestamp := time.Now().UTC().Format(time.RFC3339)
	payload := map[string]any{
		"operation":    "team_service_register",
		"awid_team_id": world.teamID,
		"service_url":  origin,
		"dry_run":      false,
		"timestamp":    timestamp,
	}
	canonical, err := awid.CanonicalJSONValue(payload)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"awid_team_id":         world.teamID,
		"service_url":          origin,
		"dry_run":              false,
		"timestamp":            timestamp,
		"controller_signature": signaturewire.SignStd(world.teamKey, []byte(canonical)),
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(world.stack.ServerURL+"/api/v1/teams/service-register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("register the team with the service: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var detail bytes.Buffer
		_, _ = detail.ReadFrom(resp.Body)
		t.Fatalf("register the team with the service: %d %s", resp.StatusCode, detail.String())
	}
	world.publishServer(t, ctx, world.stack.ServerURL)
	return &serviceTeam{teamWorld: world}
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
