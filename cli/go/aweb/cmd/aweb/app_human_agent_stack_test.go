package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// joinWithApp makes the standing home home a member of w's team bound to
// its service, as connect leaves a member, and installs w's app in it: a
// global member under its own did:aw id, or a local seat when id is empty.
func (w *roleHolderWorld) joinWithApp(t *testing.T, ctx context.Context, home standinghome.Home, id, alias string) *awid.TeamCertificate {
	t.Helper()
	key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	fields := awid.TeamCertificateFields{Team: w.teamID, MemberDIDKey: didOf(key), Alias: alias, IdentityScope: awid.IdentityModeLocal}
	if id != "" {
		fields.MemberDIDAW, fields.IdentityScope = id, awid.IdentityModeGlobal
	}
	cert, err := awid.SignTeamCertificate(w.teamKey, fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registry.RegisterCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, cert, w.teamKey); err != nil {
		t.Fatalf("register %s's certificate: %v", alias, err)
	}
	certPath, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(home.Root, w.teamID, cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveTeamStateToIdentityHome(home.Root, &awconfig.TeamState{ActiveTeam: w.teamID, Memberships: []awconfig.TeamMembership{{
		TeamID: w.teamID, Alias: alias, CertPath: certPath, RegistryURL: w.stack.RegistryURL, JoinedAt: "2026-12-22T00:00:00Z",
	}}}); err != nil {
		t.Fatal(err)
	}
	connectMember(t, ctx, w.stack.ServerURL, key, cert)
	bindHome(t, home.Root, w.teamID, alias, w.stack.ServerURL)
	w.run(t, home, "plugin", "install", w.appOrigin).must(t)
	return cert
}

// An agent certified directly by a human runs a session action for that
// human with aweb alone, on the real registry and server: the agent's home
// is made by the real exchange (person -> machine), the start carries the
// agent's team-auth and its chain, and the session's holder is the human.
// An agent under an agent starts nothing, and says what works instead.
func TestAnAgentRunsASessionActionForItsHumanOnTheRealStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newRoleHolderWorld(t, ctx, func(origin, humanOrigin string) []byte { return sessionManifest(t, origin, humanOrigin) })
	w.human.HandleFunc("/installations/", w.app.session)

	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	machine = resolvedHome(t, machine.Root)
	machineCert := w.joinWithApp(t, ctx, machine, machineID, "laptop")
	installed, err := standinghome.LoadInstalledChain(machine.Root)
	if err != nil || installed == nil {
		t.Fatalf("the machine's installed chain: %v", err)
	}
	chain, err := awid.EncodeIDChainHeader(installed)
	if err != nil {
		t.Fatal(err)
	}

	scope := map[string]any{"installation_id": w.installationID, "role": "fixture.owner", "principal": w.principal}
	w.app.mu.Lock()
	w.app.requester, w.app.chain, w.app.purpose, w.app.scope = machineCert, chain, "session", scope
	w.app.answer = map[string]any{
		"purpose": "session", "session_id": "s1", "csrf_token": "csrf", "scope": scope,
		"expires_at": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
	}
	w.app.mu.Unlock()
	t.Setenv(standinghome.EnvVar, "")
	run := func(home standinghome.Home) (commandRun, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := runCLI([]string{"--identity-home", home.Root, "--json", "app", "human", "fixture", "change-set", "--change_id", "c1"}, &stdout, &stderr)
		var refused struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(stdout.Bytes(), &refused)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}, refused.Error.Code
	}

	out, _ := run(machine)
	var answer map[string]any
	if err := json.Unmarshal(out.stdout, &answer); out.exit != 0 || err != nil || answer["state"] != "ready" {
		t.Fatalf("the agent's action: exit %d (the app refused %q)\n%s\n%s", out.exit, w.app.refusal, out.stdout, out.stderr)
	}
	if !strings.Contains(string(out.stderr), "Requesting as "+machineID+" for the holder "+w.principal) {
		t.Fatalf("the agent did not say for whom it asks:\n%s", out.stderr)
	}

	// An agent under the machine is an agent under an agent: it starts
	// nothing for anybody.
	seat := w.person.seatUnderMachine(t, ctx, machine, machineID)
	w.joinWithApp(t, ctx, seat, "", "seat")
	starts := len(w.app.starts)
	out, code := run(seat)
	if code != "requester_missing" || !strings.Contains(string(out.stdout), "run it as the holder yourself: aweb app human fixture --app-home") || len(w.app.starts) != starts {
		t.Fatalf("an agent under an agent: code %q, %d starts\n%s", code, len(w.app.starts)-starts, out.stdout)
	}
}
