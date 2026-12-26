package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// permanentAppsWorld is a team with a declared permanent agent, whose custody
// runs, and an app that the team's admin installs at another home.
type permanentAppsWorld struct {
	*ownerActWorld
	calls     *workspaceApp
	resident  standinghome.Home
	lifecycle permanentRunOwner
	binding   permanentRunBinding
}

func newPermanentAppsWorld(t *testing.T, ctx context.Context) permanentAppsWorld {
	helper := buildCustodyCompanion(t, ctx)
	w := newOwnerActWorldIn(t, ctx, 2, false, func(origin string) []byte { return hookedManifest(t, origin, "1.0.0") }, newPermanentTestTeamWith)
	calls := &workspaceApp{}
	w.app.handle(calls)

	person, personKey, _ := registeredMember(t, ctx, w.teamWorld, "boss", "human")
	signed, err := standinghome.LoadSignedService(person, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	owner := idHolder{id: signed.Identity.StableID, didKey: didOf(personKey), key: personKey, chain: signed.Chain}
	issuer := seatBindingMembershipWorld{
		person:  personWorld{Resolver: w.stack.TXTResolver()},
		binding: seatBinding{Issuer: seatBindingIssuer{RegistryURL: w.stack.RegistryURL, Domain: w.domain}},
	}
	agent := issuer.registeredUnder(t, ctx, owner)
	resident := permanentTestResident(t, w.teamWorld, agent, "keeper")
	socket := socketPath(t)
	startCustodyCompanion(t, ctx, helper, resident, w.teamID, socket, w.env)
	selection := permanentResidentSelection{Home: resident, OwnerDID: owner.id, OwnerCertificate: signed.Certificate,
		CustodySocket: socket, CustodyServiceID: custodyServiceID(t, ctx, socket), CustodyServiceURL: w.stack.ServerURL}
	lifecycle := permanentRunOwner{resolver: w.stack.TXTResolver(), actorDID: owner.id, lookup: func(id, team string) (permanentResidentSelection, error) {
		if id == agent.id && team == w.teamID {
			return selection, nil
		}
		return permanentResidentSelection{}, fmt.Errorf("no protected selection for %s in %s", id, team)
	}}
	record, err := awid.SignOrganisationRecord(map[string]any{
		"v": 1, "domain": w.domain, "issuer": w.stack.RegistryURL, "definition_commit": strings.Repeat("1", 40),
		"every_agent_answers_to_a_person": true, "admin_team_id": w.teamID,
		"teams": []any{map[string]any{"team_id": w.teamID, "machine_ids": []any{}, "operations": []any{},
			"permanent_agents": []any{map[string]any{"did_aw": agent.id, "owner_did_aw": owner.id}}}},
	}, w.domain, w.stack.RegistryURL, w.namespaceKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.registry.CreateOrganisationRecordAt(ctx, w.stack.RegistryURL, w.domain, record, w.namespaceKey); err != nil {
		t.Fatal(err)
	}
	var prepared struct {
		Binding permanentRunBinding `json:"binding"`
	}
	if err := invokePermanentRun(ctx, lifecycle, "prepare", permanentRunDeclaration{
		Organization: w.domain, TeamID: w.teamID, Name: "keeper", Soul: "keeper", OwnerDID: owner.id,
	}, &prepared); err != nil {
		t.Fatal(err)
	}
	return permanentAppsWorld{ownerActWorld: w, calls: calls, resident: resident, lifecycle: lifecycle, binding: prepared.Binding}
}

// custodyServiceID is the ID that the custody on socket gives itself, as the
// owner of a run learns it when it starts one.
func custodyServiceID(t *testing.T, ctx context.Context, socket string) string {
	t.Helper()
	client := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var status struct {
		ServiceID string `json:"service_id"`
	}
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil || status.ServiceID == "" {
		t.Fatalf("the custody named no service: %v", err)
	}
	return status.ServiceID
}

// start mints the grant of the agent's n-th run by the step of a start that
// does it, without the end of the runs before: they are compared here.
func (w permanentAppsWorld) start(t *testing.T, n int) (permanentRunMint, permanentRunResult) {
	t.Helper()
	run := permanentRunMint{permanentRunRequest: permanentRunRequest{
		Binding: w.binding, RunID: fmt.Sprintf("95f3eec0-9b4e-4874-ae72-%012d", n), RuntimeHome: canonicalDir(t),
	}}
	run.GrantHome = run.grantHome()
	result, err := w.lifecycle.mint(w.ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	return run, result
}

// worker runs a command of the agent on its run's grant.
func (w permanentAppsWorld) worker(t *testing.T, run permanentRunMint, args ...string) hookRun {
	t.Helper()
	out := runAweb(t, w.ctx, w.client, canonicalDir(t), "http://127.0.0.1:1", w.env,
		append([]string{"--json", "--identity-home", run.GrantHome, "--team", w.teamID}, args...)...)
	var refused struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(out.stdout, &refused)
	return hookRun{awebRun: out, code: refused.Error.Code}
}

// What the team's admin installed, the team's permanent agent uses on its run,
// with nothing installed or approved in the agent's own home (aweb-aeld.107).
func TestAPermanentAgentUsesItsTeamsApps(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	w := newPermanentAppsWorld(t, ctx)
	read := []string{"fixture", "workspace-read", "--page_id", "p1"}
	before, _ := w.start(t, 1)
	w.worker(t, before, read...).refused(t, "app_tool_denied")

	w.run(t, w.owner, "plugin", "install", w.appOrigin).must(t)
	// An app installed later is there from the agent's next start.
	w.worker(t, before, read...).refused(t, "app_tool_denied")
	first, minted := w.start(t, 2)
	second, others := w.start(t, 3)
	for _, run := range []permanentRunMint{first, second} {
		if out := w.worker(t, run, read...).must(t); strings.TrimSpace(string(out.stdout)) != `{"page":"p1"}` {
			t.Fatalf("the agent printed %s, not the app's answer", out.stdout)
		}
	}
	// The app knows the agent as the same member on every run.
	seen := w.calls.requests()
	if len(seen) != 2 {
		t.Fatalf("the app received %d requests, want one of each run", len(seen))
	}
	for _, request := range seen {
		cert, err := awid.DecodeTeamCertificateHeader(request.Header.Get("X-AWID-Team-Certificate"))
		if err != nil || cert.MemberDIDAW != w.binding.ResidentDID || request.Header.Get("X-AWEB-DID-AW") != w.binding.ResidentDID {
			t.Fatalf("the app saw %+v (%v), not the agent", cert, err)
		}
	}
	for _, own := range []string{pluginsDir, appApprovalsFile} {
		if _, err := os.Stat(filepath.Join(w.resident.Root, own)); !os.IsNotExist(err) {
			t.Fatalf("the agent's own home holds %s: %v", own, err)
		}
	}
	// A mint repeated after a lost answer keeps the run's grant and its apps.
	if again, err := w.lifecycle.mint(ctx, first); err != nil || again.GrantID != minted.GrantID {
		t.Fatalf("the repeated mint: %+v, %v", again, err)
	}
	w.worker(t, first, read...).must(t)

	// A grant that is handed out by hand gets no app by an installation alone.
	byHand := seatPath(t)
	handed, err := executeGrantMint(ctx, w.resident, w.teamID, grantMintRequest{
		Scopes: []string{"mail.read"}, TTL: 5 * time.Minute, Out: byHand,
	}, w.stack.TXTResolver())
	if err != nil || len(handed.Apps) != 0 {
		t.Fatalf("a grant minted by hand holds %+v (%v)", handed.Apps, err)
	}

	// The app serves another manifest than the approved one: the start goes on
	// without the app. The runs that have it keep the approved tools.
	w.app.publish(hookedManifest(t, w.appOrigin, "2.0.0"))
	without, _ := w.start(t, 4)
	w.worker(t, without, read...).refused(t, "app_tool_denied")
	w.worker(t, second, read...).must(t)

	// Once its run has ended, the old grant calls nothing.
	reached := len(w.calls.requests())
	if _, err := w.lifecycle.release(ctx, permanentRunRelease{permanentRunRequest: first.permanentRunRequest, GrantID: minted.GrantID}); err != nil {
		t.Fatal(err)
	}
	// Its apps leave the agent's home with it; those of a live run stay.
	for run, kept := range map[string]bool{minted.GrantID: false, others.GrantID: true} {
		if _, err := os.Stat(filepath.Join(w.resident.Root, "grants", run, "app-tools.json")); os.IsNotExist(err) == kept {
			t.Fatalf("the apps of run %s, whose stay should be %v: %v", run, kept, err)
		}
	}
	if out := w.worker(t, first, read...); out.exit == 0 {
		t.Fatalf("a released run called the app: %s", out.stdout)
	}
	// Nor does a running one call an app that the team uninstalled.
	w.run(t, w.owner, "plugin", "uninstall", "fixture").must(t)
	w.worker(t, second, read...).refused(t, "app_installation_inactive")
	if now := len(w.calls.requests()); now != reached {
		t.Fatalf("a refused call reached the app: %d requests, then %d", reached, now)
	}
}
