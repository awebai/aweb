package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// revokedAgentWorld is an own-domain founding whose founder has added this
// machine: an agent ID registered under the founder in the founding's own
// domain, admitted to its admin team and connected to the team's server,
// which runs with member standing at the founding's registry.
type revokedAgentWorld struct {
	founded foundedWorld
	agent   standinghome.Home
	id      string
	certID  string
	teamID  string
}

func newRevokedAgentWorld(t *testing.T, ctx context.Context) revokedAgentWorld {
	t.Helper()
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	world := newFoundedWorld(t, ctx)
	service, resolver := world.stack.ServerURL, world.stack.TXTResolver()
	team := awid.BuildTeamID(world.domain, "admin")
	if err := serveTeam(ctx, team, service, true, resolver, founderTeamAuthority(world.home, resolver)); err != nil {
		t.Fatal(err)
	}
	selection, _ := selectedFounder(t, world)
	founder := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	founder.Terminal = func() error { return nil }
	founder.Confirm = func(string) (bool, error) { return true, nil }
	machine, err := executeMachineAdd(ctx, founder, selection.Registry, resolver)
	if err != nil || machine.Status != "added" || machine.HumanID != selection.ID {
		t.Fatalf("the founder adds this machine: %+v, %v", machine, err)
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	agent := resolvedHome(t, root)
	member, err := addTeamMember(ctx, teamAddMemberRequest{
		Team: "admin", Namespace: world.domain, DID: didKeyOfHome(t, agent), DIDAW: machine.ID, Name: "laptop", Global: true,
	}, resolver, founderTeamController(world.home, resolver))
	if err != nil {
		t.Fatalf("admit the machine: %v", err)
	}
	if _, err := executeTeamFetchCert(ctx, agent, world.domain, "admin", member.CertificateID, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(ctx, agent, service, team, resolver); err != nil {
		t.Fatal(err)
	}
	return revokedAgentWorld{founded: world, agent: agent, id: machine.ID, certID: member.CertificateID, teamID: team}
}

// revoke runs `aweb id revoke` as a person would, with no home selected.
func (w revokedAgentWorld) revoke(t *testing.T, args ...string) commandRun {
	t.Helper()
	previous := teamServiceResolver
	teamServiceResolver = w.founded.stack.TXTResolver()
	defer func() { teamServiceResolver = previous }()
	var stdout, stderr bytes.Buffer
	exit := runCLI(append(append([]string{"id", "revoke"}, args...), "--json"), &stdout, &stderr)
	return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
}

func (w revokedAgentWorld) key(t *testing.T) []byte {
	t.Helper()
	key, err := awid.LoadSigningKey(filepath.Join(w.agent.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// held is what the agent's key holds now: the member standing statement the
// registry issues for its team certificate, as a client that keeps it, and
// the invalidation handle the statement binds to that certificate.
func (w revokedAgentWorld) held(t *testing.T, ctx context.Context) (*awid.Client, string) {
	t.Helper()
	key := w.key(t)
	cert, standing, err := w.registry(t).FetchTeamCertificateStanding(ctx, w.founded.pin, w.founded.domain, "admin", w.certID, key)
	if err != nil || len(standing) == 0 {
		t.Fatalf("the agent's member standing: %s, %v", standing, err)
	}
	var statement struct{ Handle string }
	if err := json.Unmarshal(standing, &statement); err != nil || statement.Handle == "" {
		t.Fatalf("the agent's standing statement: %s, %v", standing, err)
	}
	client, err := awid.NewWithCertificate(w.founded.stack.ServerURL, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	client.SetMemberStandingSource(heldStanding{standing})
	return client, statement.Handle
}

// heldStanding is a statement kept from before, offered again and again.
type heldStanding struct{ statement json.RawMessage }

func (h heldStanding) Statements(context.Context) ([]json.RawMessage, error) {
	return []json.RawMessage{h.statement}, nil
}

// Renew keeps the statement: a thief's client asks the registry for nothing.
func (heldStanding) Renew() {}

// feed is every handle in the founding registry's revocation feed.
func (w revokedAgentWorld) feed(t *testing.T, ctx context.Context) []string {
	t.Helper()
	client := w.founded.stack.RegistryHTTPClient(t)
	var handles []string
	after := "0"
	for {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, w.founded.pin+"/v1/revocation-feed?after="+url.QueryEscape(after), nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		var page struct {
			Cut     string   `json:"cut"`
			Handles []string `json:"handles"`
		}
		err = json.NewDecoder(response.Body).Decode(&page)
		response.Body.Close()
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("the revocation feed: http %d, %v", response.StatusCode, err)
		}
		if len(page.Handles) == 0 {
			return handles
		}
		handles = append(handles, page.Handles...)
		after = page.Cut
	}
}

// registry is a client of the founding's registry, as the client selects it.
func (w revokedAgentWorld) registry(t *testing.T) *awid.RegistryClient {
	t.Helper()
	registry, err := registrysel.Client(w.founded.stack.TXTResolver(), w.founded.pin)
	if err != nil {
		t.Fatal(err)
	}
	return registry
}

// head is the agent ID's current certificate as its registry reports it.
func (w revokedAgentWorld) head(t *testing.T, ctx context.Context) string {
	t.Helper()
	registry := w.registry(t)
	head, err := idRevokeHead(ctx, idStatusAt(registry, w.founded.stack.TXTResolver(), w.founded.pin), w.founded.domain, w.id)
	if err != nil {
		t.Fatal(err)
	}
	return head
}

// The namespace root ends a stolen or lost agent key with `aweb id revoke
// --founder-home` (docs/id-certificates.md, "Revocation authority and
// cascade"; aweb-adyx.52): the registry revokes the ID, ends the standing of
// the team certificate it holds by putting that certificate's handle in its
// revocation feed, and the team's server, at the same registry, refuses the
// agent. A cutoff from the ID itself is refused backdate_forbidden; only the
// root moves the cutoff earlier, keeping the original revoked_at.
func TestTheRootRevokesAStolenAgentID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	w := newRevokedAgentWorld(t, ctx)
	resolver := w.founded.stack.TXTResolver()
	inbox := func() commandRun {
		return runCommandLine(t, resolver, w.agent.Root, "mail", "inbox", "--team", w.teamID)
	}
	if run := inbox(); run.exit != 0 {
		t.Fatalf("the agent before its revocation: exit %d; %s %s", run.exit, run.stdout, run.stderr)
	}
	// A thief's client keeps the statement it got while the key was good.
	thief, handle := w.held(t, ctx)
	team := func() error { return thief.Do(ctx, http.MethodGet, "/v1/workspaces/team", nil, nil) }
	if err := team(); err != nil {
		t.Fatalf("the agent's kept statement before its revocation: %v", err)
	}
	if slices.Contains(w.feed(t, ctx), handle) {
		t.Fatal("the agent's handle is in the feed before its revocation")
	}

	// The ID itself may revoke, but never from an earlier time.
	registry := w.registry(t)
	head := w.head(t, ctx)
	earlier := time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000000Z")
	if _, err := registry.RevokeIDCertificateAt(ctx, w.founded.pin, w.founded.domain, w.id, awid.KeySigner(w.key(t)), &head, &earlier); err == nil || !strings.Contains(err.Error(), "backdate_forbidden") {
		t.Fatalf("a cutoff signed by the ID itself: %v; want backdate_forbidden", err)
	}

	run := w.revoke(t, w.id, "--founder-home", w.founded.home, "--domain", w.founded.domain)
	if run.exit != 0 {
		t.Fatalf("revoke as the root: exit %d; %s %s", run.exit, run.stdout, run.stderr)
	}
	var revoked idRevokeOutput
	if err := json.Unmarshal(run.stdout, &revoked); err != nil {
		t.Fatalf("the revocation's answer: %v %s", err, run.stdout)
	}
	if revoked.ID != w.id || revoked.Domain != w.founded.domain || revoked.RevokedAt == "" || revoked.EffectiveFrom != revoked.RevokedAt {
		t.Fatalf("the revocation answered %+v", revoked)
	}
	if !slices.Contains(w.feed(t, ctx), handle) {
		t.Fatal("the revoked agent's team certificate handle is not in the feed")
	}
	if _, standing, err := registry.FetchTeamCertificateStanding(ctx, w.founded.pin, w.founded.domain, "admin", w.certID, w.key(t)); err == nil && len(standing) > 0 {
		t.Fatalf("the registry still gives the revoked agent standing: %s", standing)
	}
	// The ID's revocation ends the certificate's standing, not the
	// certificate: it is still active, with no revoked_at.
	status, err := registry.GetTeamCertificateStatus(ctx, w.founded.pin, w.founded.domain, "admin", w.certID)
	if err != nil || status.Status != "active" || status.RevokedAt != nil {
		t.Fatalf("the agent's team certificate after its ID's revocation: %+v, %v; want active and not revoked", status, err)
	}

	// The team's server, at the same registry, applies the feed on its own
	// clock: wait for it to refuse the kept statement, within a bound.
	deadline := time.Now().Add(60 * time.Second)
	for {
		err := team()
		if err != nil {
			if status, _ := awid.HTTPStatusCode(err); status != http.StatusForbidden || !strings.Contains(err.Error(), "standing was invalidated") {
				t.Fatalf("the revoked agent's kept statement: %v; want the server's refusal of invalidated standing", err)
			}
			t.Logf("the server refuses the revoked agent: %v", err)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the team's server still admits the revoked agent")
		}
		time.Sleep(time.Second)
	}
	if run := inbox(); run.exit == 0 {
		t.Fatalf("the agent's own client is still admitted: %s", run.stdout)
	} else {
		t.Logf("the agent's own client: %s", run.stdout)
	}

	// Only the root moves the cutoff, and only earlier.
	run = w.revoke(t, w.id, "--founder-home", w.founded.home, "--domain", w.founded.domain, "--cutoff", earlier)
	if run.exit != 0 {
		t.Fatalf("an earlier cutoff from the root: exit %d; %s %s", run.exit, run.stdout, run.stderr)
	}
	var corrected idRevokeOutput
	if err := json.Unmarshal(run.stdout, &corrected); err != nil {
		t.Fatal(err)
	}
	if corrected.RevokedAt != revoked.RevokedAt || corrected.EffectiveFrom != earlier {
		t.Fatalf("the corrected cutoff answered %+v; want revoked_at %s and effective_from %s", corrected, revoked.RevokedAt, earlier)
	}
}

// What a person gets wrong is refused before the founder home is opened or
// anything is signed.
func TestIDRevokeRefusesBeforeSigning(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	home := filepath.Join(canonicalDir(t), "founder")
	const target = "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w"
	for name, c := range map[string]struct {
		args []string
		says string
	}{
		"no founder home":   {[]string{target, "--domain", "acme.example"}, "--founder-home"},
		"no domain":         {[]string{target, "--founder-home", home}, "--domain"},
		"a local did:key":   {[]string{"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX", "--founder-home", home, "--domain", "acme.example"}, "did:aw"},
		"an unparsed time":  {[]string{target, "--founder-home", home, "--domain", "acme.example", "--cutoff", "yesterday"}, "RFC 3339"},
		"a relative home":   {[]string{target, "--founder-home", "founder", "--domain", "acme.example"}, "absolute"},
		"another authority": {[]string{target, "--founder-home", home, "--domain", "acme.example", "--identity-home", home}, "--founder-home"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exit := runCLI(append(append([]string{"id", "revoke"}, c.args...), "--json"), &stdout, &stderr)
			if exit != 2 || !strings.Contains(stdout.String()+stderr.String(), c.says) {
				t.Fatalf("exit %d; %s %s; want usage naming %s", exit, stdout.String(), stderr.String(), c.says)
			}
		})
	}
	t.Run("an agent runtime", func(t *testing.T) {
		t.Setenv("OATS_INSTANCE_HOME", canonicalDir(t))
		var stdout, stderr bytes.Buffer
		exit := runCLI([]string{"id", "revoke", target, "--founder-home", home, "--domain", "acme.example", "--json"}, &stdout, &stderr)
		if exit != 2 || !strings.Contains(stdout.String()+stderr.String(), "agent runtime") {
			t.Fatalf("exit %d; %s %s", exit, stdout.String(), stderr.String())
		}
	})
}

// The root's cutoff reaches AWID as its wire time: UTC with microseconds.
func TestIDRevokeCutoffIsTheWireTime(t *testing.T) {
	for in, want := range map[string]string{
		"2026-10-30T10:00:00+02:00":      "2026-10-30T08:00:00.000000Z",
		"2026-10-30T08:00:00.123456789Z": "2026-10-30T08:00:00.123456Z",
		"2026-10-30T08:00:00.5-00:30":    "2026-10-30T08:30:00.500000Z",
	} {
		got, err := idRevokeWireTime(in)
		if err != nil || got != want {
			t.Fatalf("%s: %q %v, want %q", in, got, err, want)
		}
	}
}
