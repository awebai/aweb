package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The person signed in here calls an app of their team as themselves, with
// no agent's home: the app their team installed is read at the team's
// server, its tool is called with their own certificate, signature and
// standing, and the app, which checks all three at the real registry, sees
// the person. They may call its agent tools and its surface tools, and not
// one that only a hook calls. An agent's home calls as before.
func TestAPersonCallsTheirTeamsAppAsThemselves(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	address := hostAddress(t)
	listener := bindFixtureTLS(t, address, address)
	internal, err := json.Marshal([]string{listener.origin})
	if err != nil {
		t.Fatal(err)
	}
	founder, team, agent, _ := connectedFounderAgent(t, ctx, "installer",
		"AWEB_APP_INTERNAL_ORIGINS="+string(internal), "AWEB_APP_INTERNAL_CIDR="+address+"/32",
		"SSL_CERT_FILE="+filepath.Join(testRegistryTLSDirectory(t), "ca.pem"))
	person, err := personlocal.Selected()
	if err != nil {
		t.Fatal(err)
	}
	pin, err := registrysel.DomainRegistry(ctx, founder.stack.TXTResolver(), founder.domain, "")
	if err != nil {
		t.Fatal(err)
	}
	registry := awid.NewAWIDRegistryClient(founder.stack.RegistryHTTPClient(t), founder.stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(pin); err != nil {
		t.Fatal(err)
	}
	seat, _ := agent.Receipt.Binding["seat_home"].(string)
	member, err := standinghome.LoadSignedMember(resolvedHome(t, seat), team)
	if err != nil {
		t.Fatal(err)
	}
	teamKey, err := awid.ExtractPublicKey(member.Certificate.TeamDIDKey)
	if err != nil {
		t.Fatal(err)
	}
	app := &verifyingApp{teamKeys: map[string]ed25519.PublicKey{team: teamKey}, served: map[string]string{
		"/v1/workspaces/p1": http.MethodGet, "/v1/human-input": http.MethodPost,
	}}
	origin := &hookOrigin{version: 2}
	origin.publish(hookedManifest(t, listener.origin, ""))
	origin.handle(app.handler(ctx, pin, registry))
	listener.serve(t, origin)
	grantInstallAdmin(t, founder.stack.Database, team, member.Certificate.MemberDIDKey)

	previousPerson := personAt
	personAt = func(p *personSelection) { p.Terminal = func() error { return nil } }
	t.Cleanup(func() { personAt = previousPerson })
	run := func(args ...string) (int, string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := runCLI(args, &stdout, &stderr)
		return exit, stdout.String(), stderr.String()
	}
	refused := func(code, words string, args ...string) {
		t.Helper()
		exit, out, said := run(append([]string{"--json"}, args...)...)
		var answer struct {
			Error struct{ Code, Message string }
		}
		if err := json.Unmarshal([]byte(out), &answer); exit == 0 || err != nil || answer.Error.Code != code || !strings.Contains(answer.Error.Message, words) {
			t.Fatalf("aweb %v: exit %d, want %s saying %q\n%s\n%s", args, exit, code, words, out, said)
		}
	}
	// Nothing selects a home: not even an empty variable.
	for _, name := range []string{standinghome.EnvVar, "AWEB_IDENTITY_HOME"} {
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(canonicalDir(t))

	refused("app_installation_inactive", "fixture is not an aweb command, and team "+team+" has no app of that name", "--team", team, "fixture", "workspace-read", "--page_id", "p1")
	if exit, out, said := run("--identity-home", seat, "--team", team, "plugin", "install", listener.origin); exit != 0 {
		t.Fatalf("the agent installs the app: exit %d\n%s\n%s", exit, out, said)
	}

	exit, out, said := run("--team", team, "fixture", "workspace-read", "--page_id", "p1")
	if exit != 0 || strings.TrimSpace(out) != `{"ok":true}` {
		t.Fatalf("the person's call of an agent tool: the app refused %q; exit %d\n%s\n%s", app.refused, exit, out, said)
	}
	exit, out, said = run("--team", team, "fixture", "human-input", "--request", `{"choice":"yes"}`)
	if exit != 0 || strings.TrimSpace(out) != `{"ok":true}` {
		t.Fatalf("the person's call of a surface tool: the app refused %q; exit %d\n%s\n%s", app.refused, exit, out, said)
	}
	want := []string{person.ID + " GET /v1/workspaces/p1", person.ID + ` POST /v1/human-input {"request":{"choice":"yes"}}`}
	if !slices.Equal(app.calls, want) || len(app.refused) != 0 {
		t.Fatalf("the app saw %q and refused %q, want %q", app.calls, app.refused, want)
	}

	refused("tool_context_denied", `tool "audit-ingest" is not available to people`, "--team", team, "fixture", "audit-ingest", "--request", "{}")
	refused("tool_context_denied", `tool "human-input" is not available to agent callers`, "--identity-home", seat, "--team", team, "fixture", "human-input", "--request", "{}")
	if _, help, _ := run("--team", team, "fixture", "--help"); !strings.Contains(help, "human-input") || !strings.Contains(help, "workspace-read") || strings.Contains(help, "audit-ingest") {
		t.Fatalf("the person's help of the app:\n%s", help)
	}
	if len(app.calls) != len(want) {
		t.Fatalf("a refused call or a help reached the app: %q", app.calls)
	}

	// Nobody at a terminal, as in an agent's runtime: the word is no command.
	personAt = func(p *personSelection) { p.Terminal = humanAtTerminal }
	t.Setenv("CLAUDECODE", "1")
	if exit, out, said := run("--team", team, "fixture", "workspace-read", "--page_id", "p1"); exit == 0 || !strings.Contains(out+said, `unknown command "fixture"`) || len(app.calls) != len(want) {
		t.Fatalf("a call with no person at the terminal: exit %d\n%s\n%s", exit, out, said)
	}
}
