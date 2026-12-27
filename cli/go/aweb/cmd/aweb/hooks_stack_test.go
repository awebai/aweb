package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/testhome"
)

// hostAddress is this host's own non-loopback IPv4 address, the one the
// stack's fixture puts in its certificate (aweb_naapp_testing.network
// local_address): the server's egress guard refuses loopback for every app
// origin, internal ones included. Dialling UDP sends nothing; it picks the
// route.
func hostAddress(t *testing.T) string {
	t.Helper()
	var candidates []string
	if probe, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
		candidates = append(candidates, probe.LocalAddr().(*net.UDPAddr).IP.String())
		_ = probe.Close()
	}
	if name, err := os.Hostname(); err == nil {
		if addresses, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", name); err == nil {
			for _, address := range addresses {
				candidates = append(candidates, address.String())
			}
		}
	}
	for _, candidate := range candidates {
		if !net.ParseIP(candidate).IsLoopback() {
			return candidate
		}
	}
	t.Fatal("this host has no non-loopback IPv4 address for an app origin")
	return ""
}

// fixtureTLS serves handler over TLS on a listener of this host, with the
// certificate the stack's fixture made for localhost and the host's address.
// The listener is bound first, so its origin can be named to the stack before
// the stack, which makes the certificate, has started.
type fixtureTLS struct {
	listener net.Listener
	origin   string
}

func bindFixtureTLS(t *testing.T, address, name string) *fixtureTLS {
	t.Helper()
	listener, err := net.Listen("tcp4", net.JoinHostPort(address, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	return &fixtureTLS{listener: listener, origin: "https://" + net.JoinHostPort(name, port)}
}

func (l *fixtureTLS) serve(t *testing.T, handler http.Handler) *http.Server {
	t.Helper()
	directory := testRegistryTLSDirectory(t)
	certificate, err := tls.LoadX509KeyPair(filepath.Join(directory, "server.pem"), filepath.Join(directory, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go func() {
		_ = server.Serve(tls.NewListener(l.listener, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}))
	}()
	t.Cleanup(func() { _ = server.Close() })
	return server
}

// hookOrigin is an app origin serving one manifest of version through its catalog,
// and recording the paths asked of it.
type hookOrigin struct {
	version int
	// appID is the served app's, "fixture" when empty.
	appID string
	// other answers the app origin's requests that are not for a manifest.
	other    http.Handler
	mu       sync.Mutex
	manifest []byte
	// newer is a manifest of the next version the origin serves beside it.
	newer []byte
	seen  []string
}

// offer serves newer as the next version, beside the manifest published.
func (o *hookOrigin) offer(newer []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.newer = newer
}

// publish serves manifest from now on; with nil, the catalog and the manifest
// are unavailable.
func (o *hookOrigin) publish(manifest []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.manifest = manifest
}

func (o *hookOrigin) handle(other http.Handler) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.other = other
}

func (o *hookOrigin) requests() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.seen)
}

func (o *hookOrigin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	manifest, newer, other := o.manifest, o.newer, o.other
	o.seen = append(o.seen, r.URL.Path)
	o.mu.Unlock()
	path := func(version int) string { return fmt.Sprintf("/.well-known/aweb-app-v%d.json", version) }
	w.Header().Set("Content-Type", "application/json")
	if manifest == nil && strings.HasPrefix(r.URL.Path, "/.well-known/aweb-app") {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	switch r.URL.Path {
	case "/.well-known/aweb-app-versions.json":
		entry := func(version int, body []byte) any {
			return map[string]any{"manifest_version": version, "url": path(version), "digest": appmanifest.ManifestDigest(body)}
		}
		variants := []any{entry(o.version, manifest)}
		if newer != nil {
			variants = append(variants, entry(o.version+1, newer))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"catalog_version": 1, "app_id": cmp.Or(o.appID, "fixture"), "variants": variants})
	case path(o.version):
		_, _ = w.Write(manifest)
	case path(o.version + 1):
		_, _ = w.Write(newer)
	default:
		if other != nil {
			other.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}
}

// hookedManifest is the shared v2 base manifest at origin, with a hooks slot
// on the real catalog whose scopes and reads are listed out of code-point
// order, and a key that may sign hook events
// (server/tests/test_hook_owner_act_cli.py hooked_manifest).
func hookedManifest(t *testing.T, origin, version string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(processDirectory, "../../../../../test-vectors/app-manifests/app-manifest-v2-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		BaseManifests map[string]map[string]any `json:"base_manifests"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	doc := vectors.BaseManifests["v2"]
	app := doc["app"].(map[string]any)
	app["origin"] = origin
	if version != "" {
		app["version"] = version
	}
	key := doc["app_keys"].([]any)[0].(map[string]any)
	key["purposes"] = append(key["purposes"].([]any), "hook-event")
	catalog := map[string]any{"id": "aweb.hooks", "version": 1}
	doc["hooks"] = map[string]any{
		"registration_version": 1,
		"registrations": []any{map[string]any{
			"catalog": catalog, "hook": "post-command-hook", "tool": "audit-ingest",
			"scopes": []any{"fixture:write", "fixture:append"},
		}},
		"productions": []any{map[string]any{
			"catalog": catalog, "hook": "post-manifest-command-hook",
			"reads": []any{"workspace-read", "workspace-list"},
		}},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

// withoutHooks is manifest as an app that works with no other one.
func withoutHooks(t *testing.T, manifest []byte) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(manifest, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "hooks")
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

func plainManifest(t *testing.T, origin, version string) []byte {
	t.Helper()
	return withoutHooks(t, hookedManifest(t, origin, version))
}

// grantInstallAdmin makes member an install admin of team with the server's
// own operator command, on the database the stack created.
func grantInstallAdmin(t *testing.T, database, team, member string) {
	t.Helper()
	user, password := os.Getenv("PGUSER"), os.Getenv("PGPASSWORD")
	if user == "" {
		user = "postgres"
	}
	if password == "" {
		password = "postgres"
	}
	port := os.Getenv("PGPORT")
	if port == "" {
		port = "5432"
	}
	dsn := (&url.URL{Scheme: "postgresql", User: url.UserPassword(user, password), Host: net.JoinHostPort(os.Getenv("PGHOST"), port), Path: "/" + database}).String()
	command := exec.Command("uv", "run", "--offline", "--frozen", "--project", filepath.Join(processDirectory, "../../../../../server"),
		"aweb", "install-admin", "grant", "--team-id", team, "--principal-did", member, "--role", "owner")
	command.Dir = processDirectory
	command.Env = append(slices.Clone(processEnviron), "HOME="+testhome.Real, "AWEB_DATABASE_URL="+dsn,
		// The server's settings want a registry credential; this command reads none.
		"AWID_SERVICE_TOKEN="+strings.Repeat("0", 64))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("grant the install admin: %v\n%s", err, output)
	}
}

type hookRun struct {
	awebRun
	code string
}

// ownerActWorld is a team on the real registry and server, served over TLS at
// front, with an app origin on this host's own address that the server may
// fetch from, an owner whose home holds the team's controller key and who is
// the team's install admin, and another member.
type ownerActWorld struct {
	*teamWorld
	ctx          context.Context
	front        *fixtureTLS
	app          *hookOrigin
	appOrigin    string
	appServer    *http.Server
	owner, other standinghome.Home
	client       string
	env          []string
}

// newOwnerActWorld serves manifest(app origin), a manifest of version, at the
// app origin. The server is behind TLS at front when https is set, as a
// server that verifies owner acts must be; otherwise it is at its loopback
// http address, which a team's server record may name in development.
func newOwnerActWorld(t *testing.T, ctx context.Context, version int, https bool, manifest func(origin string) []byte) *ownerActWorld {
	t.Helper()
	return newOwnerActWorldIn(t, ctx, version, https, manifest, newTeamWorld)
}

// newOwnerActWorldIn is newOwnerActWorld in the team that newTeam makes with
// the stack's settings.
func newOwnerActWorldIn(t *testing.T, ctx context.Context, version int, https bool, manifest func(origin string) []byte, newTeam func(*testing.T, context.Context, ...string) *teamWorld) *ownerActWorld {
	t.Helper()
	// The client is this test binary, whose DNS is the stack's: the owner's
	// command checks the team key's registry against the domain's _awid record.
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	address := hostAddress(t)
	front, appListener := bindFixtureTLS(t, "127.0.0.1", "localhost"), bindFixtureTLS(t, address, address)
	internal, err := json.Marshal([]string{appListener.origin})
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(testRegistryTLSDirectory(t), "ca.pem")
	settings := []string{"AWEB_APP_INTERNAL_ORIGINS=" + string(internal), "AWEB_APP_INTERNAL_CIDR=" + address + "/32", "SSL_CERT_FILE=" + ca}
	if https {
		settings = append(settings, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+front.origin)
	} else {
		settings = append(settings, "AW_COMMAND_SERVER_HOST=localhost")
	}
	world := newTeam(t, ctx, settings...)
	if https {
		if world.stack.ServerURL != front.origin {
			t.Fatalf("the server names itself %s, not %s", world.stack.ServerURL, front.origin)
		}
		backend, err := url.Parse(world.stack.ServerListenerURL)
		if err != nil {
			t.Fatal(err)
		}
		front.serve(t, httputil.NewSingleHostReverseProxy(backend))
	}
	origin := &hookOrigin{version: version}
	origin.publish(manifest(appListener.origin))
	appServer := appListener.serve(t, origin)

	owner, ownerKey, _ := member(t, ctx, world, "owner")
	other, _, _ := member(t, ctx, world, "other")
	if err := standinghome.CreateTeamKey(owner.Root, world.domain, world.team, world.teamKey); err != nil {
		t.Fatal(err)
	}
	grantInstallAdmin(t, world.stack.Database, world.teamID, didOf(ownerKey))
	return &ownerActWorld{
		teamWorld: world, ctx: ctx, front: front, app: origin, appOrigin: appListener.origin, appServer: appServer,
		owner: owner, other: other, client: client,
		env: []string{"SSL_CERT_FILE=" + ca, clientZoneEnv + "=" + world.stack.zoneAddress()},
	}
}

// run runs the client in home for the world's team, with --json.
func (w *ownerActWorld) run(t *testing.T, home standinghome.Home, args ...string) hookRun {
	t.Helper()
	out := runAweb(t, w.ctx, w.client, canonicalDir(t), "http://127.0.0.1:1", w.env,
		append([]string{"--json", "--identity-home", home.Root, "--team", w.teamID}, args...)...)
	var refused struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(out.stdout, &refused)
	return hookRun{awebRun: out, code: refused.Error.Code}
}

func (out hookRun) must(t *testing.T) hookRun {
	t.Helper()
	if out.exit != 0 {
		t.Fatalf("exit %d\nstdout: %s\nstderr: %s", out.exit, out.stdout, out.stderr)
	}
	return out
}

func (out hookRun) refused(t *testing.T, code string) {
	t.Helper()
	if out.exit == 0 || out.code != code {
		t.Fatalf("exit %d code %q, want %s\nstdout: %s\nstderr: %s", out.exit, out.code, code, out.stdout, out.stderr)
	}
}

// The team owner activates and revokes an installed app's hook bindings with
// the built aweb against the real registry and server, served over TLS: the
// server verifies each act for its https origin under the team's registered
// key. The cases are aw's (server/tests/test_hook_owner_act_cli.py).
func TestTheOwnerActivatesAndRevokesHookBindingsOnTheRealServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newOwnerActWorld(t, ctx, 2, true, func(origin string) []byte { return hookedManifest(t, origin, "") })
	world, front, origin, appServer, owner, other := w.teamWorld, w.front, w.app, w.appServer, w.owner, w.other
	manifest := hookedManifest(t, w.appOrigin, "")
	run := func(home standinghome.Home, args ...string) hookRun { t.Helper(); return w.run(t, home, args...) }
	must := func(out hookRun) hookRun { t.Helper(); return out.must(t) }
	refused := func(out hookRun, code string) { t.Helper(); out.refused(t, code) }

	must(run(owner, "plugin", "install", w.appOrigin))

	// Any member reads the bindings; scopes and reads come back sorted.
	bindings := func() map[string]hookBinding {
		t.Helper()
		var listed hookBindingsOutput
		if err := json.Unmarshal(must(run(other, "hooks", "bindings", "fixture")).stdout, &listed); err != nil {
			t.Fatal(err)
		}
		if listed.TeamID != world.teamID {
			t.Fatalf("bindings of team %s, want %s", listed.TeamID, world.teamID)
		}
		rows := map[string]hookBinding{}
		for _, row := range listed.Bindings {
			rows[row.Kind] = row
		}
		return rows
	}
	rows := bindings()
	registration, production := rows["registration"], rows["production"]
	if registration.State != "pending" || production.State != "pending" {
		t.Fatalf("bindings after the install: %+v", rows)
	}
	if !slices.Equal(registration.Scopes, []string{"fixture:append", "fixture:write"}) || !slices.Equal(production.Reads, []string{"workspace-list", "workspace-read"}) {
		t.Fatalf("scopes %v, reads %v", registration.Scopes, production.Reads)
	}
	state := func(kind string) string {
		t.Helper()
		return bindings()[kind].State
	}

	// A member without the team key is refused before anything is fetched or signed.
	seen := len(origin.requests())
	keyless := run(other, "hooks", "activate", "fixture", registration.BindingID, "--yes")
	refused(keyless, "owner_key_required")
	if next := "Run it from the owner's home, which holds the team key, or pass --founder-home HOME for the key an own-domain founding retained"; !strings.Contains(string(keyless.stderr), next) {
		t.Fatalf("the refusal does not say what to do next:\n%s", keyless.stderr)
	}
	if len(origin.requests()) != seen || state("registration") != "pending" {
		t.Fatal("a member without the team key reached the origin or changed the binding")
	}

	// A key that is not the team's signs an act the server refuses.
	stranger, _, _ := member(t, ctx, world, "stranger")
	if err := standinghome.CreateTeamKey(stranger.Root, world.domain, world.team, newKey(t)); err != nil {
		t.Fatal(err)
	}
	out := run(stranger, "hooks", "activate", "fixture", registration.BindingID, "--yes")
	refused(out, "http_error")
	if !strings.Contains(string(out.stdout), "owner_required: not signed for the team's current controller key") {
		t.Fatalf("the server refused another key's act with %s", out.stdout)
	}
	if state("registration") != "pending" {
		t.Fatal("an act signed by another key changed the binding")
	}

	// Without a person at a terminal the owner must confirm explicitly.
	refused(run(owner, "hooks", "activate", "fixture", registration.BindingID), "confirmation_required")
	if state("registration") != "pending" {
		t.Fatal("an unconfirmed act changed the binding")
	}

	// The owner sees the fetched, digest-checked manifest's facts, then signs.
	seen = len(origin.requests())
	out = must(run(owner, "hooks", "activate", "fixture", registration.BindingID, "--yes"))
	if !slices.Contains(origin.requests()[seen:], "/.well-known/aweb-app-v2.json") {
		t.Fatal("activation did not fetch the manifest from the origin")
	}
	for _, shown := range []string{front.origin, registration.Digest, "post-command-hook", "audit-ingest", "POST", "/v1/audit-ingest", "fixture:append", "fixture:write", registration.BindingID} {
		if !strings.Contains(string(out.stderr), shown) {
			t.Fatalf("the act shown lacks %q:\n%s", shown, out.stderr)
		}
	}
	var activated hookBinding
	if err := json.Unmarshal(out.stdout, &activated); err != nil || activated.BindingID != registration.BindingID || activated.State != "active" {
		t.Fatalf("activation answered %s (%v)", out.stdout, err)
	}
	// A new version would end it, so it isn't taken: what is on stays on.
	origin.publish(hookedManifest(t, w.appOrigin, "2.0.0"))
	refused(run(owner, "plugin", "install", w.appOrigin), "app_update_ends_connections")
	origin.publish(manifest)
	if state("registration") != "active" {
		t.Fatal("a refused update ended the binding")
	}

	// Activation grants only what the origin still declares at the pinned
	// digest: once it serves other bytes, the owner signs nothing.
	origin.publish(hookedManifest(t, w.appOrigin, "9.9.9"))
	refused(run(owner, "hooks", "activate", "fixture", production.BindingID, "--yes"), "binding_manifest_mismatch")
	if state("production") != "pending" {
		t.Fatal("a mismatched manifest activated the binding")
	}
	origin.publish(manifest)

	// An app that offers a newer manifest version still declares the
	// installed one, and the owner activates by that.
	origin.offer([]byte(`{"manifest_version":3,"app":{"id":"fixture"}}`))
	out = must(run(owner, "hooks", "activate", "fixture", production.BindingID, "--yes"))
	for _, shown := range []string{"post-manifest-command-hook", "workspace-list", "workspace-read"} {
		if !strings.Contains(string(out.stderr), shown) {
			t.Fatalf("the act shown lacks %q:\n%s", shown, out.stderr)
		}
	}
	if state("production") != "active" {
		t.Fatal("the production binding is not active")
	}

	// Revocation names the stored binding and never needs the origin: it
	// succeeds while the origin serves other bytes, and while it is down.
	origin.publish(hookedManifest(t, w.appOrigin, "9.9.9"))
	seen = len(origin.requests())
	out = must(run(owner, "hooks", "revoke", "fixture", registration.BindingID, "--yes"))
	if len(origin.requests()) != seen {
		t.Fatal("revocation asked the origin")
	}
	var revoked hookBinding
	if err := json.Unmarshal(out.stdout, &revoked); err != nil || revoked.State != "revoked" || revoked.EndedBy != "owner_act" {
		t.Fatalf("revocation answered %s (%v)", out.stdout, err)
	}
	if state("production") != "active" {
		t.Fatal("revoking one binding changed the other")
	}
	_ = appServer.Close()
	out = must(run(owner, "hooks", "revoke", "fixture", production.BindingID, "--yes"))
	if err := json.Unmarshal(out.stdout, &revoked); err != nil || revoked.State != "revoked" || revoked.EndedBy != "owner_act" {
		t.Fatalf("revocation with the origin down answered %s (%v)", out.stdout, err)
	}

	// A binding that is no longer live is not signed for again.
	refused(run(owner, "hooks", "revoke", "fixture", production.BindingID, "--yes"), "binding_not_live")
	// An ID that differs from the binding's in its last character names none.
	absent := production.BindingID[:len(production.BindingID)-1] + "0"
	if absent == production.BindingID {
		absent = production.BindingID[:len(production.BindingID)-1] + "1"
	}
	refused(run(owner, "hooks", "activate", "fixture", absent, "--yes"), "binding_not_found")
}
