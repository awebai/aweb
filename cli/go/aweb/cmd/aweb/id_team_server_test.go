package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// serviceOperator is a home that created its team with `aweb id team create`,
// so it holds the namespace controller and the team key, on a stack whose
// aweb API is served at localhost under the mount /api, as a hosted service
// mounts it, or at its origin's root, as `aweb serve` serves it. base is the
// API base with its mount; origin is the service's public origin.
type serviceOperator struct {
	createWorld
	teamID string
	origin string
	base   string
}

func newServiceOperator(t *testing.T, ctx context.Context) serviceOperator {
	t.Helper()
	return newServiceOperatorAt(t, ctx, "/api")
}

// newServiceOperatorAt serves the API under mount, "" for the origin's root.
func newServiceOperatorAt(t *testing.T, ctx context.Context, mount string) serviceOperator {
	t.Helper()
	return newServiceOperatorWith(t, ctx, mount)
}

// newServiceOperatorWith is newServiceOperatorAt with the stack's further
// settings env.
func newServiceOperatorWith(t *testing.T, ctx context.Context, mount string, env ...string) serviceOperator {
	t.Helper()
	world := newCreateWorld(t, ctx, append([]string{"AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=" + mount}, env...)...)
	if world.stack.RegistryCAFile != "" {
		trustStackRegistry(t, world.stack)
	}
	if _, err := world.teamCreate(t, ctx, "crew", world.stack.TXTResolver()); err != nil {
		t.Fatalf("team create: %v", err)
	}
	_, origin, err := awid.CanonicalTeamServerURL(world.stack.ServerURL)
	if err != nil {
		t.Fatal(err)
	}
	if world.stack.ServerURL != origin+mount {
		t.Fatalf("server %s is not served under %q at %s", world.stack.ServerURL, mount, origin)
	}
	return serviceOperator{createWorld: world, teamID: awid.BuildTeamID(world.domain, "crew"), origin: origin, base: world.stack.ServerURL}
}

// commandRun is one run of the aweb command line.
type commandRun struct {
	stdout []byte
	stderr []byte
	exit   int
}

// runCommandLine runs the command line args with --identity-home home and --json, its
// DNS reads answered by resolver.
func runCommandLine(t *testing.T, resolver awid.TXTResolver, home string, args ...string) commandRun {
	t.Helper()
	previous := teamServiceResolver
	teamServiceResolver = resolver
	defer func() { teamServiceResolver = previous }()
	var stdout, stderr bytes.Buffer
	exit := runCLI(append(append([]string{"--identity-home", home}, args...), "--json"), &stdout, &stderr)
	return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
}

func (o serviceOperator) run(t *testing.T, home string, args ...string) commandRun {
	t.Helper()
	return runCommandLine(t, o.stack.TXTResolver(), home, args...)
}

func (o serviceOperator) register(t *testing.T, service string) commandRun {
	t.Helper()
	return o.run(t, o.home, "id", "team", "register", "--service", service, "--team", o.teamID)
}

func (o serviceOperator) setServer(t *testing.T, url string) commandRun {
	t.Helper()
	return o.run(t, o.home, "id", "team", "set-server", "--team", "crew", "--namespace", o.domain, "--url", url)
}

func (o serviceOperator) showServer(t *testing.T, home string) commandRun {
	t.Helper()
	return o.run(t, home, "id", "team", "show-server", "--team", "crew", "--namespace", o.domain)
}

// answer decodes a successful run's one JSON document, and checks it has
// exactly the keys want, besides the optional keys the contract allows.
func (r commandRun) answer(t *testing.T, want ...string) map[string]any {
	t.Helper()
	if r.exit != 0 {
		t.Fatalf("exit %d; stdout %s; stderr %s", r.exit, r.stdout, r.stderr)
	}
	var out map[string]any
	if err := json.Unmarshal(r.stdout, &out); err != nil {
		t.Fatalf("stdout %q: %v", r.stdout, err)
	}
	var keys []string
	for key, value := range out {
		if steps, ok := value.([]any); key == "next_steps" && ok && len(steps) > 0 {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	sort.Strings(want)
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("answer keys %v; want %v (%s)", keys, want, r.stdout)
	}
	return out
}

// refusal decodes a failed run's error envelope.
func (r commandRun) refusal(t *testing.T) map[string]any {
	t.Helper()
	if r.exit == 0 {
		t.Fatalf("exit 0; want a refusal; stdout %s", r.stdout)
	}
	var out struct {
		Error map[string]any `json:"error"`
	}
	if err := json.Unmarshal(r.stdout, &out); err != nil || out.Error == nil {
		t.Fatalf("stdout %q is not an error envelope: %v", r.stdout, err)
	}
	return out.Error
}

var (
	registerKeys = []string{"status", "awid_team_id", "service_url", "dry_run", "timestamp", "controller_did"}
	serverKeys   = []string{"status", "team_id", "server_url", "audience", "issued_at", "team_did_key", "registry_url"}
)

func (o serviceOperator) teamKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	key, err := standinghome.LoadTeamKey(o.home, o.domain, "crew")
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// teamWorld is the operator's team as the team tests' helpers see it.
func (o serviceOperator) teamWorld(t *testing.T) *teamWorld {
	t.Helper()
	registry := awid.NewAWIDRegistryClient(nil, o.stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(o.stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	return &teamWorld{stack: o.stack, registry: registry, domain: o.domain, team: "crew", teamID: o.teamID, teamKey: o.teamKey(t)}
}

// member admits a local seat to the team with the operator's team key and
// returns its standing home, pinned to the team's registry.
func (o serviceOperator) member(t *testing.T, ctx context.Context) string {
	t.Helper()
	key := newKey(t)
	return memberHome(t, o.stack.RegistryURL, o.teamID, "seat", key, o.teamWorld(t).admit(t, ctx, "seat", key))
}

// replaceTeamKey puts key in the operator's team-key file.
func (o serviceOperator) replaceTeamKey(t *testing.T, key ed25519.PrivateKey) {
	t.Helper()
	current := o.teamKey(t)
	if err := standinghome.RemoveTeamKey(o.home, o.domain, "crew", current.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if key != nil {
		if err := standinghome.CreateTeamKey(o.home, o.domain, "crew", key); err != nil {
			t.Fatal(err)
		}
	}
}

// The team's controller registers the team with its service at the service's
// API base, signing the service's origin, and publishes the team server
// record naming that base, both signed with the team key its home holds,
// with the contract's argv and answers; show-server reports the record as
// connect verifies it, and a member then connects to that base. The service
// is mounted under /api, as a hosted service mounts it, and at its origin's
// root, as `aweb serve` serves it.
func TestIDTeamServerBindsTheTeamToItsService(t *testing.T) {
	for _, mount := range []string{"/api", ""} {
		t.Run("mount="+mount, func(t *testing.T) {
			bindsTheTeamToItsService(t, mount)
		})
	}
}

func bindsTheTeamToItsService(t *testing.T, mount string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperatorAt(t, ctx, mount)
	teamDID := didOf(op.teamKey(t))

	registered := op.register(t, op.base).answer(t, registerKeys...)
	if registered["awid_team_id"] != op.teamID || registered["service_url"] != op.origin || registered["dry_run"] != false || registered["controller_did"] != teamDID || registered["timestamp"] == "" {
		t.Fatalf("register %v; want %s registered at %s under %s", registered, op.teamID, op.origin, teamDID)
	}
	published := op.setServer(t, op.base).answer(t, serverKeys...)
	shown := op.showServer(t, op.home).answer(t, serverKeys...)
	for _, out := range []map[string]any{published, shown} {
		if out["team_id"] != op.teamID || out["server_url"] != op.base || out["team_did_key"] != teamDID || out["registry_url"] != op.pin(t) {
			t.Fatalf("answer %v; want %s's record naming %s under %s at %s", out, op.teamID, op.base, teamDID, op.pin(t))
		}
	}
	if published["status"] != "published" || shown["status"] != "verified" {
		t.Fatalf("published %v, shown %v", published, shown)
	}
	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, op.member(t, ctx)), op.base, op.teamID, op.stack.TXTResolver()); err != nil {
		t.Fatalf("a member's connect to the published base: %v", err)
	}
}

// The service accepts a registration only for its own origin: a --service on
// another origin of the same server is refused by the service, and its open
// code is the error's code and reason.
func TestIDTeamRegisterIsRefusedForAnotherOrigin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	refused := op.register(t, strings.Replace(op.base, "//localhost:", "//127.0.0.1:", 1)).refusal(t)
	if refused["code"] != "service_url_mismatch" || refused["reason"] != "service_url_mismatch" || refused["http_status"] != float64(http.StatusUnprocessableEntity) {
		t.Fatalf("refusal %v; want the service's service_url_mismatch", refused)
	}
}

// A --service that is not the service's API base reaches no registration
// route: with the API mounted under /api, the bare origin is refused as the
// server answers it (404), nothing is registered, and the same team then
// registers at the mounted base for the first time.
func TestIDTeamRegisterAtAnotherMountIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	refused := op.register(t, op.origin).refusal(t)
	if refused["code"] != "http_error" || refused["http_status"] != float64(http.StatusNotFound) {
		t.Fatalf("refusal %v; want the server's 404 at a base it does not serve", refused)
	}
	registered := op.register(t, op.base).answer(t, registerKeys...)
	if registered["status"] != "created" || registered["service_url"] != op.origin {
		t.Fatalf("register at the mounted base %v; want the team created, signing %s", registered, op.origin)
	}
}

// The register answer is the signed request's: the service reports its
// outcome, and a team key it names cannot replace the key that signed. The
// service is a peer, at its origin's root or under /api, that takes the POST
// only at its base's service-register route, checks that it signs the peer's
// origin under the registry-pinned key, and answers with a matching, omitted
// or different key.
func TestIDTeamRegisterReportsTheKeyThatSigned(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	key := op.teamKey(t)
	pinned := didOf(key)
	for _, tc := range []struct{ name, mount, responseKey string }{
		{"matching", "", pinned}, {"omitted", "", ""}, {"different", "", didOf(newKey(t))},
		{"matching under /api", "/api", pinned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var checked atomic.Int32
			var peer *httptest.Server
			peer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != tc.mount+"/v1/teams/service-register" {
					http.NotFound(w, r)
					return
				}
				var body struct {
					TeamID    string `json:"awid_team_id"`
					Service   string `json:"service_url"`
					DryRun    bool   `json:"dry_run"`
					Timestamp string `json:"timestamp"`
					Signature string `json:"controller_signature"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if body.TeamID != op.teamID || body.Service != peer.URL || body.DryRun || body.Timestamp == "" {
					t.Errorf("wrong signed target: %+v", body)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				payload, err := awid.CanonicalJSONValue(map[string]any{
					"operation": "team_service_register", "awid_team_id": body.TeamID,
					"service_url": body.Service, "dry_run": false, "timestamp": body.Timestamp,
				})
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				signature, err := base64.RawStdEncoding.DecodeString(body.Signature)
				if err != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), []byte(payload), signature) {
					t.Error("the registration signature does not verify under the registry-pinned team key")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				checked.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "registered", "team_did_key": tc.responseKey})
			}))
			defer peer.Close()
			out := op.register(t, peer.URL+tc.mount).answer(t, registerKeys...)
			if checked.Load() != 1 {
				t.Fatalf("checked signed POSTs %d; want 1", checked.Load())
			}
			if out["controller_did"] != pinned || out["status"] != "registered" || out["service_url"] != peer.URL {
				t.Fatalf("answer %v; want the registry-pinned signing key %s", out, pinned)
			}
		})
	}
}

// Only the team key the registry pins signs for the team: a home whose team
// key is not the current one is refused before anything is published.
func TestIDTeamServerRefusesAKeyTheRegistryDoesNotPin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	op.replaceTeamKey(t, newKey(t))
	for name, run := range map[string]commandRun{"register": op.register(t, op.base), "set-server": op.setServer(t, op.base)} {
		if refused := run.refusal(t); !strings.Contains(refused["message"].(string), "is not the team key the registry pins") {
			t.Fatalf("%s with another team key: %v", name, refused)
		}
	}
	if refused := op.showServer(t, op.home).refusal(t); refused["classification"] != "team_server_record_missing" {
		t.Fatalf("show-server after the refused publish: %v; want team_server_record_missing", refused)
	}
}

// A member's key in the team-key file reads the private team, as members
// may, but it is not the key the registry pins: refused before anything is
// sent.
func TestIDTeamServerRefusesAMembersKeyAsTheTeamKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	member := newKey(t)
	op.teamWorld(t).admit(t, ctx, "seat", member)
	op.replaceTeamKey(t, member)
	for name, run := range map[string]commandRun{"register": op.register(t, op.base), "set-server": op.setServer(t, op.base)} {
		if refused := run.refusal(t); !strings.Contains(refused["message"].(string), "is not the team key the registry pins") {
			t.Fatalf("%s with a member's key: %v", name, refused)
		}
	}
}

// Without the team key the home refuses team_key_missing and sends nothing.
func TestIDTeamServerNeedsTheHomesTeamKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	op.replaceTeamKey(t, nil)
	for name, run := range map[string]commandRun{"register": op.register(t, op.base), "set-server": op.setServer(t, op.base)} {
		if refused := run.refusal(t); refused["code"] != "team_key_missing" {
			t.Fatalf("%s without the team key: %v; want team_key_missing", name, refused)
		}
	}
}

// A record naming another base than the member connects to is not that
// service's: connect refuses it.
func TestIDTeamSetServerNamesTheBaseConnectRequires(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	op.register(t, op.base).answer(t, registerKeys...)
	op.setServer(t, op.origin).answer(t, serverKeys...)
	_, err := executeWorkspaceConnect(ctx, resolvedHome(t, op.member(t, ctx)), op.base, op.teamID, op.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "is not the server") {
		t.Fatalf("connect to a base the record does not name: %v", err)
	}
}

// namespaceTXT answers the namespace's _awid record with value, and every other
// name as the stack's DNS does.
type namespaceTXT struct {
	awid.TXTResolver
	name, value string
}

func (r namespaceTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if strings.TrimSuffix(name, ".") == strings.TrimSuffix(r.name, ".") {
		return []string{r.value}, nil
	}
	return r.TXTResolver.LookupTXT(ctx, name)
}

// show-server needs no selector or authority. A member's home reads the
// record at its membership's pin and verifies it with its own key's read of
// the private team. A fresh home, neither created nor marked, takes the
// registry from the namespace's _awid record alone, is refused when it names
// none or names one that is not a usable registry origin, and is left as it
// was. A home that records the team's registry but holds no key verifies
// public routing after the private metadata refusal. (The stack's registry is a
// loopback http origin, which an _awid record may not name, so a fresh
// home's read at a record-named registry is not exercised here.)
func TestIDTeamShowServerNeedsNoControllerHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	op.setServer(t, op.base).answer(t, serverKeys...)

	shown := op.showServer(t, op.member(t, ctx)).answer(t, serverKeys...)
	if shown["status"] != "verified" || shown["server_url"] != op.base || shown["registry_url"] != op.pin(t) {
		t.Fatalf("a member's show-server %v", shown)
	}

	fresh := filepath.Join(canonicalDir(t), "fresh")
	for name, resolver := range map[string]awid.TXTResolver{
		"a record naming none": op.stack.TXTResolver(),
		"a record naming an unusable origin": namespaceTXT{
			TXTResolver: op.stack.TXTResolver(), name: awid.AWIDTXTName(op.domain),
			value: "awid=v1; controller=" + didOf(op.controller) + "; registry=" + op.pin(t) + ";",
		},
	} {
		if refused := runCommandLine(t, resolver, fresh, "id", "team", "show-server", "--team", "crew", "--namespace", op.domain).refusal(t); !strings.Contains(refused["message"].(string), "records no registry") {
			t.Fatalf("a fresh home's show-server with %s: %v", name, refused)
		}
	}
	if _, err := os.Stat(fresh); !os.IsNotExist(err) {
		t.Fatalf("show-server wrote the fresh home %s: %v", fresh, err)
	}

	keyless := filepath.Join(canonicalDir(t), "keyless")
	if err := standinghome.WriteMarker(keyless); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerMeta(keyless, op.domain, &awconfig.ControllerMeta{
		Domain: op.domain, ControllerDID: didOf(op.controller), RegistryURL: op.pin(t), CreatedAt: "2026-11-30T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	if shown := op.showServer(t, keyless).answer(t, serverKeys...); shown["team_id"] != op.teamID || shown["server_url"] != op.base {
		t.Fatalf("public routing of the private team: %v", shown)
	}
}

// A fresh home's show-server reads at the registry the namespace's _awid
// record names, by its DNS name: the second registry of the cross-issuer
// stack (team-registry.test), whose domain's record names it. The public
// team's binding and private team's public routing verify anonymously at
// the same registry, and neither run creates the home.
func TestIDTeamShowServerReadsTheRecordNamedRegistryFromAFreshHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	world := newCrossIssuerWorld(t, ctx, "AW_COMMAND_SERVER_HOST=localhost", "AW_COMMAND_SERVER_MOUNT=/api")
	pin, err := awid.CanonicalRegistryServerOrigin(world.idRegistry)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pin, "https://"+teamRegistryHost+":") {
		t.Fatalf("the record-named registry %s is not %s", pin, teamRegistryHost)
	}
	home := filepath.Join(canonicalDir(t), "operator")
	if err := standinghome.WriteMarker(home); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerKey(home, world.idDomain, world.idNamespaceKey); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.SaveControllerMeta(home, world.idDomain, &awconfig.ControllerMeta{
		Domain: world.idDomain, ControllerDID: didOf(world.idNamespaceKey), RegistryURL: pin, CreatedAt: "2026-11-30T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	resolver := world.stack.TXTResolver()
	operator := createWorld{stack: world.stack, domain: world.idDomain, controller: world.idNamespaceKey, home: home}
	for _, team := range []string{"open", "crew"} {
		if _, err := operator.teamCreate(t, ctx, team, resolver); err != nil {
			t.Fatalf("team create %s: %v", team, err)
		}
		runCommandLine(t, resolver, home, "id", "team", "set-server", "--team", team, "--namespace", world.idDomain, "--url", world.stack.ServerURL).answer(t, serverKeys...)
	}
	openKey, err := standinghome.LoadTeamKey(home, world.idDomain, "open")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.registryClient(t, pin).SetTeamVisibility(ctx, pin, world.idDomain, "open", "public", openKey); err != nil {
		t.Fatalf("make the team public: %v", err)
	}

	fresh := filepath.Join(canonicalDir(t), "fresh")
	shown := runCommandLine(t, resolver, fresh, "id", "team", "show-server", "--team", "open", "--namespace", world.idDomain).answer(t, serverKeys...)
	if shown["status"] != "verified" || shown["server_url"] != world.stack.ServerURL || shown["registry_url"] != pin || shown["team_id"] != awid.BuildTeamID(world.idDomain, "open") {
		t.Fatalf("a fresh home's show-server of the public team: %v", shown)
	}
	shown = runCommandLine(t, resolver, fresh, "id", "team", "show-server", "--team", "crew", "--namespace", world.idDomain).answer(t, serverKeys...)
	if shown["team_id"] != awid.BuildTeamID(world.idDomain, "crew") || shown["registry_url"] != pin {
		t.Fatalf("a fresh home's public routing of the private team: %v", shown)
	}
	if _, err := os.Stat(fresh); !os.IsNotExist(err) {
		t.Fatalf("show-server wrote the fresh home %s: %v", fresh, err)
	}
}
