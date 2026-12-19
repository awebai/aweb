package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The dispatch tests are aw's (cli/go/cmd/aw/plugin_help_test.go,
// plugin_test.go TestInstalledManifestDispatchInvokesTeamAuthRequest and
// plugin_bounds_test.go), with the manifest installed into a standing home
// and the request signed by its resident.

const dispatchTeam = "default:acme.com"

func helpManifest(origin string) []byte {
	return []byte(`{"manifest_version":1,"app":{"id":"folio","version":"1.0.0","origin":"` + origin + `"},"tools":[` +
		`{"name":"list","description":"List presentations.","method":"GET","path":"/v1/presentations","auth":"none","input_schema":{"type":"object","properties":{"tag":{"type":"string","description":"Filter by tag."}}},"params":[{"name":"tag","in":"query"}],"mutation":false},` +
		`{"name":"create","description":"Create a presentation.","method":"POST","path":"/v1/presentations/{slug}","input_schema":{"type":"object","required":["slug","slides"],"properties":{"slug":{"type":"string","description":"Presentation slug."},"slides":{"type":"array","description":"Slide objects."}}},"params":[{"name":"slug","in":"path"},{"name":"slides","in":"body"}],"body":{"mode":"json"},"mutation":true},` +
		`{"name":"upload","description":"Upload raw notes.","method":"POST","path":"/v1/upload","input_schema":{"type":"object","required":["payload"],"properties":{"payload":{"type":"string","description":"Raw note bytes."}}},"params":[{"name":"payload","in":"body"}],"body":{"mode":"raw","raw_param":"payload","content_type":"text/plain"},"mutation":true},` +
		`{"name":"present","description":"Present a deck.","method":"POST","path":"/v1/present","input_schema":{"type":"object","properties":{"slug":{"type":"string"},"ttl_seconds":{"type":"integer"},"editable":{"type":"boolean"}}},"params":[{"name":"slug","in":"body"},{"name":"ttl_seconds","in":"body"},{"name":"editable","in":"body"}],"body":{"mode":"json"},"mutation":true}]}`)
}

// signingResident is a bound resident home of dispatchTeam holding the
// manifest, and its key.
func signingResident(t *testing.T, origin string) (standinghome.Home, ed25519.PrivateKey) {
	t.Helper()
	key, teamKey := newKey(t), newKey(t)
	cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
		Team: dispatchTeam, MemberDIDKey: didOf(key), Alias: "alice", IdentityScope: awid.IdentityModeLocal,
	})
	if err != nil {
		t.Fatal(err)
	}
	root := memberHome(t, "https://registry.example", dispatchTeam, "alice", key, cert)
	bindHome(t, root, dispatchTeam, "alice", "https://aweb.example")
	installForTest(t, root, helpManifest(origin), "", "")
	return resolvedHome(t, root), key
}

// standingResident is signingResident holding a registry-signed member
// statement for its exact certificate, as the home keeps one acquired from
// its registry, and that statement.
func standingResident(t *testing.T, origin string) (standinghome.Home, ed25519.PrivateKey, string) {
	t.Helper()
	home, key := signingResident(t, origin)
	return home, key, keepStanding(t, home, dispatchTeam)
}

// keepStanding keeps a registry-signed member statement for the home's exact
// certificate in team, as one acquired from its registry, and answers it.
func keepStanding(t *testing.T, home standinghome.Home, team string) string {
	t.Helper()
	signed, err := standinghome.LoadSignedService(home, team)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := awid.TeamCertificateFingerprint(signed.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	registryKey := newKey(t)
	claims := map[string]any{
		"certificate_sha256": fingerprint,
		"member_did_key":     signed.Certificate.MemberDIDKey,
		"issuer":             signed.Registry,
		"cut":                "0",
		"handle":             "AAAAAAAAAAAAAAAAAAAAAA",
		"expires_at":         time.Now().UTC().Add(30 * time.Minute).Truncate(time.Second).Format(time.RFC3339),
	}
	canonical, err := awid.CanonicalJSONValue(claims)
	if err != nil {
		t.Fatal(err)
	}
	claims["signature"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(registryKey, []byte("aweb.member-standing/1\n"+canonical)))
	statement, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	evidence := &awid.CachedMemberStanding{Statement: string(statement), RegistryKey: didOf(registryKey)}
	if err := standinghome.StoreMemberStanding(home, signed, evidence); err != nil {
		t.Fatal(err)
	}
	return string(statement)
}

func helpHome(t *testing.T, origin string) standinghome.Home {
	t.Helper()
	home := appStoreHome(t)
	installForTest(t, home.Root, helpManifest(origin), "", "")
	return home
}

func countingApp(t *testing.T) (*httptest.Server, *bool) {
	t.Helper()
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	t.Cleanup(server.Close)
	return server, &called
}

func TestInstalledAppHelpRendersFromTheHomeWithoutRequest(t *testing.T) {
	server, called := countingApp(t)
	home := helpHome(t, server.URL)
	execute := func(args ...string) *installedManifestToolResult {
		t.Helper()
		result, exists, err := executeInstalledApp(home, "", nil, "folio", args)
		if err != nil || !exists {
			t.Fatalf("%v: exists=%v err=%v", args, exists, err)
		}
		return result
	}

	appHelp := execute("--help")
	for _, want := range []string{"Available verbs:", "list", "List presentations.", "create", "Create a presentation."} {
		if !strings.Contains(string(appHelp.Body), want) {
			t.Fatalf("app help missing %q:\n%s", want, appHelp.Body)
		}
	}
	for _, args := range [][]string{{"-h"}, {"help"}} {
		if alias := execute(args...); string(alias.Body) != string(appHelp.Body) {
			t.Fatalf("app help alias %v differs", args)
		}
	}
	verbHelp := execute("create", "--help")
	for _, want := range []string{"--slug", "string", "required", "Presentation slug.", "--slides", "array", "Slide objects.", "--body-file", "JSON"} {
		if !strings.Contains(string(verbHelp.Body), want) {
			t.Fatalf("verb help missing %q:\n%s", want, verbHelp.Body)
		}
	}
	if via := execute("help", "create"); string(via.Body) != string(verbHelp.Body) {
		t.Fatalf("help verb differs:\n%s\n%s", via.Body, verbHelp.Body)
	}
	rawHelp := execute("upload", "-h")
	for _, want := range []string{"--payload", "Raw note bytes.", "--body-file", "raw parameter: --payload", "text/plain"} {
		if !strings.Contains(string(rawHelp.Body), want) {
			t.Fatalf("raw help missing %q:\n%s", want, rawHelp.Body)
		}
	}
	if *called {
		t.Fatal("help made a manifest endpoint request")
	}
}

func TestInstalledAppDispatchRejectsUnknownFlagBeforeRequest(t *testing.T) {
	server, called := countingApp(t)
	home := helpHome(t, server.URL)

	_, exists, err := executeInstalledApp(home, "", nil, "folio", []string{"list", "--profile_ref", "developer"})
	if !exists || err == nil {
		t.Fatalf("unknown flag exists=%v err=%v", exists, err)
	}
	for _, want := range []string{"unknown flag --profile_ref", "valid flags", "--tag"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("unknown flag error missing %q: %v", want, err)
		}
	}
	if *called {
		t.Fatal("unknown flag reached the manifest endpoint")
	}
}

// A signed tool reaches the app as the resident's team-auth request: its
// certificate, a v2 payload naming the selected team, the app's audience
// and the exact body, signed by the home's key.
func TestInstalledAppDispatchSignsAsTheResident(t *testing.T) {
	var seen *http.Request
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/present" || r.Method != http.MethodPost {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			return
		}
		seen = r.Clone(r.Context())
		body, _ = readAllBounded(r.Body, 1<<20)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	home, key, statement := standingResident(t, server.URL)

	result, exists, err := executeInstalledApp(home, "", nil, "folio", []string{"present", "--slug", "pitch", "--ttl_seconds", "3600", "--editable", "true"})
	if err != nil || !exists {
		t.Fatalf("dispatch exists=%v err=%v", exists, err)
	}
	if result.Status != http.StatusOK || strings.TrimSpace(string(result.Body)) != `{"ok":true}` {
		t.Fatalf("result %d %s", result.Status, result.Body)
	}
	if seen == nil {
		t.Fatal("the app was not called")
	}
	var sent map[string]any
	if err := json.Unmarshal(body, &sent); err != nil || sent["ttl_seconds"] != float64(3600) || sent["editable"] != true || sent["slug"] != "pitch" {
		t.Fatalf("body %s (%v)", body, err)
	}
	if seen.Header.Get("Content-Type") != "application/json" || seen.Header.Get("X-AWID-Team-Certificate") == "" {
		t.Fatalf("headers %#v", seen.Header)
	}
	payload, err := base64.RawURLEncoding.DecodeString(seen.Header.Get("X-AWEB-Signed-Payload"))
	if err != nil {
		t.Fatal(err)
	}
	var signed map[string]any
	if err := json.Unmarshal(payload, &signed); err != nil {
		t.Fatal(err)
	}
	if signed["team_id"] != dispatchTeam || signed["method"] != "POST" || signed["path"] != "/v1/present" {
		t.Fatalf("signed payload %s", payload)
	}
	// An ordinary team request: the resident's one team statement is signed
	// into the envelope (team-auth-envelope-v2, ordinary member standing).
	standing, _ := signed["standing"].([]any)
	if len(standing) != 1 {
		t.Fatalf("signed payload carries %d standing statements, not the resident's one: %s", len(standing), payload)
	}
	var kept any
	if err := json.Unmarshal([]byte(statement), &kept); err != nil {
		t.Fatal(err)
	}
	if got, _ := json.Marshal(standing[0]); string(got) != string(mustJSON(t, kept)) {
		t.Fatalf("signed standing %s, not the resident's statement %s", got, statement)
	}
	parts := strings.Fields(seen.Header.Get("Authorization"))
	if len(parts) != 3 || parts[0] != "DIDKey" || parts[1] != didOf(key) {
		t.Fatalf("Authorization %q", seen.Header.Get("Authorization"))
	}
	signature, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	if err != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), payload, signature) {
		t.Fatalf("the payload is not signed by the resident's key (%v)", err)
	}
}

// An auth "none" tool is sent with no credential at all.
func TestInstalledAppDispatchSendsAnUnsignedToolWithoutCredentials(t *testing.T) {
	var seen *http.Request
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Clone(r.Context())
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()
	home := helpHome(t, server.URL)

	result, exists, err := executeInstalledApp(home, "", nil, "folio", []string{"list", "--tag", "q4"})
	if err != nil || !exists || result.Status != http.StatusOK {
		t.Fatalf("dispatch exists=%v err=%v result=%+v", exists, err, result)
	}
	if seen == nil || seen.URL.Query().Get("tag") != "q4" {
		t.Fatalf("request %+v", seen)
	}
	for _, header := range []string{"Authorization", "X-AWEB-Signed-Payload", "X-AWID-Team-Certificate"} {
		if seen.Header.Get(header) != "" {
			t.Fatalf("unsigned tool sent %s", header)
		}
	}
}

// An app named like a root command is never dispatched: the command runs.
func TestARootCommandIsNeverDispatchedToAnInstalledApp(t *testing.T) {
	server, called := countingApp(t)
	home := helpHome(t, server.URL)
	mailDir := filepath.Dir(manifestPluginManifestPath(home.Root, "mail"))
	if err := os.MkdirAll(mailDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPluginManifestPath(home.Root, "mail"), helpManifest(server.URL), 0o600); err != nil {
		t.Fatal(err)
	}
	root := newRootCommand(io.Discard, io.Discard)
	var out bytes.Buffer
	if _, dispatched, _ := dispatchInstalledApp(root, []string{"--identity-home", home.Root, "mail", "list"}, &out); dispatched {
		t.Fatal("the mail root command was dispatched to an installed app")
	}
	if *called {
		t.Fatal("a root command reached an app")
	}
}

// A grant seat dispatches nothing: it is refused as every resident command
// refuses a seat, until the seat's custody service exists.
func TestAGrantSeatIsRefusedAnAppDispatch(t *testing.T) {
	root := filepath.Join(canonicalDir(t), "seat")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, standinghome.GrantFile), []byte("grant_id: g\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	_, dispatched, err := dispatchInstalledApp(newRootCommand(io.Discard, io.Discard), []string{"--identity-home", root, "folio", "list"}, &out)
	if !dispatched || err == nil || !strings.Contains(err.Error(), "this is a grant seat; run from the resident's own standing home") {
		t.Fatalf("dispatched=%v err=%v", dispatched, err)
	}
}

func TestExecuteInstalledAppRejectsOversizeManifest(t *testing.T) {
	home := appStoreHome(t)
	path := manifestPluginManifestPath(home.Root, "folio")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Repeat([]byte(" "), int(maxManifestBytes)+1), 0o600); err != nil {
		t.Fatal(err)
	}
	_, exists, err := executeInstalledApp(home, "", nil, "folio", []string{"list"})
	if !exists || err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize manifest exists=%v err=%v", exists, err)
	}
}

func TestExecuteInstalledAppBoundsTheResponse(t *testing.T) {
	defer func(old int64) { maxResponseBytes = old }(maxResponseBytes)
	maxResponseBytes = 50
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), 51))
	}))
	defer server.Close()
	home := helpHome(t, server.URL)
	if _, _, err := executeInstalledApp(home, "", nil, "folio", []string{"list"}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize response err=%v", err)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
