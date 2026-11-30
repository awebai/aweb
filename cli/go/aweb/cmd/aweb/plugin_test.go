package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// appOrigin serves one manifest at the legacy well-known path and counts
// every request it receives.
type appOrigin struct {
	server   *httptest.Server
	requests atomic.Int64
}

func serveManifest(t *testing.T, manifest func(origin string) string) *appOrigin {
	t.Helper()
	o := &appOrigin{}
	o.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.requests.Add(1)
		if r.URL.Path != "/.well-known/aweb-app.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(manifest(o.server.URL)))
	}))
	t.Cleanup(o.server.Close)
	return o
}

func appManifest(id, origin string) string {
	return `{"manifest_version":1,"app":{"id":"` + id + `","version":"1.0.0","origin":"` + origin + `"},"tools":[],"events":[]}`
}

type installRun struct {
	code   string
	stdout string
	exit   int
}

// installApp runs the built `aweb plugin install` from home against a
// counting stand-in for every service locator, so any request it makes is
// seen.
func installApp(t *testing.T, home, source string) installRun {
	t.Helper()
	services := &appOrigin{}
	services.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		services.requests.Add(1)
		http.Error(w, "no service in this test", http.StatusServiceUnavailable)
	}))
	t.Cleanup(services.server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	run := runAweb(t, ctx, awebBinary(t), filepath.Dir(home), services.server.URL, nil,
		"--json", "--identity-home", home, "plugin", "install", source)
	if n := services.requests.Load(); n != 0 {
		t.Fatalf("install made %d service request(s) before refusing", n)
	}
	var envelope struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(run.stdout, &envelope)
	if envelope.Error.Code == "" {
		_ = json.Unmarshal(run.stderr, &envelope)
	}
	return installRun{code: envelope.Error.Code, stdout: string(run.stdout) + string(run.stderr), exit: run.exit}
}

func standingTestHome(t *testing.T) string {
	t.Helper()
	root := filepath.Join(canonicalDir(t), "resident")
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	return root
}

func assertStoreEmpty(t *testing.T, home string) {
	t.Helper()
	for _, name := range []string{appApprovalsFile, pluginsDir} {
		if _, err := os.Lstat(filepath.Join(home, name)); err == nil {
			t.Fatalf("a refused install wrote %s", name)
		}
	}
}

func TestInstallRefusesAnExecutablePluginSource(t *testing.T) {
	home := standingTestHome(t)
	got := installApp(t, home, "./aw-notes")
	if got.exit == 0 || got.code != "executable_plugin_refused" {
		t.Fatalf("got exit %d code %q, want executable_plugin_refused\n%s", got.exit, got.code, got.stdout)
	}
	assertStoreEmpty(t, home)
}

func TestInstallRefusesFromAGrantSeat(t *testing.T) {
	seat := standingTestHome(t)
	for name, body := range map[string]string{standinghome.GrantFile: "version: 1\n", standinghome.GrantSigningKeyFile: "session key"} {
		if err := os.WriteFile(filepath.Join(seat, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	origin := serveManifest(t, func(o string) string { return appManifest("notes", o) })
	got := installApp(t, seat, origin.server.URL)
	if got.exit == 0 || got.code != "app_management_denied" {
		t.Fatalf("got exit %d code %q, want app_management_denied\n%s", got.exit, got.code, got.stdout)
	}
	if n := origin.requests.Load(); n != 0 {
		t.Fatalf("a grant seat fetched the manifest (%d requests)", n)
	}
}

func TestInstallRefusesADamagedCatalogBeforeFetchingTheManifest(t *testing.T) {
	home := standingTestHome(t)
	if err := os.WriteFile(filepath.Join(home, appApprovalsFile), []byte(`{"version":2,"apps":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	origin := serveManifest(t, func(o string) string { return appManifest("notes", o) })
	got := installApp(t, home, origin.server.URL)
	if got.exit == 0 || got.code != "app_approval_invalid" {
		t.Fatalf("got exit %d code %q, want app_approval_invalid\n%s", got.exit, got.code, got.stdout)
	}
	if n := origin.requests.Load(); n != 0 {
		t.Fatalf("the manifest was fetched despite a damaged catalog (%d requests)", n)
	}
}

func TestInstallRefusesAManifestClaimingAnotherOrigin(t *testing.T) {
	home := standingTestHome(t)
	origin := serveManifest(t, func(string) string { return appManifest("notes", "https://notes.elsewhere.test") })
	got := installApp(t, home, origin.server.URL)
	if got.exit == 0 || got.code != "origin_verification_required" {
		t.Fatalf("got exit %d code %q, want origin_verification_required\n%s", got.exit, got.code, got.stdout)
	}
	assertStoreEmpty(t, home)
}

func TestInstallRefusesAnAppNamedForABuiltInCommand(t *testing.T) {
	home := standingTestHome(t)
	for _, id := range []string{"mail", "plugin", "channel"} {
		origin := serveManifest(t, func(o string) string { return appManifest(id, o) })
		got := installApp(t, home, origin.server.URL)
		if got.exit == 0 || got.code != "manifest_invalid" || !strings.Contains(got.stdout, "is reserved built-in command") {
			t.Fatalf("app id %q: got exit %d code %q, want manifest_invalid naming the reserved command\n%s", id, got.exit, got.code, got.stdout)
		}
	}
	assertStoreEmpty(t, home)
}
