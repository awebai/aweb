package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
)

// The install of an app's identity tools for an identity with no team
// (aweb-aeiz item 4; docs/app-manifest.md, "Installing for an identity with
// no team").

const (
	hallV3Path = "/.well-known/hall-v3.json"
	hallV4Path = "/.well-known/hall-v4.json"
)

const (
	hallTeamTool     = `{"name":"present","description":"Present a deck.","method":"POST","path":"/v1/present","input_schema":{"type":"object","properties":{"slug":{"type":"string"}}},"params":[{"name":"slug","in":"body"}],"body":{"mode":"json"},"mutation":true}`
	hallIdentityTool = `{"name":"invite","description":"Accept an invitation.","method":"POST","path":"/v1/invite","auth":"identity","input_schema":{"type":"object","properties":{"code":{"type":"string"}}},"params":[{"name":"code","in":"body"}],"body":{"mode":"json"},"mutation":true}`
	hallNoneTool     = `{"name":"status","description":"Read the hall's status.","method":"GET","path":"/v1/status","auth":"none","input_schema":{"type":"object","properties":{}},"params":[],"mutation":false}`
)

func hallManifest(version, origin string, tools ...string) []byte {
	return []byte(`{"manifest_version":` + version + `,"app":{"id":"hall","version":"1.0.0","origin":"` + origin + `"},"tools":[` + strings.Join(tools, ",") + `]}`)
}

// identityOrigin is an app origin serving documents by path, answering 302
// where told to, and recording every tool request.
type identityOrigin struct {
	recordingApp
	server    *httptest.Server
	mu        sync.Mutex
	documents map[string][]byte
	redirects map[string]string
	tools     atomic.Int64
}

func serveIdentityOrigin(t *testing.T) *identityOrigin {
	t.Helper()
	o := &identityOrigin{documents: map[string][]byte{}, redirects: map[string]string{}}
	o.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		document, served := o.documents[r.URL.Path]
		target := o.redirects[r.URL.Path]
		o.mu.Unlock()
		switch {
		case target != "":
			http.Redirect(w, r, target, http.StatusFound)
		case served:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(document)
		case strings.HasPrefix(r.URL.Path, "/v1/"):
			o.tools.Add(1)
			o.recordingApp.mu.Lock()
			if o.seen == nil {
				o.seen = map[string]*http.Request{}
			}
			o.seen[r.URL.Path] = r.Clone(r.Context())
			o.recordingApp.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(o.server.Close)
	return o
}

func (o *identityOrigin) serve(path string, document []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.documents[path] = document
}

// catalog serves a catalog of the given variants, each already served at
// its path, and returns the catalog's bytes.
func (o *identityOrigin) catalog(t *testing.T, variants map[string]int) []byte {
	t.Helper()
	type entry struct {
		ManifestVersion int    `json:"manifest_version"`
		URL             string `json:"url"`
		Digest          string `json:"digest"`
	}
	entries := []entry{}
	o.mu.Lock()
	for path, version := range variants {
		entries = append(entries, entry{ManifestVersion: version, URL: path, Digest: appmanifest.ManifestDigest(o.documents[path])})
	}
	o.mu.Unlock()
	data, err := json.Marshal(map[string]any{"catalog_version": 1, "app_id": "hall", "variants": entries})
	if err != nil {
		t.Fatal(err)
	}
	o.serve(appmanifest.DiscoveryCatalogPath, data)
	return data
}

// hallOrigin serves hall's catalog of a version 3 variant with no identity
// tool and a version 4 variant with one, and returns the v4 bytes and the
// catalog's.
func hallOrigin(t *testing.T) (*identityOrigin, []byte, []byte) {
	t.Helper()
	o := serveIdentityOrigin(t)
	v4 := hallManifest("4", o.server.URL, hallTeamTool, hallIdentityTool, hallNoneTool)
	o.serve(hallV3Path, hallManifest("3", o.server.URL, hallTeamTool, hallNoneTool))
	o.serve(hallV4Path, v4)
	return o, v4, o.catalog(t, map[string]int{hallV3Path: 3, hallV4Path: 4})
}

// teamlessHome is a standing home with an identity and no membership:
// local, or global with a did:aw.
func teamlessHome(t *testing.T, scope string) (string, ed25519.PrivateKey, string) {
	t.Helper()
	key := newKey(t)
	root := memberHome(t, "https://registry.example", "", "", key, nil)
	didAW := ""
	if scope == "global" {
		didAW = awid.ComputeStableID(key.Public().(ed25519.PublicKey))
		writeIdentity(t, root, awconfig.WorktreeIdentity{DID: didOf(key), StableID: didAW, RegistryURL: "https://registry.example"})
	}
	return root, key, didAW
}

// awebFrom runs the built aweb with --json from home against a counting
// stand-in for every service locator, and requires that it made no service
// request: an identity install and its calls reach only the app.
func awebFrom(t *testing.T, home string, args ...string) installRun {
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
		append([]string{"--json", "--identity-home", home}, args...)...)
	if n := services.requests.Load(); n != 0 {
		t.Fatalf("%v made %d service request(s)", args, n)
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

func storedHall(t *testing.T, home string) []byte {
	t.Helper()
	data, err := os.ReadFile(manifestPluginManifestPath(home, "hall"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// From a home with no team, install --identity selects the catalog's
// version 4 variant and records its digest, the catalog's and the bytes,
// writing nothing to any membership and asking no service. Its identity tool
// sends the identity-only envelope, its none tool goes unsigned, its team
// tool is refused before any request, and --team is refused. Remove
// removes it.
func TestAnIdentityInstallFromAHomeWithNoTeam(t *testing.T) {
	for _, scope := range []string{"local", "global"} {
		t.Run(scope, func(t *testing.T) {
			origin, v4, catalog := hallOrigin(t)
			home, key, didAW := teamlessHome(t, scope)

			got := awebFrom(t, home, "plugin", "install", origin.server.URL, "--identity")
			if got.exit != 0 {
				t.Fatalf("install --identity: exit %d\n%s", got.exit, got.stdout)
			}
			var out identityInstallOutput
			if err := json.Unmarshal([]byte(got.stdout), &out); err != nil {
				t.Fatalf("%v\n%s", err, got.stdout)
			}
			want := identityInstall{AppID: "hall", Origin: origin.server.URL, ManifestVersion: 4,
				ManifestSHA256: appmanifest.ManifestDigest(v4), CatalogSHA256: appmanifest.ManifestDigest(catalog), InstalledAt: out.Install.InstalledAt}
			if out.Status != "installed" || out.Install != want || out.Install.InstalledAt == "" {
				t.Fatalf("install recorded %+v, want %+v", out, want)
			}
			if record, err := loadIdentityInstall(home, "hall"); err != nil || record == nil || *record != want {
				t.Fatalf("stored record %+v (%v), want %+v", record, err, want)
			}
			if !bytes.Equal(storedHall(t, home), v4) {
				t.Fatal("the stored manifest is not the v4 variant's bytes")
			}
			for _, absent := range []string{"teams.yaml", "team-certs", appApprovalsFile, filepath.Join(pluginsDir, "hall", "provenance.json")} {
				if _, err := os.Lstat(filepath.Join(home, absent)); err == nil {
					t.Fatalf("an identity install wrote %s", absent)
				}
			}

			if called := awebFrom(t, home, "hall", "invite", "--code", "c0de"); called.exit != 0 {
				t.Fatalf("identity tool: exit %d\n%s", called.exit, called.stdout)
			}
			r := origin.request(t, "/v1/invite")
			signed := signedPayload(t, r, key)
			if claim, present := signed["did_aw"]; !present || claim != didAW {
				t.Fatalf("did_aw claim %v (present %v), want %q", claim, present, didAW)
			}
			if _, ok := signed["team_id"]; ok || r.Header.Get("X-AWEB-DID-AW") != didAW {
				t.Fatalf("not the identity-only envelope: %v, X-AWEB-DID-AW %q", signed, r.Header.Get("X-AWEB-DID-AW"))
			}

			if called := awebFrom(t, home, "hall", "status"); called.exit != 0 {
				t.Fatalf("none tool: exit %d\n%s", called.exit, called.stdout)
			}
			if auth := origin.request(t, "/v1/status").Header.Get("Authorization"); auth != "" {
				t.Fatalf("the none tool was signed: %q", auth)
			}

			before := origin.tools.Load()
			if refused := awebFrom(t, home, "hall", "present", "--slug", "pitch"); refused.exit == 0 || refused.code != "team_installation_required" || !strings.Contains(refused.stdout, "needs a team installation of hall") {
				t.Fatalf("team tool: exit %d code %q\n%s", refused.exit, refused.code, refused.stdout)
			}
			if refused := awebFrom(t, home, "--team", "crew:hall.test", "hall", "invite", "--code", "c0de"); refused.exit == 0 || !strings.Contains(refused.stdout, "--team has no part") {
				t.Fatalf("--team: exit %d\n%s", refused.exit, refused.stdout)
			}
			if n := origin.tools.Load() - before; n != 0 {
				t.Fatalf("a refused call reached the app %d time(s)", n)
			}

			if listed := awebFrom(t, home, "plugin", "list"); listed.exit != 0 || !strings.Contains(listed.stdout, `"approval_status":"identity"`) {
				t.Fatalf("list: exit %d\n%s", listed.exit, listed.stdout)
			}
			if removed := awebFrom(t, home, "plugin", "remove", "hall"); removed.exit != 0 {
				t.Fatalf("remove: exit %d\n%s", removed.exit, removed.stdout)
			}
			if _, err := os.Lstat(manifestPluginDir(home, "hall")); !os.IsNotExist(err) {
				t.Fatalf("remove left the app's store: %v", err)
			}
		})
	}
}

// Install --identity refuses, storing nothing, a v3-only app, a v4 with no
// identity tool, a variant whose bytes are not the catalog's digest, a
// redirect, and a plain install from a home with no team names --identity.
func TestAnIdentityInstallRefuses(t *testing.T) {
	cases := map[string]struct {
		serve func(t *testing.T, o *identityOrigin)
		args  func(origin string) []string
		code  string
		says  string
	}{
		"a v3-only app": {
			serve: func(t *testing.T, o *identityOrigin) {
				o.serve(hallV3Path, hallManifest("3", o.server.URL, hallTeamTool, hallNoneTool))
				o.catalog(t, map[string]int{hallV3Path: 3})
			},
			code: "identity_tools_required", says: "this app has no tools a teamless identity can use",
		},
		"a v4 with no identity tool": {
			serve: func(t *testing.T, o *identityOrigin) {
				o.serve(hallV4Path, hallManifest("4", o.server.URL, hallTeamTool, hallNoneTool))
				o.catalog(t, map[string]int{hallV4Path: 4})
			},
			code: "identity_tools_required", says: "this app has no tools a teamless identity can use",
		},
		"a digest mismatch": {
			serve: func(t *testing.T, o *identityOrigin) {
				o.serve(hallV4Path, hallManifest("4", o.server.URL, hallTeamTool, hallIdentityTool))
				o.catalog(t, map[string]int{hallV4Path: 4})
				o.serve(hallV4Path, hallManifest("4", o.server.URL, hallIdentityTool))
			},
			code: appmanifest.CodeVariantDigestMismatch,
		},
		"a redirect": {
			serve: func(t *testing.T, o *identityOrigin) {
				o.serve("/moved.json", hallManifest("4", o.server.URL, hallIdentityTool))
				o.mu.Lock()
				o.redirects[appmanifest.LegacyManifestPath] = "/moved.json"
				o.mu.Unlock()
			},
			code: appmanifest.CodeLegacyUnavailable, says: "HTTP 302",
		},
		"a plain install from a home with no team": {
			serve: func(t *testing.T, o *identityOrigin) {
				o.serve(hallV4Path, hallManifest("4", o.server.URL, hallIdentityTool))
				o.catalog(t, map[string]int{hallV4Path: 4})
			},
			args: func(origin string) []string { return []string{"plugin", "install", origin} },
			code: "team_required", says: "--identity",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			o := serveIdentityOrigin(t)
			c.serve(t, o)
			home, _, _ := teamlessHome(t, "local")
			args := []string{"plugin", "install", o.server.URL, "--identity"}
			if c.args != nil {
				args = c.args(o.server.URL)
			}
			got := awebFrom(t, home, args...)
			if got.exit == 0 || got.code != c.code || !strings.Contains(got.stdout, c.says) {
				t.Fatalf("exit %d code %q, want %s saying %q\n%s", got.exit, got.code, c.code, c.says, got.stdout)
			}
			assertStoreEmpty(t, home)
		})
	}
}

// The record pins the digest: a changed manifest at the origin is not used,
// update --identity shows the change and replaces nothing until the person
// confirms its exact digest, and then the new manifest is used.
func TestAnIdentityInstallIsPinnedUntilAConfirmedUpdate(t *testing.T) {
	origin, v4, _ := hallOrigin(t)
	home, _, _ := teamlessHome(t, "local")
	if got := awebFrom(t, home, "plugin", "install", origin.server.URL, "--identity"); got.exit != 0 {
		t.Fatalf("install: exit %d\n%s", got.exit, got.stdout)
	}
	rejoin := `{"name":"rejoin","description":"Rejoin a hall.","method":"POST","path":"/v1/rejoin","auth":"identity","input_schema":{"type":"object","properties":{}},"params":[],"body":{"mode":"json"},"mutation":true}`
	changed := hallManifest("4", origin.server.URL, hallTeamTool, hallIdentityTool, hallNoneTool, rejoin)
	origin.serve(hallV4Path, changed)
	origin.catalog(t, map[string]int{hallV4Path: 4})
	newDigest := appmanifest.ManifestDigest(changed)

	if got := awebFrom(t, home, "hall", "rejoin"); got.exit == 0 || !strings.Contains(got.stdout, `tool "rejoin" not found`) {
		t.Fatalf("a tool only the changed manifest has ran: exit %d\n%s", got.exit, got.stdout)
	}
	for _, confirm := range [][]string{nil, {"--confirm-digest", appmanifest.ManifestDigest(v4)}} {
		got := awebFrom(t, home, append([]string{"plugin", "update", "hall", "--identity"}, confirm...)...)
		if got.exit == 0 || got.code != "app_manifest_changed" || !strings.Contains(got.stdout, newDigest) {
			t.Fatalf("update %v: exit %d code %q\n%s", confirm, got.exit, got.code, got.stdout)
		}
		if !bytes.Equal(storedHall(t, home), v4) {
			t.Fatalf("update %v replaced the manifest without confirmation", confirm)
		}
	}
	if got := awebFrom(t, home, "plugin", "update", "hall", "--identity", "--confirm-digest", newDigest); got.exit != 0 || !strings.Contains(got.stdout, `"status":"updated"`) {
		t.Fatalf("confirmed update: exit %d\n%s", got.exit, got.stdout)
	}
	if !bytes.Equal(storedHall(t, home), changed) {
		t.Fatal("the confirmed update did not store the changed manifest")
	}
	if got := awebFrom(t, home, "hall", "rejoin"); got.exit != 0 {
		t.Fatalf("the confirmed manifest's tool: exit %d\n%s", got.exit, got.stdout)
	}
	if got := awebFrom(t, home, "plugin", "update", "hall", "--identity"); got.exit != 0 || !strings.Contains(got.stdout, `"status":"unchanged"`) {
		t.Fatalf("update of an unchanged manifest: exit %d\n%s", got.exit, got.stdout)
	}
}

// --identity is refused where the home has a team installation of the app,
// and a team install from another origin than the identity install's is
// refused before any service request.
func TestIdentityAndTeamInstallsOfOneAppDoNotMix(t *testing.T) {
	origin, v4, _ := hallOrigin(t)

	teamHome, _ := signingResident(t, origin.server.URL)
	installForTest(t, teamHome.Root, v4, "", "")
	if got := awebFrom(t, teamHome.Root, "plugin", "install", origin.server.URL, "--identity"); got.exit == 0 || got.code != "app_installed_for_team" {
		t.Fatalf("--identity over a team installation: exit %d code %q\n%s", got.exit, got.code, got.stdout)
	}
	if record, _ := loadIdentityInstall(teamHome.Root, "hall"); record != nil {
		t.Fatal("an identity record was written beside the team installation")
	}

	home, _ := signingResident(t, origin.server.URL)
	record := identityInstall{AppID: "hall", Origin: "https://hall.elsewhere.test", ManifestVersion: 4, ManifestSHA256: appmanifest.ManifestDigest(v4), InstalledAt: "2026-12-23T00:00:00Z"}
	if err := saveIdentityInstall(home.Root, "hall", record, v4); err != nil {
		t.Fatal(err)
	}
	if got := awebFrom(t, home.Root, "plugin", "install", origin.server.URL); got.exit == 0 || got.code != "app_installed_for_identity" {
		t.Fatalf("a team install from another origin: exit %d code %q\n%s", got.exit, got.code, got.stdout)
	}
	if kept, _ := loadIdentityInstall(home.Root, "hall"); kept == nil || *kept != record {
		t.Fatalf("the refused team install changed the identity record: %+v", kept)
	}
}

// A team installation of the app from the identity install's origin
// replaces the identity record.
func TestATeamInstallReplacesTheIdentityInstall(t *testing.T) {
	g, signed := residentReading(t)
	manifest := folioManifest(t)
	if err := saveIdentityInstall(g.resident.Root, "folio", identityInstall{AppID: "folio", Origin: "https://folio.aweb.ai", ManifestVersion: 4,
		ManifestSHA256: "sha256:" + strings.Repeat("0", 64), InstalledAt: "2026-12-23T00:00:00Z"}, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	provenance := pluginProvenance{AppName: "folio", AppID: "folio", Origin: "https://folio.aweb.ai",
		RegisteredInstallationID: "inst-folio", RegisteredGeneration: 1, RegisteredTeam: g.w.teamID}
	if err := recordInstalledApp(g.resident, signed, "folio", "https://folio.aweb.ai", manifest, &provenance, true, 0); err != nil {
		t.Fatal(err)
	}
	if record, err := loadIdentityInstall(g.resident.Root, "folio"); err != nil || record != nil {
		t.Fatalf("the identity record survived the team install: %+v, %v", record, err)
	}
	if stored, err := os.ReadFile(manifestPluginManifestPath(g.resident.Root, "folio")); err != nil || !bytes.Equal(stored, manifest) {
		t.Fatalf("the team installation's manifest is not stored: %v", err)
	}
}

// A team installation that completed governs an identity record an
// interrupted replacement left beside it: its provenance is written last.
// Dispatch runs the team's tools, and update --identity refuses, changing
// nothing.
func TestACompletedTeamInstallGovernsAStaleIdentityRecord(t *testing.T) {
	origin, v4, _ := hallOrigin(t)
	home, _, _ := standingResident(t, origin.server.URL)
	stale := identityInstall{AppID: "hall", Origin: origin.server.URL, ManifestVersion: 4,
		ManifestSHA256: "sha256:" + strings.Repeat("0", 64), InstalledAt: "2026-12-23T00:00:00Z"}
	if err := saveIdentityInstall(home.Root, "hall", stale, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	installForTest(t, home.Root, v4, "", "")

	if _, _, err := executeInstalledApp(home, "", nil, "hall", []string{"present", "--slug", "pitch"}); err != nil {
		t.Fatalf("the team tool of a completed team installation: %v", err)
	}
	if origin.request(t, "/v1/present").Header.Get("X-AWID-Team-Certificate") == "" {
		t.Fatal("the team tool was not signed for the team")
	}
	got := awebFrom(t, home.Root, "plugin", "update", "hall", "--identity")
	if got.exit == 0 || got.code != "app_installed_for_team" {
		t.Fatalf("update --identity beside a team installation: exit %d code %q\n%s", got.exit, got.code, got.stdout)
	}
	if !bytes.Equal(storedHall(t, home.Root), v4) {
		t.Fatal("update --identity replaced the team installation's manifest")
	}

	// remove takes away only the stale identity record; the team's manifest
	// and provenance stay, and its tool still dispatches.
	if got := awebFrom(t, home.Root, "plugin", "remove", "hall"); got.exit != 0 || !strings.Contains(got.stdout, `"status":"stale_identity_record_removed"`) {
		t.Fatalf("remove beside a team installation: exit %d\n%s", got.exit, got.stdout)
	}
	if record, err := loadIdentityInstall(home.Root, "hall"); err != nil || record != nil {
		t.Fatalf("the stale identity record survived remove: %+v, %v", record, err)
	}
	if provenance, err := loadPluginProvenanceAt(home.Root, "hall"); err != nil || provenance == nil || !bytes.Equal(storedHall(t, home.Root), v4) {
		t.Fatalf("remove took the team installation's manifest or provenance: %+v, %v", provenance, err)
	}
	if _, _, err := executeInstalledApp(home, "", nil, "hall", []string{"present", "--slug", "again"}); err != nil {
		t.Fatalf("the team tool after remove: %v", err)
	}
}
