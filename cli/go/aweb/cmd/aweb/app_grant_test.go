package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/grantapps"
)

const testTeam = "pilot:example.test"

// folioManifest is the deployed Folio manifest (internal/appmanifest/testdata),
// served from origin.
func folioManifest(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "appmanifest", "testdata", "folio-deployed.json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// installForTest records an installed, approved app through the store's own
// writers, as plugin install leaves it.
func installForTest(t *testing.T, home string, manifest []byte, approveTeam, installation string) {
	t.Helper()
	resolved, err := appmanifest.Load(manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	name := resolved.Manifest.App.ID
	origin, err := grantapps.CanonicalOrigin(resolved.Manifest.App.Origin)
	if err != nil {
		t.Fatal(err)
	}
	provenance := &pluginProvenance{AppName: name, AppID: name, Origin: resolved.Manifest.App.Origin}
	if err := saveInstalledManifest(home, name, manifest, provenance); err != nil {
		t.Fatal(err)
	}
	if approveTeam != "" {
		if err := changeAppApproval(home, name, origin, approveTeam, installation); err != nil {
			t.Fatal(err)
		}
	}
}

func folioAgentTools(t *testing.T) []string {
	t.Helper()
	resolved, err := appmanifest.Load(folioManifest(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	var tools []string
	for _, verb := range resolved.AgentTools {
		if tool, _ := resolved.Tool(verb); tool.Auth != "none" {
			tools = append(tools, verb)
		}
	}
	return tools
}

func toolNames(app grantapps.App) []string {
	var names []string
	for _, tool := range app.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestADefaultGrantTakesEveryApprovedAgentTool(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), testTeam, "inst-folio")
	apps, skipped, err := prepareGrantAppSnapshots(home, testTeam, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 0 {
		t.Fatalf("skipped = %+v", skipped)
	}
	folio, ok := apps["folio"]
	if !ok || folio.InstallationID != "inst-folio" || folio.App.Origin != "https://folio.aweb.ai" {
		t.Fatalf("folio snapshot = %+v", folio)
	}
	if got, want := toolNames(folio), folioAgentTools(t); !slices.Equal(got, want) || len(got) == 0 {
		t.Fatalf("tools = %v, want every signed agent tool %v", got, want)
	}
}

func TestADefaultGrantSkipsAnAppNotApprovedForThisTeam(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), "other:example.test", "inst-elsewhere")
	apps, skipped, err := prepareGrantAppSnapshots(home, testTeam, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 0 {
		t.Fatalf("apps = %v, want none for a team the resident did not approve", apps)
	}
	if len(skipped) != 1 || skipped[0].AppID != "folio" || skipped[0].Code != "app_installation_approval_required" {
		t.Fatalf("skipped = %+v", skipped)
	}
}

func TestADefaultGrantSkipsAnAppAtACoordinationOrigin(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), testTeam, "inst-folio")
	_, skipped, err := prepareGrantAppSnapshots(home, testTeam, []string{"https://folio.aweb.ai"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || skipped[0].Code != "app_origin_denied" {
		t.Fatalf("skipped = %+v, want app_origin_denied", skipped)
	}
}

func TestAnApprovalForAnotherOriginIsNotAdopted(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), testTeam, "inst-folio")
	if err := changeAppApproval(home, "folio", "https://folio.elsewhere.test", testTeam, "inst-folio"); err != nil {
		t.Fatal(err)
	}
	_, skipped, err := prepareGrantAppSnapshots(home, testTeam, nil, nil)
	if err != nil || len(skipped) != 1 || skipped[0].Code != "app_origin_mismatch" {
		t.Fatalf("skipped %+v, err %v; want app_origin_mismatch", skipped, err)
	}
}

func TestTheInventoryNamesWhatTheSnapshotHolds(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), testTeam, "inst-folio")
	apps, _, err := prepareGrantAppSnapshots(home, testTeam, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := folioAgentTools(t)
	slices.Sort(want)
	inventory := grantAppInventory(apps)
	if len(inventory) != 1 || inventory[0].AppID != "folio" || !slices.Equal(inventory[0].Tools, want) {
		t.Fatalf("inventory = %+v", inventory)
	}
}

func TestASnapshotIsNotWrittenWhenTheApprovalChangedDuringTheMint(t *testing.T) {
	g, signed := residentReading(t)
	home := g.resident
	installForTest(t, home.Root, folioManifest(t), g.w.teamID, "inst-folio")
	apps, _, err := prepareGrantAppSnapshots(home.Root, g.w.teamID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The resident re-approves Folio for a replaced installation while the
	// grant is being minted.
	if err := changeAppApproval(home.Root, "folio", "https://folio.aweb.ai", g.w.teamID, "inst-replaced"); err != nil {
		t.Fatal(err)
	}
	const grant = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	snap := &grantapps.Snapshot{Version: grantapps.SnapshotVersion, GrantID: grant, TeamID: g.w.teamID, Apps: apps}
	if err := writeGrantAppSnapshot(home, signed, snap); refusalCode(err) != "app_installation_changed" {
		t.Fatalf("got %v, want app_installation_changed", err)
	}
	path, _ := grantapps.Path(home.Root, grant)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a snapshot was written for a changed approval: %v", err)
	}
}

func TestASnapshotIsWrittenForAnUnchangedApproval(t *testing.T) {
	g, signed := residentReading(t)
	home := g.resident
	installForTest(t, home.Root, folioManifest(t), g.w.teamID, "inst-folio")
	apps, _, err := prepareGrantAppSnapshots(home.Root, g.w.teamID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const grant = "2c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	if err := writeGrantAppSnapshot(home, signed, &grantapps.Snapshot{Version: grantapps.SnapshotVersion, GrantID: grant, TeamID: g.w.teamID, Apps: apps}); err != nil {
		t.Fatal(err)
	}
	got, err := grantapps.Load(home.Root, grant)
	if err != nil || got.Apps["folio"].InstallationID != "inst-folio" {
		t.Fatalf("snapshot = %+v, %v", got, err)
	}
}

// Mint takes the resident's approvals as they stand: --app-tool and --bundle
// are not carried (docs/design/aweb-cli.md section 2.4), and either is
// refused as a usage error before any request.
func TestMintCarriesNoAppSelectionFlags(t *testing.T) {
	home := appStoreHome(t)
	for _, flag := range []string{"--app-tool=folio:list", "--bundle=folio"} {
		services := &appOrigin{}
		services.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			services.requests.Add(1)
			http.Error(w, "no service in this test", http.StatusServiceUnavailable)
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		run := runAweb(t, ctx, awebBinary(t), filepath.Dir(home.Root), services.server.URL, nil,
			"--identity-home", home.Root, "id", "grant", "mint", "--scope", "coord.read", "--out", filepath.Join(t.TempDir(), "seat"), flag)
		cancel()
		services.server.Close()
		if run.exit == 0 || !strings.Contains(string(run.stderr), "unknown flag") {
			t.Fatalf("mint %s: exit %d\nstdout: %s\nstderr: %s", flag, run.exit, run.stdout, run.stderr)
		}
		if n := services.requests.Load(); n != 0 {
			t.Fatalf("mint %s made %d request(s)", flag, n)
		}
	}
}
