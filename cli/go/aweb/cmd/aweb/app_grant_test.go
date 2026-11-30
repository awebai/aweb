package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/awebai/aw/aweb/internal/appmanifest"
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
	origin, err := canonicalAppOrigin(resolved.Manifest.App.Origin)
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

func toolNames(app grantAppSnapshot) []string {
	var names []string
	for _, tool := range app.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func TestADefaultGrantTakesEveryApprovedAgentTool(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), testTeam, "inst-folio")
	apps, skipped, err := prepareGrantAppSnapshots(home, testTeam, false, nil, nil, nil)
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
	apps, skipped, err := prepareGrantAppSnapshots(home, testTeam, false, nil, nil, nil)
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
	_, skipped, err := prepareGrantAppSnapshots(home, testTeam, false, nil, []string{"https://folio.aweb.ai"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || skipped[0].Code != "app_origin_denied" {
		t.Fatalf("skipped = %+v, want app_origin_denied", skipped)
	}
}

func TestAnExplicitAppToolOnlyNarrowsTheApproval(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), testTeam, "inst-folio")
	apps, _, err := prepareGrantAppSnapshots(home, testTeam, true, []string{"folio:list"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := toolNames(apps["folio"]); !slices.Equal(got, []string{"list"}) || apps["folio"].InstallationID != "inst-folio" {
		t.Fatalf("snapshot = %+v, want only folio:list on inst-folio", apps["folio"])
	}
}

func TestAnExplicitAppToolCannotApproveAnything(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), "", "")
	_, _, err := prepareGrantAppSnapshots(home, testTeam, true, []string{"folio:list"}, nil, nil)
	if refusalCode(err) != "app_installation_approval_required" {
		t.Fatalf("got %v, want app_installation_approval_required", err)
	}
}

func TestAnExplicitAppToolIsRefusedWhenMalformed(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), testTeam, "inst-folio")
	for _, spec := range []string{"folio", "folio:", ":list", "folio:*", "folio:no-such-tool", "absent:list"} {
		if _, _, err := prepareGrantAppSnapshots(home, testTeam, true, []string{spec}, nil, nil); err == nil {
			t.Fatalf("--app-tool %q was accepted", spec)
		}
	}
}

func TestAnApprovalForAnotherOriginIsNotAdopted(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), testTeam, "inst-folio")
	if err := changeAppApproval(home, "folio", "https://folio.elsewhere.test", testTeam, "inst-folio"); err != nil {
		t.Fatal(err)
	}
	_, skipped, err := prepareGrantAppSnapshots(home, testTeam, false, nil, nil, nil)
	if err != nil || len(skipped) != 1 || skipped[0].Code != "app_origin_mismatch" {
		t.Fatalf("default: skipped %+v, err %v; want app_origin_mismatch", skipped, err)
	}
	if _, _, err := prepareGrantAppSnapshots(home, testTeam, true, []string{"folio:list"}, nil, nil); refusalCode(err) != "app_origin_mismatch" {
		t.Fatalf("explicit: got %v, want app_origin_mismatch", err)
	}
}

func TestTheInventoryNamesWhatTheSnapshotHolds(t *testing.T) {
	home := appStoreHome(t).Root
	installForTest(t, home, folioManifest(t), testTeam, "inst-folio")
	apps, _, err := prepareGrantAppSnapshots(home, testTeam, true, []string{"folio:show,folio:list"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	inventory := grantAppInventory(apps)
	if len(inventory) != 1 || inventory[0].AppID != "folio" || !slices.Equal(inventory[0].Tools, []string{"list", "show"}) {
		t.Fatalf("inventory = %+v", inventory)
	}
}

func TestASnapshotIsNotWrittenWhenTheApprovalChangedDuringTheMint(t *testing.T) {
	home := appStoreHome(t)
	installForTest(t, home.Root, folioManifest(t), testTeam, "inst-folio")
	apps, _, err := prepareGrantAppSnapshots(home.Root, testTeam, false, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The resident re-approves Folio for a replaced installation while the
	// grant is being minted.
	if err := changeAppApproval(home.Root, "folio", "https://folio.aweb.ai", testTeam, "inst-replaced"); err != nil {
		t.Fatal(err)
	}
	const grant = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	snap := &grantAppToolsSnapshot{Version: grantAppToolsSnapshotVersion, GrantID: grant, TeamID: testTeam, Apps: apps}
	if err := writeGrantAppSnapshot(home, snap); refusalCode(err) != "app_installation_changed" {
		t.Fatalf("got %v, want app_installation_changed", err)
	}
	path, _ := grantAppToolsPath(home.Root, grant)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("a snapshot was written for a changed approval: %v", err)
	}
}

func TestASnapshotIsWrittenForAnUnchangedApproval(t *testing.T) {
	home := appStoreHome(t)
	installForTest(t, home.Root, folioManifest(t), testTeam, "inst-folio")
	apps, _, err := prepareGrantAppSnapshots(home.Root, testTeam, false, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	const grant = "2c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	if err := writeGrantAppSnapshot(home, &grantAppToolsSnapshot{Version: grantAppToolsSnapshotVersion, GrantID: grant, TeamID: testTeam, Apps: apps}); err != nil {
		t.Fatal(err)
	}
	got, err := loadGrantAppToolsSnapshot(home.Root, grant)
	if err != nil || got.Apps["folio"].InstallationID != "inst-folio" {
		t.Fatalf("snapshot = %+v, %v", got, err)
	}
}
