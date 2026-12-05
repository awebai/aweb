package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func appStoreHome(t *testing.T) standinghome.Home {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
	return standinghome.Home{Root: root, State: standinghome.StateStanding}
}

func TestAnEmptyHomeHasAnEmptyApprovalCatalog(t *testing.T) {
	home := appStoreHome(t)
	catalog, err := loadAppApprovals(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Version != 1 || len(catalog.Apps) != 0 || len(catalog.Installations) != 0 {
		t.Fatalf("catalog = %+v, want an empty version 1 catalog", catalog)
	}
}

func TestApprovingAnAppBindsItToTheTeamsInstallation(t *testing.T) {
	home := appStoreHome(t)
	if err := withHomeLock(home, func() error {
		return changeAppApproval(home.Root, "tasks", "https://tasks.example.test", "pilot:example.test", "inst-1")
	}); err != nil {
		t.Fatal(err)
	}
	catalog, err := loadAppApprovals(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Apps["tasks"] != "https://tasks.example.test" {
		t.Fatalf("apps = %v", catalog.Apps)
	}
	got := catalog.Installations["pilot:example.test"]["tasks"]
	if got.Origin != "https://tasks.example.test" || got.InstallationID != "inst-1" {
		t.Fatalf("installation binding = %+v", got)
	}
	info, err := os.Stat(appApprovalsPath(home.Root))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("app-approvals.json mode = %v, %v; want 0600", info, err)
	}
}

func TestAnApprovalNeedsTheTeamAndItsInstallation(t *testing.T) {
	home := appStoreHome(t)
	for _, tc := range []struct{ team, installation string }{{"", "inst-1"}, {"pilot:example.test", ""}} {
		err := changeAppApproval(home.Root, "tasks", "https://tasks.example.test", tc.team, tc.installation)
		if refusalCode(err) != "app_installation_approval_required" {
			t.Fatalf("team=%q installation=%q: got %v, want app_installation_approval_required", tc.team, tc.installation, err)
		}
	}
	if _, err := os.Stat(appApprovalsPath(home.Root)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused approval wrote the catalog: %v", err)
	}
}

func TestAnInvalidApprovalCatalogIsRefused(t *testing.T) {
	for name, body := range map[string]string{
		"unknown field":         `{"version":1,"apps":{},"extra":true}`,
		"wrong version":         `{"version":2,"apps":{}}`,
		"missing apps":          `{"version":1}`,
		"non-canonical origin":  `{"version":1,"apps":{"tasks":"https://Tasks.example.test:443"}}`,
		"invalid app id":        `{"version":1,"apps":{"../tasks":"https://tasks.example.test"}}`,
		"binding without an id": `{"version":1,"apps":{},"installations":{"pilot:example.test":{"tasks":{"origin":"https://tasks.example.test","installation_id":""}}}}`,
		"binding without team":  `{"version":1,"apps":{},"installations":{" ":{"tasks":{"origin":"https://tasks.example.test","installation_id":"i"}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			home := appStoreHome(t)
			if err := os.WriteFile(appApprovalsPath(home.Root), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadAppApprovals(home.Root); refusalCode(err) != "app_approval_invalid" {
				t.Fatalf("got %v, want app_approval_invalid", err)
			}
		})
	}
}

func TestALinkedApprovalCatalogIsRefused(t *testing.T) {
	home := appStoreHome(t)
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(target, []byte(`{"version":1,"apps":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, appApprovalsPath(home.Root)); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAppApprovals(home.Root); err == nil {
		t.Fatal("a linked app-approvals.json was read")
	}
}

func TestAGrantSnapshotIsWrittenOnceAndReadBackExactly(t *testing.T) {
	home := appStoreHome(t)
	const grant = "0b5f4c1e-1d2a-4c3b-9e8f-7a6b5c4d3e2f"
	snap := &grantAppToolsSnapshot{
		Version: grantAppToolsSnapshotVersion,
		GrantID: grant,
		TeamID:  "pilot:example.test",
		Apps: map[string]grantAppSnapshot{"tasks": {
			InstallationID:  "inst-1",
			ManifestVersion: 3,
			ManifestSHA256:  "sha256:00",
			App:             appmanifest.App{ID: "tasks", Origin: "https://tasks.example.test"},
			Tools:           []appmanifest.Tool{{Name: "list"}},
		}},
	}
	if err := saveGrantAppToolsSnapshot(home.Root, snap); err != nil {
		t.Fatal(err)
	}
	if err := saveGrantAppToolsSnapshot(home.Root, snap); err == nil {
		t.Fatal("a grant's snapshot was written twice; it must never be replaced")
	}
	got, err := loadGrantAppToolsSnapshot(home.Root, grant)
	if err != nil {
		t.Fatal(err)
	}
	if got.GrantID != grant || got.Apps["tasks"].InstallationID != "inst-1" || got.Apps["tasks"].Tools[0].Name != "list" {
		t.Fatalf("snapshot read back as %+v", got)
	}
	path, _ := grantAppToolsPath(home.Root, grant)
	if !strings.HasSuffix(filepath.ToSlash(path), "grants/"+grant+"/app-tools.json") {
		t.Fatalf("snapshot path %s is not aw's grants/<grant-id>/app-tools.json", path)
	}
}

func TestAGrantSnapshotNeedsAGrantID(t *testing.T) {
	home := appStoreHome(t)
	if _, err := grantAppToolsPath(home.Root, "../escape"); err == nil {
		t.Fatal("a non-UUID grant id named a snapshot path")
	}
}
