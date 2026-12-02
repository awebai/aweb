package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// residentReading is a resident's real home on the real stack, and the
// signed reading of its binding a command starts from.
func residentReading(t *testing.T) (*grantWorld, standinghome.SignedService) {
	t.Helper()
	g := newMintWorld(t)
	signed, err := standinghome.LoadSignedService(g.resident, g.w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	return g, signed
}

// rebind makes the resident's home another member's while a command's
// network work runs, as a competing local writer would: under the home's
// lock, it replaces the identity record and the signing key with another real
// member's. It returns the replacement's bytes, which must survive.
func rebind(t *testing.T, g *grantWorld) map[string][]byte {
	t.Helper()
	other, _, _ := member(t, g.ctx, g.w, "replacement")
	replaced := map[string][]byte{}
	if err := withHomeLock(g.resident, func() error {
		for _, name := range []string{"identity.yaml", "signing.key"} {
			data, err := os.ReadFile(filepath.Join(other.Root, name))
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(g.resident.Root, name), data, 0o600); err != nil {
				return err
			}
			replaced[name] = data
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return replaced
}

func assertReplacementKept(t *testing.T, home standinghome.Home, replaced map[string][]byte) {
	t.Helper()
	for name, want := range replaced {
		got, err := os.ReadFile(filepath.Join(home.Root, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("the replacement's %s was changed: %v", name, err)
		}
	}
}

// A grant minted for one resident never records its app authority in the home
// once it belongs to another: the snapshot writer refuses before writing, so
// mint revokes the grant (revokeUnrecordedGrant), and the replacement's
// records stay as they are.
func TestASnapshotIsNotWrittenIntoAnotherResidentsHome(t *testing.T) {
	g, signed := residentReading(t)
	installForTest(t, g.resident.Root, folioManifest(t), g.w.teamID, "inst-folio")
	apps, _, err := prepareGrantAppSnapshots(g.resident.Root, g.w.teamID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	approvals, err := os.ReadFile(filepath.Join(g.resident.Root, appApprovalsFile))
	if err != nil {
		t.Fatal(err)
	}
	replaced := rebind(t, g)
	const grant = "3c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	err = writeGrantAppSnapshot(g.resident, signed, &grantAppToolsSnapshot{Version: grantAppToolsSnapshotVersion, GrantID: grant, TeamID: g.w.teamID, Apps: apps})
	if refusalCode(err) != "identity_changed" {
		t.Fatalf("got %v, want identity_changed", err)
	}
	path, _ := grantAppToolsPath(g.resident.Root, grant)
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("the grant's snapshot directory was written into the replacement's home: %v", err)
	}
	assertReplacementKept(t, g.resident, replaced)
	if now, err := os.ReadFile(filepath.Join(g.resident.Root, appApprovalsFile)); err != nil || !bytes.Equal(now, approvals) {
		t.Fatalf("the approvals changed: %v", err)
	}
}

// An installation registered for one resident is never approved in the home
// once it belongs to another. The refusal names what the server holds: the
// install is not reported as having done nothing.
func TestAnInstallIsNotRecordedIntoAnotherResidentsHome(t *testing.T) {
	g, signed := residentReading(t)
	manifest := folioManifest(t)
	replaced := rebind(t, g)
	provenance := pluginProvenance{AppName: "folio", AppID: "folio", Origin: "https://folio.aweb.ai",
		RegisteredInstallationID: "inst-folio", RegisteredGeneration: 3, RegisteredTeam: g.w.teamID}
	err := recordInstalledApp(g.resident, signed, "folio", "https://folio.aweb.ai", manifest, &provenance)
	if refusalCode(err) != "identity_changed" {
		t.Fatalf("got %v, want identity_changed", err)
	}
	if message := err.Error(); !strings.Contains(message, "registered installation inst-folio") || !strings.Contains(message, "generation 3") {
		t.Fatalf("the refusal does not name the registered installation: %q", message)
	}
	for _, name := range []string{appApprovalsFile, pluginsDir} {
		if _, err := os.Stat(filepath.Join(g.resident.Root, name)); !os.IsNotExist(err) {
			t.Fatalf("%s was written into the replacement's home: %v", name, err)
		}
	}
	assertReplacementKept(t, g.resident, replaced)
}

// The same resident's registration is approved and stored as before.
func TestAnInstallIsRecordedForTheResidentThatRegisteredIt(t *testing.T) {
	g, signed := residentReading(t)
	manifest := folioManifest(t)
	provenance := pluginProvenance{AppName: "folio", AppID: "folio", Origin: "https://folio.aweb.ai",
		RegisteredInstallationID: "inst-folio", RegisteredGeneration: 1, RegisteredTeam: g.w.teamID}
	if err := recordInstalledApp(g.resident, signed, "folio", "https://folio.aweb.ai", manifest, &provenance); err != nil {
		t.Fatal(err)
	}
	catalog, err := loadAppApprovals(g.resident.Root)
	if err != nil || catalog.Installations[g.w.teamID]["folio"].InstallationID != "inst-folio" {
		t.Fatalf("approvals = %+v, %v", catalog, err)
	}
	if stored, err := os.ReadFile(manifestPluginManifestPath(g.resident.Root, "folio")); err != nil || !bytes.Equal(stored, manifest) {
		t.Fatalf("the manifest was not stored: %v", err)
	}
}

// Mint reads the resident's app consent only from the home its signed
// reading named: a home rebound after that reading refuses at the consent
// read, before any grant is asked of the server.
func TestMintRefusesAHomeRebindBeforeItReadsConsent(t *testing.T) {
	g := newMintWorld(t)
	original, _, err := signedTeamClient(g.ctx, g.resident, g.w.teamID, nil)
	if err != nil {
		t.Fatal(err)
	}
	var replaced map[string][]byte
	afterBindingRead = func() {
		afterBindingRead = nil
		replaced = rebind(t, g)
	}
	t.Cleanup(func() { afterBindingRead = nil })
	_, err = executeGrantMint(g.ctx, g.resident, g.w.teamID, grantMintRequest{Scopes: []string{"coord.read"}, TTL: 10 * time.Minute, Out: seatPath(t)}, g.w.stack.TXTResolver())
	if refusalCode(err) != "identity_changed" {
		t.Fatalf("got %v, want identity_changed", err)
	}
	listed, err := original.ListIdentityGrants(g.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Grants) != 0 {
		t.Fatalf("a grant was minted for a rebound home: %+v", listed.Grants)
	}
	assertReplacementKept(t, g.resident, replaced)
}
