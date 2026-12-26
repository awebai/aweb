package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/grantapps"
)

// The apps a newly minted grant may call, as aw selects them
// (cli/go/cmd/aw/grant_app_tools.go:57-176, 248-264;
// app_approvals.go:194-265; app_installation_approval.go:82-109). Only this
// resident's binding to the selected team's installation supplies authority,
// and each app is checked against the team's current installation before the
// grant is minted. aw's --app-tool selection has no caller and is not carried
// (docs/design/aweb-cli.md section 2.4).

// grantAppInventoryItem is what a mint answer reports: what was committed to
// the grant's snapshot, never what was requested.
type grantAppInventoryItem struct {
	AppID          string   `json:"app_id"`
	Origin         string   `json:"origin"`
	ManifestSHA256 string   `json:"manifest_sha256"`
	Tools          []string `json:"tools"`
}

func grantAppInventory(apps map[string]grantapps.App) []grantAppInventoryItem {
	out := make([]grantAppInventoryItem, 0, len(apps))
	for name, app := range apps {
		item := grantAppInventoryItem{AppID: name, Origin: app.App.Origin, ManifestSHA256: app.ManifestSHA256, Tools: []string{}}
		for _, tool := range app.Tools {
			item.Tools = append(item.Tools, tool.Name)
		}
		sort.Strings(item.Tools)
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AppID < out[j].AppID })
	return out
}

// skippedGrantApp is an approved app a default mint left out, with why and
// how to re-approve it.
type skippedGrantApp struct {
	AppID           string   `json:"app_id"`
	Code            string   `json:"code"`
	Origin          string   `json:"origin,omitempty"`
	RecoveryCommand []string `json:"recovery_command,omitempty"`
}

type appSnapshotFailure struct {
	code string
	err  error
}

func (e *appSnapshotFailure) Error() string { return e.err.Error() }
func (e *appSnapshotFailure) Unwrap() error { return e.err }

func snapshotFailure(code string, err error) error { return &appSnapshotFailure{code: code, err: err} }

// prepareGrantAppSnapshots is aw's default selection
// (cli/go/cmd/aw/app_approvals.go:194-265): every signed agent tool of each
// app this resident approved for the team's installation, and the rest
// skipped with a reason. A damaged catalog refuses.
func prepareGrantAppSnapshots(home, teamID string, deniedOrigins []string, reserved map[string]bool) (map[string]grantapps.App, []skippedGrantApp, error) {
	skipped := []skippedGrantApp{}
	catalog, err := loadAppApprovals(home)
	if err != nil {
		return nil, nil, err
	}
	names := make([]string, 0, len(catalog.Apps))
	for name := range catalog.Apps {
		names = append(names, name)
	}
	for name := range catalog.Installations[teamID] {
		if _, ok := catalog.Apps[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	apps := map[string]grantapps.App{}
	for _, name := range names {
		approval, bound := catalog.Installations[teamID][name]
		if !bound {
			skipped = append(skipped, skippedGrantApp{AppID: name, Code: "app_installation_approval_required", Origin: catalog.Apps[name]})
			continue
		}
		snapshot, err := buildGrantAppSnapshot(home, name, approval.Origin, deniedOrigins, reserved)
		if err != nil {
			code := "app_manifest_invalid"
			var failure *appSnapshotFailure
			if errors.As(err, &failure) {
				code = failure.code
			}
			skipped = append(skipped, skippedGrantApp{AppID: name, Code: code, Origin: approval.Origin})
			continue
		}
		snapshot.InstallationID = approval.InstallationID
		apps[name] = snapshot
	}
	return apps, skipped, nil
}

// buildGrantAppSnapshot is aw's buildGrantAppSnapshotsWithApprovals
// (cli/go/cmd/aw/grant_app_tools.go:94-175) for one approved app, reading the
// home's own installed manifest. It fails closed on anything ambiguous: a
// duplicate tool, a manifest naming another app, an origin other than the one
// the resident approved, or a coordination or registry origin. Every signed
// agent tool is taken.
func buildGrantAppSnapshot(home, name, approvedOrigin string, deniedOrigins []string, reserved map[string]bool) (grantapps.App, error) {
	if err := validAppName(name); err != nil {
		return grantapps.App{}, err
	}
	data, err := readFileBounded(manifestPluginManifestPath(home, name), maxManifestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return grantapps.App{}, snapshotFailure("app_missing", usage("app %q is not installed", name))
		}
		return grantapps.App{}, err
	}
	resolved, err := appmanifest.Load(data, reserved)
	if err != nil {
		return grantapps.App{}, fmt.Errorf("installed manifest for %s: %w", name, manifestError(err))
	}
	sum := sha256.Sum256(data)
	return grantAppOf(name, resolved, "sha256:"+hex.EncodeToString(sum[:]), approvedOrigin, deniedOrigins)
}

// grantAppOf is the snapshot of an app's signed agent tools, from the manifest
// that was approved for approvedOrigin.
func grantAppOf(name string, resolved *appmanifest.Resolved, digest, approvedOrigin string, deniedOrigins []string) (grantapps.App, error) {
	manifest := resolved.Manifest
	if manifest.App.ID != name {
		return grantapps.App{}, snapshotFailure("app_manifest_mismatch", refuse("app_manifest_mismatch", "app_manifest_mismatch: installed app id differs from %s", name))
	}
	counts := map[string]int{}
	byName := map[string]appmanifest.Tool{}
	for _, tool := range manifest.Tools {
		counts[strings.TrimSpace(tool.Name)]++
		byName[strings.TrimSpace(tool.Name)] = tool
	}
	origin, err := grantapps.CanonicalOrigin(manifest.App.Origin)
	if err != nil {
		return grantapps.App{}, fmt.Errorf("app %s origin: %w", name, err)
	}
	if approvedOrigin != origin {
		return grantapps.App{}, snapshotFailure("app_origin_mismatch", refuse("app_origin_mismatch", "app_origin_mismatch: %s differs from resident approval; reinstall to approve", name))
	}
	if grantapps.CanonicalOriginSet(deniedOrigins)[origin] {
		return grantapps.App{}, snapshotFailure("app_origin_denied", refuse("app_origin_denied", "app %s origin %s is a coordination or registry origin; grants cannot sign app requests to it", name, origin))
	}
	snap := grantapps.App{ManifestVersion: manifest.ManifestVersion, ManifestSHA256: digest, App: manifest.App}
	for _, verb := range resolved.AgentTools {
		tool := byName[verb]
		// A grant carries team authority only: an unsigned tool needs none,
		// and an identity tool is never signed with a grant.
		if auth := strings.TrimSpace(tool.Auth); auth == "none" || auth == "identity" {
			continue
		}
		if counts[verb] > 1 {
			return grantapps.App{}, usage("app %s tool %s: manifest declares the tool more than once", name, verb)
		}
		if err := resolved.CheckAgentTool(verb); err != nil {
			return grantapps.App{}, usage("app %s tool %s: %v", name, verb, manifestError(err))
		}
		snap.Tools = append(snap.Tools, tool)
	}
	return snap, nil
}

// teamGrantApps are the apps that teamID has installed, for the grant of its
// own permanent agent's run (docs/app-installation-api.md, "Commands from the
// team's installation"): the team's admin approved each one, and the manifest
// is the one that the installation pins. An app that cannot be read is left
// out and named; it stops no start. runApps is what the run may read of them.
func teamGrantApps(ctx context.Context, client *aweb.Client, teamID string, deniedOrigins []string, reserved map[string]bool, leftOut func(string, ...any)) (map[string]grantapps.App, runApps) {
	ctx, cancel := context.WithTimeout(ctx, teamGrantAppsWithin)
	defer cancel()
	apps, run := map[string]grantapps.App{}, runApps{manifests: map[string]*teamApp{}}
	installed, err := grantapps.ActiveInstallations(ctx, client, teamID)
	if err != nil {
		leftOut("This run has none of the apps of %s: they could not be read: %v", teamID, err)
		return apps, run
	}
	run.installed = &pluginInstalledOutput{TeamID: teamID, Apps: []string{}}
	names := slices.Sorted(maps.Keys(installed))
	snapshots, read, failures := make([]grantapps.App, len(names)), make([]*teamApp, len(names)), make([]error, len(names))
	// At once, so that one that does not answer takes no time from the others.
	var reads sync.WaitGroup
	for i, name := range names {
		reads.Go(func() {
			snapshots[i], read[i], failures[i] = teamGrantApp(ctx, teamID, name, installed[name], deniedOrigins, reserved)
		})
	}
	reads.Wait()
	for i, name := range names {
		if failures[i] != nil {
			leftOut("This run is without %s, an app of %s: %v", name, teamID, failures[i])
			run.installed.LeftOut = append(run.installed.LeftOut, name)
			continue
		}
		apps[name], run.manifests[name] = snapshots[i], read[i]
		run.installed.Apps = append(run.installed.Apps, name)
	}
	return apps, run
}

// teamGrantAppsWithin bounds what all of a team's apps may take of a start,
// which gives the whole mint a minute (framework, permanent-run.mjs).
const teamGrantAppsWithin = 10 * time.Second

func teamGrantApp(ctx context.Context, teamID, name string, installation grantapps.Installation, deniedOrigins []string, reserved map[string]bool) (grantapps.App, *teamApp, error) {
	if err := validAppName(name); err != nil {
		return grantapps.App{}, nil, err
	}
	app, err := pinnedTeamApp(ctx, teamID, name, installation, reserved)
	if err != nil {
		return grantapps.App{}, nil, err
	}
	snapshot, err := grantAppOf(name, app.Resolved, installation.Digest, installation.Origin, deniedOrigins)
	if err != nil {
		return grantapps.App{}, nil, err
	}
	snapshot.InstallationID = installation.InstallationID
	return snapshot, app, nil
}

// seatAppsRoot is where the manifests of a run's apps are, laid out as in a
// home. It is beside the seat: a client of an earlier release refuses a seat
// that holds a name it does not know (internal/olderclient).
func seatAppsRoot(seat string) string { return seat + ".apps" }

// runApps is what a permanent run keeps of its team's apps for the agent: to
// list the apps, read their help and call the tools that nobody signs. It
// gives no authority; custody signs by the resident's snapshot alone.
type runApps struct {
	// installed is the run's answer to aweb plugin installed; nil when the
	// team's apps could not be read.
	installed *pluginInstalledOutput
	manifests map[string]*teamApp
}

func seatInstalledPath(seat string) string {
	return filepath.Join(seatAppsRoot(seat), "installed.json")
}

func (r runApps) save(seat string) error {
	if r.installed == nil {
		return nil
	}
	for name, app := range r.manifests {
		if err := saveInstalledManifest(seatAppsRoot(seat), name, app.Manifest, &pluginProvenance{
			AppName: name, AppID: name, Origin: app.Installation.Origin,
			RegisteredInstallationID: app.Installation.InstallationID, RegisteredGeneration: app.Installation.Generation, RegisteredTeam: r.installed.TeamID,
		}); err != nil {
			return err
		}
	}
	data, err := json.Marshal(r.installed)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(seatAppsRoot(seat), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(seatInstalledPath(seat), data, 0o600)
}

// bindGrantInstallations is aw's (cli/go/cmd/aw/app_installation_approval.go:
// 82-109): each selected app must still be the team's current active
// installation the resident approved; mint leaves any other app out, with
// its recovery.
func bindGrantInstallations(ctx context.Context, client *aweb.Client, teamID, home string, apps map[string]grantapps.App, skipped []skippedGrantApp) ([]skippedGrantApp, error) {
	for name, app := range apps {
		current, err := grantapps.ActiveInstallation(ctx, client, teamID, name)
		code := ""
		if err != nil {
			code = err.Error()
		} else if app.InstallationID != current.InstallationID {
			code = "app_installation_changed"
		}
		if code != "" {
			delete(apps, name)
			skipped = append(skipped, skippedGrantApp{AppID: name, Code: code, Origin: app.App.Origin})
			continue
		}
		app.InstallationID = current.InstallationID
		apps[name] = app
	}
	sort.Slice(skipped, func(i, j int) bool { return skipped[i].AppID < skipped[j].AppID })
	for i := range skipped {
		if skipped[i].Origin != "" {
			skipped[i].RecoveryCommand = installationRecovery(skipped[i].Origin, home, teamID)
		}
	}
	return skipped, nil
}
