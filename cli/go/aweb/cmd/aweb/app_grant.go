package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/grantapps"
)

// The apps a newly minted grant may call, as aw selects them
// (cli/go/cmd/aw/grant_app_tools.go:57-176, 248-264;
// app_approvals.go:194-265; app_installation_approval.go:82-109). Only this
// resident's binding to the selected team's installation supplies authority,
// and each app is read from that installation before the grant is minted. aw's --app-tool selection has no caller and is not carried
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

// prepareGrantAppSnapshots is aw's default selection
// (cli/go/cmd/aw/app_approvals.go:194-265): every signed agent tool of each
// app this resident approved for the team's installation, and the rest
// skipped with a reason and the command that recovers it. read reads an app
// of the team (installedTeamApp): the snapshot holds the manifest the team's
// installation pins, and an app counts only while that installation is the
// one the resident approved in catalog.
func prepareGrantAppSnapshots(catalog *appApprovalCatalog, home, teamID string, deniedOrigins []string, read func(appID string) (*teamApp, error)) (map[string]grantapps.App, []skippedGrantApp) {
	skipped := []skippedGrantApp{}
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
	skip := func(name, code, origin string) {
		left := skippedGrantApp{AppID: name, Code: code, Origin: origin}
		if origin != "" {
			left.RecoveryCommand = installationRecovery(origin, home, teamID)
		}
		skipped = append(skipped, left)
	}
	for _, name := range names {
		approval, bound := catalog.Installations[teamID][name]
		if !bound {
			skip(name, "app_installation_approval_required", catalog.Apps[name])
			continue
		}
		snapshot, err := grantAppSnapshot(name, approval, deniedOrigins, read)
		if err != nil {
			code := errorCodeOf(err)
			if code == "" || code == "error" {
				code = "app_manifest_invalid"
			}
			skip(name, code, approval.Origin)
			continue
		}
		apps[name] = snapshot
	}
	return apps, skipped
}

// grantAppSnapshot is aw's buildGrantAppSnapshotsWithApprovals
// (cli/go/cmd/aw/grant_app_tools.go:94-175) for one approved app of the team.
// It fails closed on anything ambiguous: another installation or origin than
// the resident approved, a coordination or registry origin, or a duplicate
// tool. Every signed agent tool is taken.
func grantAppSnapshot(name string, approval appInstallationApproval, deniedOrigins []string, read func(appID string) (*teamApp, error)) (grantapps.App, error) {
	app, err := read(name)
	if err != nil {
		return grantapps.App{}, err
	}
	if app.Installation.InstallationID != approval.InstallationID {
		return grantapps.App{}, refuse("app_installation_changed", "app_installation_changed: the team replaced its installation of %s since the resident approved it", name)
	}
	resolved := app.Resolved
	manifest := resolved.Manifest
	origin, err := grantapps.CanonicalOrigin(manifest.App.Origin)
	if err != nil {
		return grantapps.App{}, fmt.Errorf("app %s origin: %w", name, err)
	}
	if approval.Origin != origin {
		return grantapps.App{}, refuse("app_origin_mismatch", "app_origin_mismatch: %s differs from resident approval; reinstall to approve", name)
	}
	if grantapps.CanonicalOriginSet(deniedOrigins)[origin] {
		return grantapps.App{}, refuse("app_origin_denied", "app %s origin %s is a coordination or registry origin; grants cannot sign app requests to it", name, origin)
	}
	counts := map[string]int{}
	byName := map[string]appmanifest.Tool{}
	for _, tool := range manifest.Tools {
		counts[strings.TrimSpace(tool.Name)]++
		byName[strings.TrimSpace(tool.Name)] = tool
	}
	snap := grantapps.App{InstallationID: app.Installation.InstallationID, ManifestVersion: manifest.ManifestVersion, ManifestSHA256: app.Installation.Digest, App: manifest.App}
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
