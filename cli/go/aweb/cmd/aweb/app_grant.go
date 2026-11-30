package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
)

// The apps a newly minted grant may call, as aw selects them
// (cli/go/cmd/aw/grant_app_tools.go:57-176, 248-264;
// app_approvals.go:194-265; app_installation_approval.go:82-109). Only this
// resident's binding to the selected team's installation supplies authority,
// an explicit app:verb only narrows it, and each app is checked against the
// team's current installation before the grant is minted.

// grantAppInventoryItem is what a mint answer reports: what was committed to
// the grant's snapshot, never what was requested.
type grantAppInventoryItem struct {
	AppID          string   `json:"app_id"`
	Origin         string   `json:"origin"`
	ManifestSHA256 string   `json:"manifest_sha256"`
	Tools          []string `json:"tools"`
}

func grantAppInventory(apps map[string]grantAppSnapshot) []grantAppInventoryItem {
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

// grantAppDeniedOrigins are the origins a grant must never obtain the
// resident's signatures for: they accept team-auth envelopes as the
// resident's own requests (aw: grant_app_tools.go:259-264).
func grantAppDeniedOrigins(awebURL, registryURL string) []string {
	return []string{awebURL, registryURL, awid.DefaultAWIDRegistryURL}
}

func canonicalOriginSet(origins []string) map[string]bool {
	out := map[string]bool{}
	for _, raw := range origins {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if origin, err := canonicalAppOrigin(raw); err == nil {
			out[origin] = true
		}
	}
	return out
}

// parseGrantAppToolSpecs parses repeatable --app-tool app:verb values
// (aw: grant_app_tools.go:57-85).
func parseGrantAppToolSpecs(values []string) (map[string][]string, error) {
	out := map[string][]string{}
	seen := map[string]bool{}
	for _, value := range values {
		for _, spec := range strings.Split(value, ",") {
			spec = strings.TrimSpace(spec)
			if spec == "" {
				return nil, usage("--app-tool requires a nonempty app:verb selection")
			}
			app, verb, ok := strings.Cut(spec, ":")
			app, verb = strings.TrimSpace(app), strings.TrimSpace(verb)
			if !ok || app == "" || verb == "" {
				return nil, usage("--app-tool must be app:verb, got %q", spec)
			}
			if strings.ContainsAny(verb, "*?") || strings.ContainsAny(app, "*?") {
				return nil, usage("--app-tool does not accept wildcards: %q", spec)
			}
			if seen[app+":"+verb] {
				continue
			}
			seen[app+":"+verb] = true
			out[app] = append(out[app], verb)
		}
	}
	return out, nil
}

type appSnapshotFailure struct {
	code string
	err  error
}

func (e *appSnapshotFailure) Error() string { return e.err.Error() }
func (e *appSnapshotFailure) Unwrap() error { return e.err }

func snapshotFailure(code string, err error) error { return &appSnapshotFailure{code: code, err: err} }

// prepareGrantAppSnapshots is aw's (cli/go/cmd/aw/app_approvals.go:194-265).
// A default mint takes every agent tool of each app this resident approved
// for the team's installation, and skips the rest with a reason. An explicit
// selection must name approved apps, and only narrows them. A damaged catalog
// refuses either way.
func prepareGrantAppSnapshots(home, teamID string, explicit bool, values, deniedOrigins []string, reserved map[string]bool) (map[string]grantAppSnapshot, []skippedGrantApp, error) {
	skipped := []skippedGrantApp{}
	catalog, err := loadAppApprovals(home)
	if err != nil {
		return nil, nil, err
	}
	if explicit {
		specs, err := parseGrantAppToolSpecs(values)
		if err != nil {
			return nil, nil, err
		}
		if len(specs) == 0 {
			return nil, nil, usage("--app-tool requires a nonempty app:verb selection")
		}
		apps, err := buildGrantAppSnapshots(home, specs, deniedOrigins, nil, reserved)
		if err != nil {
			return nil, nil, err
		}
		for name, app := range apps {
			approval := catalog.Installations[teamID][name]
			if approval.InstallationID == "" {
				return nil, nil, installationApprovalError("app_installation_approval_required", app.App.Origin, home, teamID)
			}
			if approval.Origin != app.App.Origin {
				return nil, nil, installationApprovalError("app_origin_mismatch", app.App.Origin, home, teamID)
			}
			app.InstallationID = approval.InstallationID
			apps[name] = app
		}
		return apps, skipped, nil
	}
	approvals := map[string]string{}
	for name, approval := range catalog.Installations[teamID] {
		approvals[name] = approval.Origin
	}
	names := make([]string, 0, len(catalog.Apps))
	for name := range catalog.Apps {
		names = append(names, name)
	}
	for name := range approvals {
		if _, ok := catalog.Apps[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	apps := map[string]grantAppSnapshot{}
	for _, name := range names {
		approval, bound := catalog.Installations[teamID][name]
		if !bound {
			skipped = append(skipped, skippedGrantApp{AppID: name, Code: "app_installation_approval_required", Origin: catalog.Apps[name]})
			continue
		}
		selected, err := buildGrantAppSnapshots(home, map[string][]string{name: nil}, deniedOrigins, approvals, reserved)
		if err != nil {
			code := "app_manifest_invalid"
			var failure *appSnapshotFailure
			if errors.As(err, &failure) {
				code = failure.code
			}
			skipped = append(skipped, skippedGrantApp{AppID: name, Code: code, Origin: approval.Origin})
			continue
		}
		snapshot := selected[name]
		snapshot.InstallationID = approval.InstallationID
		apps[name] = snapshot
	}
	return apps, skipped, nil
}

// buildGrantAppSnapshots is aw's buildGrantAppSnapshotsWithApprovals
// (cli/go/cmd/aw/grant_app_tools.go:94-175), reading the home's own installed
// manifests. It fails closed on anything ambiguous: duplicate, unknown or
// public tools, a manifest naming another app, an origin the resident did
// not approve, or a coordination or registry origin. With approvals, every
// signed agent tool is taken.
func buildGrantAppSnapshots(home string, specs map[string][]string, deniedOrigins []string, approvals map[string]string, reserved map[string]bool) (map[string]grantAppSnapshot, error) {
	denied := canonicalOriginSet(deniedOrigins)
	out := map[string]grantAppSnapshot{}
	for app, verbs := range specs {
		name := strings.TrimSpace(app)
		if err := validAppName(name); err != nil {
			return nil, err
		}
		data, err := readFileBounded(manifestPluginManifestPath(home, name), maxManifestBytes)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, snapshotFailure("app_missing", usage("--app-tool %s: app %q is not installed", app, name))
			}
			return nil, err
		}
		resolved, err := appmanifest.Load(data, reserved)
		if err != nil {
			return nil, fmt.Errorf("installed manifest for %s: %w", name, manifestError(err))
		}
		manifest := resolved.Manifest
		if manifest.App.ID != name {
			return nil, snapshotFailure("app_manifest_mismatch", refuse("app_manifest_mismatch", "app_manifest_mismatch: installed app id differs from %s", name))
		}
		counts := map[string]int{}
		byName := map[string]appmanifest.Tool{}
		for _, tool := range manifest.Tools {
			counts[strings.TrimSpace(tool.Name)]++
			byName[strings.TrimSpace(tool.Name)] = tool
		}
		origin, err := canonicalAppOrigin(manifest.App.Origin)
		if err != nil {
			return nil, fmt.Errorf("app %s origin: %w", name, err)
		}
		if approvals != nil {
			if approved, ok := approvals[name]; !ok || approved != origin {
				return nil, snapshotFailure("app_origin_mismatch", refuse("app_origin_mismatch", "app_origin_mismatch: %s differs from resident approval; reinstall to approve", name))
			}
			for _, verb := range resolved.AgentTools {
				if tool, _ := resolved.Tool(verb); strings.TrimSpace(tool.Auth) != "none" {
					verbs = append(verbs, verb)
				}
			}
		}
		if denied[origin] {
			return nil, snapshotFailure("app_origin_denied", refuse("app_origin_denied", "app %s origin %s is a coordination or registry origin; grants cannot sign app requests to it", name, origin))
		}
		sum := sha256.Sum256(data)
		snap := grantAppSnapshot{ManifestVersion: manifest.ManifestVersion, ManifestSHA256: "sha256:" + hex.EncodeToString(sum[:]), App: manifest.App}
		for _, verb := range verbs {
			if counts[verb] == 0 {
				return nil, usage("--app-tool %s:%s: no such tool", name, verb)
			}
			if counts[verb] > 1 {
				return nil, usage("--app-tool %s:%s: manifest declares the tool more than once", name, verb)
			}
			if err := resolved.CheckInvocationContext(verb, nil); err != nil {
				return nil, usage("--app-tool %s:%s: %v", name, verb, manifestError(err))
			}
			tool := byName[verb]
			if strings.TrimSpace(tool.Auth) == "none" {
				return nil, usage("--app-tool %s:%s is a public tool; it needs no grant", name, verb)
			}
			snap.Tools = append(snap.Tools, tool)
		}
		out[name] = snap
	}
	return out, nil
}

// bindGrantInstallations is aw's (cli/go/cmd/aw/app_installation_approval.go:
// 82-109): each selected app must still be the team's current active
// installation the resident approved. An explicit selection refuses on any
// difference; a default mint leaves that app out, with its recovery.
func bindGrantInstallations(ctx context.Context, client *aweb.Client, teamID, home string, explicit bool, apps map[string]grantAppSnapshot, skipped []skippedGrantApp) ([]skippedGrantApp, error) {
	for name, app := range apps {
		current, err := activeInstallation(ctx, client, teamID, name)
		code := ""
		if err != nil {
			code = err.Error()
		} else if app.InstallationID != current.InstallationID {
			code = "app_installation_changed"
		}
		if code != "" {
			if explicit {
				return skipped, installationApprovalError(code, app.App.Origin, home, teamID)
			}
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
