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
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/registrysel"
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
	return []string{awebURL, registryURL, registrysel.FrozenOrigin}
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
func prepareGrantAppSnapshots(home, teamID string, deniedOrigins []string, reserved map[string]bool) (map[string]grantAppSnapshot, []skippedGrantApp, error) {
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
	apps := map[string]grantAppSnapshot{}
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
func buildGrantAppSnapshot(home, name, approvedOrigin string, deniedOrigins []string, reserved map[string]bool) (grantAppSnapshot, error) {
	if err := validAppName(name); err != nil {
		return grantAppSnapshot{}, err
	}
	data, err := readFileBounded(manifestPluginManifestPath(home, name), maxManifestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return grantAppSnapshot{}, snapshotFailure("app_missing", usage("app %q is not installed", name))
		}
		return grantAppSnapshot{}, err
	}
	resolved, err := appmanifest.Load(data, reserved)
	if err != nil {
		return grantAppSnapshot{}, fmt.Errorf("installed manifest for %s: %w", name, manifestError(err))
	}
	manifest := resolved.Manifest
	if manifest.App.ID != name {
		return grantAppSnapshot{}, snapshotFailure("app_manifest_mismatch", refuse("app_manifest_mismatch", "app_manifest_mismatch: installed app id differs from %s", name))
	}
	counts := map[string]int{}
	byName := map[string]appmanifest.Tool{}
	for _, tool := range manifest.Tools {
		counts[strings.TrimSpace(tool.Name)]++
		byName[strings.TrimSpace(tool.Name)] = tool
	}
	origin, err := canonicalAppOrigin(manifest.App.Origin)
	if err != nil {
		return grantAppSnapshot{}, fmt.Errorf("app %s origin: %w", name, err)
	}
	if approvedOrigin != origin {
		return grantAppSnapshot{}, snapshotFailure("app_origin_mismatch", refuse("app_origin_mismatch", "app_origin_mismatch: %s differs from resident approval; reinstall to approve", name))
	}
	if canonicalOriginSet(deniedOrigins)[origin] {
		return grantAppSnapshot{}, snapshotFailure("app_origin_denied", refuse("app_origin_denied", "app %s origin %s is a coordination or registry origin; grants cannot sign app requests to it", name, origin))
	}
	sum := sha256.Sum256(data)
	snap := grantAppSnapshot{ManifestVersion: manifest.ManifestVersion, ManifestSHA256: "sha256:" + hex.EncodeToString(sum[:]), App: manifest.App}
	for _, verb := range resolved.AgentTools {
		tool := byName[verb]
		// A grant carries team authority only: an unsigned tool needs none,
		// and an identity tool is never signed with a grant.
		if auth := strings.TrimSpace(tool.Auth); auth == "none" || auth == "identity" {
			continue
		}
		if counts[verb] > 1 {
			return grantAppSnapshot{}, usage("app %s tool %s: manifest declares the tool more than once", name, verb)
		}
		if err := resolved.CheckInvocationContext(verb, nil); err != nil {
			return grantAppSnapshot{}, usage("app %s tool %s: %v", name, verb, manifestError(err))
		}
		snap.Tools = append(snap.Tools, tool)
	}
	return snap, nil
}

// bindGrantInstallations is aw's (cli/go/cmd/aw/app_installation_approval.go:
// 82-109): each selected app must still be the team's current active
// installation the resident approved; mint leaves any other app out, with
// its recovery.
func bindGrantInstallations(ctx context.Context, client *aweb.Client, teamID, home string, apps map[string]grantAppSnapshot, skipped []skippedGrantApp) ([]skippedGrantApp, error) {
	for name, app := range apps {
		current, err := activeInstallation(ctx, client, teamID, name)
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
