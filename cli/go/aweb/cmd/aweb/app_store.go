package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The resident's app store, in aw's names and formats, held in the standing
// home (docs/design/aweb-cli.md section 3.1): app-approvals.json, the
// installed manifests under plugins/<app>/, and each grant's app-tool
// snapshot under grants/<grant-id>/. aw kept manifests in one per-machine
// plugin directory; here each standing home holds its own. Every write runs
// under the home's lock (withHomeLock), which no network request is made
// under, so the store has no lock file of its own.

const (
	appApprovalsFile = "app-approvals.json"
	pluginsDir       = "plugins"
	grantsDir        = "grants"

	// maxManifestBytes bounds every manifest, catalog and snapshot read, as
	// in aw (cli/go/cmd/aw/plugin.go:947).
	maxManifestBytes int64 = 10 << 20
)

// appInstallationApproval and appApprovalCatalog are aw's catalog
// (cli/go/cmd/aw/app_approvals.go:19-31). Only this resident's
// team/installation bindings supply the default authority for a newly minted
// grant; origin-only consent is kept for diagnostics and never adopted as
// authority.
type appInstallationApproval struct {
	Origin         string `json:"origin"`
	InstallationID string `json:"installation_id"`
}

type appApprovalCatalog struct {
	Version       int                                           `json:"version"`
	Apps          map[string]string                             `json:"apps"`
	Installations map[string]map[string]appInstallationApproval `json:"installations"`
}

func appApprovalsPath(home string) string { return filepath.Join(home, appApprovalsFile) }

// loadAppApprovals is aw's (cli/go/cmd/aw/app_approvals.go:35-78): absent
// is an empty catalog, and anything not exactly aw's format refuses.
func loadAppApprovals(home string) (*appApprovalCatalog, error) {
	path := appApprovalsPath(home)
	if err := pathpreflight.PreflightFile(path, "app approvals", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	data, err := readFileBounded(path, maxManifestBytes)
	if errors.Is(err, os.ErrNotExist) {
		return &appApprovalCatalog{Version: 1, Apps: map[string]string{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var catalog appApprovalCatalog
	if err := appmanifest.DecodeSingleJSONStrict(data, &catalog); err != nil {
		return nil, refuse("app_approval_invalid", "app_approval_invalid: %v", err)
	}
	if catalog.Version != 1 || catalog.Apps == nil {
		return nil, refuse("app_approval_invalid", "app_approval_invalid: unsupported catalog")
	}
	for name, origin := range catalog.Apps {
		if validAppName(name) != nil {
			return nil, refuse("app_approval_invalid", "app_approval_invalid: invalid app id")
		}
		canonical, err := grantapps.CanonicalOrigin(origin)
		if err != nil || canonical != origin {
			return nil, refuse("app_approval_invalid", "app_approval_invalid: invalid origin for %s", name)
		}
	}
	for team, apps := range catalog.Installations {
		if strings.TrimSpace(team) == "" {
			return nil, refuse("app_approval_invalid", "app_approval_invalid: missing team")
		}
		for name, approval := range apps {
			origin, originErr := grantapps.CanonicalOrigin(approval.Origin)
			if validAppName(name) != nil || originErr != nil || origin != approval.Origin || strings.TrimSpace(approval.InstallationID) == "" {
				return nil, refuse("app_approval_invalid", "app_approval_invalid: invalid installation binding")
			}
		}
	}
	return &catalog, nil
}

// changeAppApproval is aw's (cli/go/cmd/aw/app_approvals.go:80-118), run by
// a caller that holds the home's lock rather than aw's app-approvals.json.lock.
// An empty origin withdraws the app's approval on every team.
func changeAppApproval(home, name, origin, teamID, installationID string) error {
	if origin != "" && (strings.TrimSpace(teamID) == "" || strings.TrimSpace(installationID) == "") {
		return refuse("app_installation_approval_required", "app_installation_approval_required: explicit install requires a team installation identity")
	}
	catalog, err := loadAppApprovals(home)
	if err != nil {
		return err
	}
	if catalog.Installations == nil {
		catalog.Installations = map[string]map[string]appInstallationApproval{}
	}
	if origin == "" {
		delete(catalog.Apps, name)
		for _, apps := range catalog.Installations {
			delete(apps, name)
		}
	} else {
		catalog.Apps[name] = origin
		if catalog.Installations[teamID] == nil {
			catalog.Installations[teamID] = map[string]appInstallationApproval{}
		}
		catalog.Installations[teamID][name] = appInstallationApproval{Origin: origin, InstallationID: installationID}
	}
	data, err := json.MarshalIndent(catalog, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(appApprovalsPath(home), append(data, '\n'), 0o600)
}

// validAppName is aw's validatePluginName (cli/go/cmd/aw/plugin.go:545-563).
// aw's normalizePluginName also strips an executable plugin's "aw-" prefix
// and ".exe" suffix; executable plugins are not carried (aweb-cli.md section
// 2.4), so an app id is valid only as written.
func validAppName(name string) error {
	if strings.TrimSpace(name) == "" || name != strings.TrimSpace(name) {
		return usage("app id is required")
	}
	if strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, "-") || strings.Contains(name, "..") {
		return usage("invalid app id %q", name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return usage("invalid app id %q", name)
		}
	}
	return nil
}

// requireSelectedResident refuses unless home still holds the credential
// inputs of the signed reading a command started from: the same resident, key,
// team, service and registry. It runs under the home's lock, after the
// command's network work and before any write that relies on that reading
// (docs/design/aweb-cli.md section 3.1). aw latches the same condition as
// identity_changed (cli/go/cmd/aw/custody.go:281,340). outcome says what the
// command did and did not do before the refusal.
func requireSelectedResident(home standinghome.Home, signed standinghome.SignedService, outcome string) error {
	err := signed.RecheckCredentials(home)
	if errors.Is(err, standinghome.ErrCredentialsChanged) {
		return refuse("identity_changed", "identity_changed: the identity, key or binding of %s changed while this command ran; %s", filepath.ToSlash(home.Root), outcome)
	}
	return err
}
