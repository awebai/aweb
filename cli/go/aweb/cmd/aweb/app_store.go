package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/atomicfile"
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
		canonical, err := canonicalAppOrigin(origin)
		if err != nil || canonical != origin {
			return nil, refuse("app_approval_invalid", "app_approval_invalid: invalid origin for %s", name)
		}
	}
	for team, apps := range catalog.Installations {
		if strings.TrimSpace(team) == "" {
			return nil, refuse("app_approval_invalid", "app_approval_invalid: missing team")
		}
		for name, approval := range apps {
			origin, originErr := canonicalAppOrigin(approval.Origin)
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

// canonicalAppOrigin is aw's (cli/go/cmd/aw/grant_app_tools.go:222-246):
// scheme://host[:port], lower-cased, the default port dropped.
func canonicalAppOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("unsupported origin scheme %q", u.Scheme)
	}
	if u.User != nil || u.Host == "" {
		return "", fmt.Errorf("invalid origin %q", raw)
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host, nil
}

// The per-grant app-tool snapshot is aw's (cli/go/cmd/aw/grant_app_tools.go:
// 22-55, 177-220). A grant calls an installed app tool only from the
// resident-approved catalog for the selected team and installation, and
// explicit app:verb selections only narrow it. The tool definitions are
// snapshotted at mint and custody signs only from that snapshot, so an edited
// or updated manifest can never widen or redirect a grant. It is stable
// authority, not a sandbox: it does not defend against hostile processes
// running as the resident's own user.

const grantAppToolsSnapshotVersion = 1

var grantIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type grantAppToolsSnapshot struct {
	Version int                         `json:"version"`
	GrantID string                      `json:"grant_id"`
	TeamID  string                      `json:"team_id"`
	Apps    map[string]grantAppSnapshot `json:"apps"`
}

type grantAppSnapshot struct {
	InstallationID  string             `json:"installation_id"`
	ManifestVersion int                `json:"manifest_version"`
	ManifestSHA256  string             `json:"manifest_sha256"`
	App             appmanifest.App    `json:"app"`
	Tools           []appmanifest.Tool `json:"tools"`
}

func grantAppToolsPath(residentHome, grantID string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(grantID))
	if !grantIDPattern.MatchString(id) {
		return "", fmt.Errorf("invalid grant id")
	}
	return filepath.Join(residentHome, grantsDir, id, "app-tools.json"), nil
}

// saveGrantAppToolsSnapshot creates the grant's snapshot exclusively: a
// grant's app authority is fixed once and never replaced.
func saveGrantAppToolsSnapshot(residentHome string, snap *grantAppToolsSnapshot) error {
	path, err := grantAppToolsPath(residentHome, snap.GrantID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func loadGrantAppToolsSnapshot(residentHome, grantID string) (*grantAppToolsSnapshot, error) {
	path, err := grantAppToolsPath(residentHome, grantID)
	if err != nil {
		return nil, err
	}
	if err := pathpreflight.PreflightFile(path, "grant app tools", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	data, err := readFileBounded(path, maxManifestBytes*8)
	if err != nil {
		return nil, err
	}
	var snap grantAppToolsSnapshot
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return nil, err
	}
	if snap.Version != grantAppToolsSnapshotVersion || strings.TrimSpace(snap.GrantID) != strings.TrimSpace(grantID) {
		return nil, fmt.Errorf("grant app tool snapshot does not match grant")
	}
	return &snap, nil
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
