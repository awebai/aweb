// Package grantapps holds a grant's installed-app authority: the app-tool
// snapshot a resident writes when it mints a grant, and resident custody's
// signing of one tool call from that snapshot. The mint (cmd/aweb) and the
// resident custody companion (framework/aweb-resident-custody) read the same
// snapshot through this package.
package grantapps

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// The per-grant app-tool snapshot is aw's (cli/go/cmd/aw/grant_app_tools.go:
// 22-55, 177-220). A grant calls an installed app tool only from the
// resident-approved catalog for the selected team and installation, and
// explicit app:verb selections only narrow it. The tool definitions are
// snapshotted at mint and custody signs only from that snapshot, so an edited
// or updated manifest can never widen or redirect a grant. It is stable
// authority, not a sandbox: it does not defend against hostile processes
// running as the resident's own user.

// SnapshotVersion is the only snapshot format.
const SnapshotVersion = 1

// maxSnapshotBytes bounds a snapshot read, as aw's maxManifestBytes*8
// (cli/go/cmd/aw/grant_app_tools.go:205).
const maxSnapshotBytes int64 = 8 * (10 << 20)

var grantIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Snapshot is one grant's apps, keyed by app id.
type Snapshot struct {
	Version int            `json:"version"`
	GrantID string         `json:"grant_id"`
	TeamID  string         `json:"team_id"`
	Apps    map[string]App `json:"apps"`
}

// App is one app's installation and the tools the grant may call.
type App struct {
	InstallationID  string             `json:"installation_id"`
	ManifestVersion int                `json:"manifest_version"`
	ManifestSHA256  string             `json:"manifest_sha256"`
	App             appmanifest.App    `json:"app"`
	Tools           []appmanifest.Tool `json:"tools"`
}

// Path is the snapshot's file in the resident home.
func Path(residentHome, grantID string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(grantID))
	if !grantIDPattern.MatchString(id) {
		return "", fmt.Errorf("invalid grant id")
	}
	return filepath.Join(residentHome, "grants", id, "app-tools.json"), nil
}

// Save creates the grant's snapshot exclusively: a grant's app authority is
// fixed once and never replaced.
func Save(residentHome string, snap *Snapshot) error {
	path, err := Path(residentHome, snap.GrantID)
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

// Remove takes away the snapshot of a grant that has ended, and its directory
// when nothing else is in it.
func Remove(residentHome, grantID string) error {
	path, err := Path(residentHome, grantID)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	_ = os.Remove(filepath.Dir(path))
	return nil
}

// Load reads the grant's snapshot; anything not exactly the format, or for
// another grant, refuses.
func Load(residentHome, grantID string) (*Snapshot, error) {
	path, err := Path(residentHome, grantID)
	if err != nil {
		return nil, err
	}
	if err := pathpreflight.PreflightFile(path, "grant app tools", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSnapshotBytes {
		return nil, fmt.Errorf("exceeds maximum size of %d bytes", maxSnapshotBytes)
	}
	var snap Snapshot
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return nil, err
	}
	if snap.Version != SnapshotVersion || strings.TrimSpace(snap.GrantID) != strings.TrimSpace(grantID) {
		return nil, fmt.Errorf("grant app tool snapshot does not match grant")
	}
	return &snap, nil
}

// CanonicalOrigin is aw's canonicalAppOrigin
// (cli/go/cmd/aw/grant_app_tools.go:222-246): scheme://host[:port],
// lower-cased, the default port dropped.
func CanonicalOrigin(raw string) (string, error) {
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

// CanonicalOriginSet is aw's canonicalOriginSet
// (cli/go/cmd/aw/grant_app_tools.go:248-257).
func CanonicalOriginSet(origins []string) map[string]bool {
	out := map[string]bool{}
	for _, raw := range origins {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		if origin, err := CanonicalOrigin(raw); err == nil {
			out[origin] = true
		}
	}
	return out
}

// DeniedOrigins are the origins a grant must never obtain the resident's
// signatures for: they accept team-auth envelopes as the resident's own
// requests (aw: grant_app_tools.go:259-264).
func DeniedOrigins(awebURL, registryURL string) []string {
	return []string{awebURL, registryURL, registrysel.FrozenOrigin}
}
