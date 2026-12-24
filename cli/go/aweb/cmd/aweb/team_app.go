package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/grantapps"
)

// teamApp is an app by its team's active installation: the installation the
// team's server records, and the manifest that installation pins, read at
// its origin and checked (docs/app-installation-api.md, "Commands from the
// team's installation").
type teamApp struct {
	Installation grantapps.Installation
	Resolved     *appmanifest.Resolved
}

// notInstalledInTeam is the code of a team with no active installation of an
// app (grantapps.ActiveInstallation).
const notInstalledInTeam = "app_installation_inactive"

// installedTeamApp reads the app appID of team teamID with client, the
// member's client of that team. The installation is read each time, so a
// re-pin or a removal is followed at the next read. Its manifest is the
// pinned one or none: the bytes this machine keeps under the pin's digest, or
// else the origin's, which are kept once checked.
func installedTeamApp(ctx context.Context, client *aweb.Client, teamID, appID string, reserved map[string]bool) (*teamApp, error) {
	if err := validAppName(appID); err != nil {
		return nil, err
	}
	installation, err := grantapps.ActiveInstallation(ctx, client, teamID, appID)
	var unavailable *grantapps.Unavailable
	switch {
	case errors.As(err, &unavailable) && unavailable.Hinted:
		return nil, withErrorCode(err.Error(), fmt.Errorf("%s's installation in team %s could not be read now; the service asks to retry after %d seconds: %w", appID, teamID, int64(unavailable.RetryAfter/time.Second), err))
	case errors.As(err, &unavailable):
		return nil, withErrorCode(err.Error(), fmt.Errorf("%s's installation in team %s could not be read now: %w", appID, teamID, err))
	case err != nil:
		return nil, withErrorCode(notInstalledInTeam, fmt.Errorf("%s is not installed in team %s. An agent of the team installs it with aweb plugin install", appID, teamID))
	}
	base, err := manifestBaseForSource(installation.Origin)
	if err != nil {
		return nil, err
	}
	manifest := keptManifest(installation.Digest)
	if manifest == nil {
		if manifest, err = fetchPinnedManifest(ctx, base, teamID, appID, installation); err != nil {
			return nil, err
		}
	}
	resolved, err := appmanifest.Load(manifest, reserved)
	if err != nil {
		return nil, fmt.Errorf("the manifest of %s: %w", appID, manifestError(err))
	}
	if resolved.Manifest.App.ID != appID || resolved.ManifestVersion != installation.ManifestVersion {
		return nil, withErrorCode(appmanifest.CodeVariantMismatch, fmt.Errorf("the manifest at %s is version %d of the app %s, not version %d of %s", base, resolved.ManifestVersion, resolved.Manifest.App.ID, installation.ManifestVersion, appID))
	}
	return &teamApp{Installation: installation, Resolved: resolved}, nil
}

// fetchPinnedManifest reads the manifest installation pins at the app's
// origin and keeps it for this machine's next command.
func fetchPinnedManifest(ctx context.Context, base, teamID, appID string, installation grantapps.Installation) ([]byte, error) {
	variant, err := appmanifest.PinnedVariant(base, installation.ManifestVersion, installation.Digest, manifestFetch(ctx, base, true))
	if err != nil {
		switch code := appmanifest.ErrorCode(err); code {
		case appmanifest.CodeCatalogUnavailable, appmanifest.CodeVariantUnavailable, appmanifest.CodeLegacyUnavailable:
			return nil, withErrorCode(code, fmt.Errorf("the manifest of %s could not be read at %s now; run the same command again: %w", appID, base, err))
		default:
			return nil, withErrorCode(code, fmt.Errorf("%s at %s no longer serves the manifest team %s installed. Someone who manages the team's apps updates it with aweb plugin update %s: %w", appID, base, teamID, appID, err))
		}
	}
	keepManifest(variant.Bytes)
	return variant.Bytes, nil
}

// keptManifestPath is where this machine keeps the manifest of digest: its
// name is its content's, so one file serves every home and team, and a new
// pin is another file. It is empty for what is no digest.
func keptManifestPath(digest string) string {
	name, ok := strings.CutPrefix(digest, "sha256:")
	if sum, err := hex.DecodeString(name); !ok || err != nil || len(sum) != sha256.Size {
		return ""
	}
	path, err := awconfig.PathInUserState("app-manifests", strings.ToLower(name)+".json")
	if err != nil {
		return ""
	}
	return path
}

// keptManifest is the manifest this machine keeps under digest, or nil when
// it keeps none whose bytes are still that digest's.
func keptManifest(digest string) []byte {
	path := keptManifestPath(digest)
	if path == "" {
		return nil
	}
	data, err := readFileBounded(path, maxManifestBytes)
	if err != nil || appmanifest.ManifestDigest(data) != digest {
		return nil
	}
	return data
}

// keepManifest keeps a checked manifest. A machine that cannot, such as one
// whose user state is read-only, asks the origin again at its next command.
func keepManifest(data []byte) {
	path := keptManifestPath(appmanifest.ManifestDigest(data))
	if path == "" || os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	_ = atomicfile.Write(path, data, 0o600)
}
