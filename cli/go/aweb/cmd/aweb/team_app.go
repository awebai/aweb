package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/internal/appmanifest"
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
// member's client of that team. Nothing is kept: a re-pin or a removal is
// followed at the next read. The manifest is the pinned one or none.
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
	variant, err := appmanifest.PinnedVariant(base, installation.ManifestVersion, installation.Digest, manifestFetch(ctx, base, true))
	if err != nil {
		switch code := appmanifest.ErrorCode(err); code {
		case appmanifest.CodeCatalogUnavailable, appmanifest.CodeVariantUnavailable, appmanifest.CodeLegacyUnavailable:
			return nil, withErrorCode(code, fmt.Errorf("the manifest of %s could not be read at %s now; run the same command again: %w", appID, base, err))
		default:
			return nil, withErrorCode(code, fmt.Errorf("%s at %s no longer serves the manifest team %s installed. Someone who manages the team's apps updates it with aweb plugin update %s: %w", appID, base, teamID, appID, err))
		}
	}
	resolved, err := appmanifest.Load(variant.Bytes, reserved)
	if err != nil {
		return nil, fmt.Errorf("the manifest of %s: %w", appID, manifestError(err))
	}
	if resolved.Manifest.App.ID != appID {
		return nil, withErrorCode(appmanifest.CodeVariantMismatch, fmt.Errorf("the manifest at %s is of the app %s, not %s", base, resolved.Manifest.App.ID, appID))
	}
	return &teamApp{Installation: installation, Resolved: resolved}, nil
}
