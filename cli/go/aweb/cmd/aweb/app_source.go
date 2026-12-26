package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// appSource is the manifest that a command of the app name runs by.
type appSource struct {
	resolved *appmanifest.Resolved
	// identity is set for an app that this home installed for its identity.
	identity *identityInstall
}

// appSourceFor finds the app name for a command in home. The installation of
// the home's selected team governs (docs/app-installation-api.md, "Commands
// from the team's installation"): what the team installed, its members use
// with nothing installed in their own homes. A home's own install is the path
// for its identity, where the team has no installation, and where the team's
// service cannot be read now. It is nil when nothing offers the app.
func appSourceFor(ctx context.Context, home standinghome.Home, team string, reserved map[string]bool, name string) (*appSource, error) {
	path := manifestPluginManifestPath(home.Root, name)
	data, err := readFileBounded(path, maxManifestBytes)
	own := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var identity *identityInstall
	if own {
		if identity, err = identityDispatchCheck(home, team, name, data); err != nil {
			return nil, err
		}
	}
	if identity == nil {
		resolved, err := teamAppSource(ctx, home, team, reserved, name)
		if resolved != nil {
			return &appSource{resolved: resolved}, nil
		}
		var unread *teamAppsUnread
		if err != nil && (!own || !errors.As(err, &unread)) {
			return nil, err
		}
	}
	if !own {
		return nil, nil
	}
	resolved, err := appmanifest.Load(data, reserved)
	if err != nil {
		return nil, fmt.Errorf("installed manifest %s: %w", path, manifestError(err))
	}
	return &appSource{resolved: resolved, identity: identity}, nil
}

// teamAppsUnread is a team's installation, or the manifest it pins, that could
// not be read now. Any other failure is the installation's answer: a manifest
// that is no longer the pinned one offers nothing.
type teamAppsUnread struct{ err error }

func (e *teamAppsUnread) Error() string { return e.err.Error() }
func (e *teamAppsUnread) Unwrap() error { return e.err }

// teamAppSource is the manifest that the installation of the home's selected
// team pins, or nil when the team has none, or the home no team with a service.
func teamAppSource(ctx context.Context, home standinghome.Home, team string, reserved map[string]bool, name string) (*appmanifest.Resolved, error) {
	if _, err := standinghome.LoadSignedService(home, team); err != nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, awid.APITimeout())
	defer cancel()
	client, signed, err := signedTeamClient(ctx, home, team, nil)
	if err != nil {
		return nil, &teamAppsUnread{fmt.Errorf("%s is no command of aweb, and the apps of the team could not be read: %w", name, err)}
	}
	app, err := installedTeamApp(ctx, client, signed.Team, name, reserved)
	if err == nil {
		return app.Resolved, nil
	}
	var coded *codedError
	if errors.As(err, &coded) {
		switch coded.code {
		case "app_installation_inactive":
			return nil, nil
		case "app_installation_unavailable", appmanifest.CodeCatalogUnavailable, appmanifest.CodeVariantUnavailable, appmanifest.CodeLegacyUnavailable:
			return nil, &teamAppsUnread{err}
		}
	}
	return nil, err
}
