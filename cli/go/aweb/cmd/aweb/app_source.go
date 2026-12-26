package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/grantapps"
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
// with nothing installed in their own homes, and what it did not, they do not.
// A home's own copy is for an app of its identity, for a home with no team's
// service, and for while the installation cannot be read. It is nil when
// nothing offers the app.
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
	if _, err := standinghome.LoadSignedService(home, team); err == nil && identity == nil {
		ctx, cancel := context.WithTimeout(ctx, awid.APITimeout())
		defer cancel()
		teamID, installation, err := teamInstallation(ctx, home, team, name)
		var unread *installationUnread
		switch {
		case errors.As(err, &unread) && own:
			// The copy, below.
		case err != nil:
			return nil, err
		case installation == nil:
			return nil, nil
		case !own || appmanifest.ManifestDigest(data) != installation.Digest:
			app, err := pinnedTeamApp(ctx, teamID, name, *installation, reserved)
			if err != nil {
				return nil, err
			}
			return &appSource{resolved: app.Resolved}, nil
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

// installationUnread is a team's installation that could not be read now.
type installationUnread struct{ err error }

func (e *installationUnread) Error() string { return e.err.Error() }
func (e *installationUnread) Unwrap() error { return e.err }

// teamInstallation is the active installation of the app name in the home's
// selected team, nil when the team's service says that there is none.
func teamInstallation(ctx context.Context, home standinghome.Home, team, name string) (string, *grantapps.Installation, error) {
	client, signed, err := signedTeamClient(ctx, home, team, nil)
	if err != nil {
		return "", nil, &installationUnread{fmt.Errorf("%s is no command of aweb, and the apps of the team could not be read: %w", name, err)}
	}
	installation, err := activeTeamInstallation(ctx, client, signed.Team, name)
	var unavailable *grantapps.Unavailable
	switch {
	case errors.As(err, &unavailable):
		return "", nil, &installationUnread{err}
	case err != nil:
		return signed.Team, nil, nil
	}
	return signed.Team, &installation, nil
}
