package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The installed app an owner acts on is aw's holderApp
// (cli/go/cmd/aw/app_holder.go:26-101 at 4ee549559b). What the standing home
// changes: the pinned manifest and its provenance are the selected home's
// (section 3.1 of docs/design/aweb-cli.md), where aw reads the per-machine
// plugin directory.

// holderApp is an installed app that declares owner-designated roles: its
// pinned manifest and the human origin that manifest pins.
type holderApp struct {
	Name        string
	AppID       string
	Digest      string
	HumanOrigin string
	Resolved    *appmanifest.Resolved
}

// installedHolderApp reads the app installed under name in home. Only the
// pinned manifest names the origins; nothing is taken from a server response.
func installedHolderApp(home standinghome.Home, name string, reserved map[string]bool) (*holderApp, error) {
	if err := validAppName(name); err != nil {
		return nil, err
	}
	data, err := readFileBounded(manifestPluginManifestPath(home.Root, name), maxManifestBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, withErrorCode("app_not_installed", fmt.Errorf("no app %q is installed; install it with aweb plugin install", name))
	}
	if err != nil {
		return nil, err
	}
	resolved, err := appmanifest.Load(data, reserved)
	if err != nil {
		return nil, fmt.Errorf("installed manifest of %s: %w", name, manifestError(err))
	}
	if resolved.OwnerActs == nil {
		return nil, withErrorCode("owner_acts_undeclared", fmt.Errorf("%s declares no roles held by a team's humans", name))
	}
	provenance, err := loadPluginProvenanceAt(home.Root, name)
	if err != nil {
		return nil, err
	}
	if provenance == nil || strings.TrimSpace(provenance.Digest) == "" {
		return nil, withErrorCode("app_not_installed", fmt.Errorf("%s has no recorded install; reinstall it with aweb plugin install", name))
	}
	return &holderApp{
		Name: name, AppID: resolved.Manifest.App.ID, Digest: provenance.Digest,
		HumanOrigin: resolved.OwnerActs.Origin, Resolved: resolved,
	}, nil
}

// role is the owner-designated role the pinned manifest declares under name.
func (a *holderApp) role(name string) (appmanifest.OwnerActRole, error) {
	for _, role := range a.Resolved.OwnerActs.Roles {
		if role.Name == strings.TrimSpace(name) {
			return role, nil
		}
	}
	return appmanifest.OwnerActRole{}, withErrorCode("role_not_declared", fmt.Errorf("%s declares no role %q", a.Name, name))
}

// installation is the app's active installation in the selected team, which
// must be of the manifest this home pinned.
func (a *holderApp) installation(ctx context.Context, client *aweb.Client, teamID string) (string, error) {
	current, err := grantapps.ActiveInstallation(ctx, client, teamID, a.AppID)
	var unavailable *grantapps.Unavailable
	switch {
	case errors.As(err, &unavailable) && unavailable.Hinted:
		return "", withErrorCode(err.Error(), fmt.Errorf("%s's installation in team %s could not be read now; the service asks to retry after %d seconds: %w", a.Name, teamID, int64(unavailable.RetryAfter/time.Second), err))
	case errors.As(err, &unavailable):
		return "", withErrorCode(err.Error(), fmt.Errorf("%s's installation in team %s could not be read now: %w", a.Name, teamID, err))
	case err != nil:
		return "", withErrorCode(err.Error(), fmt.Errorf("%s has no active installation in team %s", a.Name, teamID))
	}
	if current.Digest != a.Digest {
		return "", withErrorCode("installation_manifest_mismatch", fmt.Errorf("team %s's installation of %s is of manifest %s, not the %s installed here; update the app", teamID, a.Name, current.Digest, a.Digest))
	}
	return current.InstallationID, nil
}
