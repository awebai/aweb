package main

import (
	"context"
	"fmt"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/internal/appmanifest"
)

// holderApp is an installed app that declares owner-designated roles: the
// team's active installation and the human origin its manifest pins. It is
// aw's holderApp (cli/go/cmd/aw/app_holder.go:26-101 at 4ee549559b), which
// aw reads from the per-machine plugin directory.
type holderApp struct {
	AppID          string
	InstallationID string
	HumanOrigin    string
	Resolved       *appmanifest.Resolved
}

// installedHolderApp is the app appID that team teamID has installed. Only
// the manifest the installation pins names the origins.
func installedHolderApp(ctx context.Context, client *aweb.Client, teamID, appID string, reserved map[string]bool) (*holderApp, error) {
	app, err := installedTeamApp(ctx, client, teamID, appID, reserved)
	if err != nil {
		return nil, err
	}
	if app.Resolved.OwnerActs == nil {
		return nil, withErrorCode("owner_acts_undeclared", fmt.Errorf("%s declares no roles held by a team's humans", appID))
	}
	return &holderApp{AppID: appID, InstallationID: app.Installation.InstallationID, HumanOrigin: app.Resolved.OwnerActs.Origin, Resolved: app.Resolved}, nil
}

// role is the owner-designated role the pinned manifest declares under name.
func (a *holderApp) role(name string) (appmanifest.OwnerActRole, error) {
	for _, role := range a.Resolved.OwnerActs.Roles {
		if role.Name == strings.TrimSpace(name) {
			return role, nil
		}
	}
	return appmanifest.OwnerActRole{}, withErrorCode("role_not_declared", fmt.Errorf("%s declares no role %q", a.AppID, name))
}
