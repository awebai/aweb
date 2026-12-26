package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// A person installs and uninstalls an app for one of their teams. The team's
// service decides whether they may, at each act. Nothing is stored on this
// machine: the team's agents read the team's installation.

type teamInstallOutput struct {
	TeamID           string   `json:"team_id"`
	AppID            string   `json:"app_id"`
	Origin           string   `json:"origin"`
	InstallationID   string   `json:"installation_id"`
	Generation       int64    `json:"generation"`
	GrantedScopes    []string `json:"granted_scopes"`
	AlreadyInstalled bool     `json:"already_installed,omitempty"`
}

// refuseAgentSession refuses an agent that runs a person's command with their
// sign-in: who may install an app is a person's decision. Nothing is opened or
// asked before it. again is what the person runs instead.
func refuseAgentSession(cmd *cobra.Command, again ...string) error {
	marker := agentRuntimeMarker()
	if marker == "" {
		return nil
	}
	if team := selectedTeam(cmd); team != "" {
		again = append(again, "--team", team)
	}
	return refuse("person_required", "Nothing was changed: an agent cannot install or uninstall an app for a team as its person (%s is set). Your person runs this in a terminal of their own:\n  %s",
		marker, shellCommand(append([]string{"aweb", "plugin"}, again...)...))
}

func installForTeam(cmd *cobra.Command, person *personSelection, source string, selectedScopes []string) error {
	if err := refuseAgentSession(cmd, "install", source); err != nil {
		return err
	}
	app, err := fetchInstallableApp(cmd, source)
	if err != nil {
		return err
	}
	m, err := personMessaging(cmd.Context(), person, selectedTeam(cmd), "install an app for a team")
	if err != nil {
		return err
	}
	defer m.Close()
	team := m.Service.Team
	current, expected, err := readTeamInstallation(cmd.Context(), m.Client, team, app.name)
	if err != nil {
		return err
	}
	grantedScopes, err := installationScopes(app.resolved.InstallScopes, current.GrantedScopes, expected != nil, selectedScopes)
	if err != nil {
		return err
	}
	installed, already := current, selectedScopes == nil && app.isInstalled(current)
	if !already {
		if installed, err = confirmTeamInstallation(cmd.Context(), m.Client, team, app, grantedScopes, expected); err != nil {
			return err
		}
	}
	out := teamInstallOutput{
		TeamID: team, AppID: app.name, Origin: app.origin, InstallationID: installed.InstallationID, Generation: installed.Generation,
		GrantedScopes: append([]string{}, installed.GrantedScopes...), AlreadyInstalled: already,
	}
	return printOutput(cmd, out, formatTeamInstall)
}

func formatTeamInstall(v any) string {
	out := v.(teamInstallOutput)
	now := "has the app " + out.AppID + " now"
	if out.AlreadyInstalled {
		now = "already has the app " + out.AppID
	}
	allowed := "It is allowed nothing in the team."
	if len(out.GrantedScopes) > 0 {
		allowed = "It is allowed: " + strings.Join(out.GrantedScopes, ", ") + "."
	}
	return fmt.Sprintf("%s %s, from %s. %s\nIts agents can use it at once, a permanent agent from its next start: aweb %s help shows what it does.\n",
		out.TeamID, now, out.Origin, allowed, out.AppID)
}

// installAdminRefusal says who can do what the team's service refused to this
// caller; any other error it leaves as doing's. The refusal keeps its code,
// status and detail for --json.
func installAdminRefusal(err error, team, doing string) error {
	if awid.DescribeError(err).Reason != "admin_required" {
		return fmt.Errorf("%s: %w", doing, err)
	}
	domain, _, parseErr := awid.ParseTeamID(team)
	if parseErr != nil {
		return errors.Join(err, parseErr)
	}
	return &plainRefusal{text: fmt.Sprintf("You may not install or uninstall apps for %s. Ask an administrator of %s.", team, domain), err: err}
}

// uninstallForTeam is uninstallTeamApp as person.
func uninstallForTeam(cmd *cobra.Command, person *personSelection, appID string, expected int64) error {
	if err := refuseAgentSession(cmd, "uninstall", appID); err != nil {
		return err
	}
	m, err := personMessaging(cmd.Context(), person, selectedTeam(cmd), "uninstall an app of a team")
	if err != nil {
		return err
	}
	defer m.Close()
	return uninstallTeamApp(cmd, m.Client, m.Service.Team, appID, expected)
}
