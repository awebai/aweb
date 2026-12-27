package main

import (
	"fmt"
	"net/url"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/spf13/cobra"
)

// aw's plugin uninstall (cli/go/cmd/aw/plugin_uninstall.go:1-80): it
// removes the selected team's server installation of an app, at the
// installation's expected generation, which it reads first unless
// --expected-generation names it. The server decides install-admin authority.
// The home's approval and installed manifest are not touched. What differs
// from aw: the request goes through the home's standing team client, and a
// grant seat is refused with app_management_denied, as every app-management
// command refuses one (residentHome). The app id is read by installedAppID
// (hooks.go), aw's.

type pluginUninstallOutput struct {
	AppID string `json:"app_id"`
	grantapps.Installation
}

func newPluginUninstallCommand() *cobra.Command {
	var expected int64
	var human, humanDomain string
	cmd := &cobra.Command{
		Use:   "uninstall <app-id>",
		Short: "Uninstall an app from the selected team's server installation",
		Long: "Uninstall an app from the selected team's server installation. Requires current install-admin authority.\n" +
			"This home's approval and installed manifest are retained; use aweb plugin remove for local removal only.\n\n" +
			"With --human DID --human-domain D, or signed in on this machine with no home\n" +
			"selected, the person uninstalls it from the team of --team, or their active one.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			appID, err := installedAppID(args[0])
			if err != nil {
				return err
			}
			explicit := cmd.Flags().Changed("expected-generation")
			if explicit && expected <= 0 {
				return usage("generation_invalid: --expected-generation must be positive")
			}
			person, err := installingPerson(cmd)
			if err != nil {
				return err
			}
			if person != nil {
				return uninstallForTeam(cmd, person, appID, expected)
			}
			home, err := residentHome(cmd)
			if err != nil {
				return err
			}
			client, signed, err := signedTeamClient(cmd.Context(), home, selectedTeam(cmd), nil)
			if err != nil {
				return err
			}
			return uninstallTeamApp(cmd, client, signed.Team, appID, expected)
		},
	}
	cmd.Flags().Int64Var(&expected, "expected-generation", 0, "Require this installation generation (default: read the team's current generation)")
	addPersonFlags(cmd, &human, &humanDomain, "Uninstall")
	return cmd
}

// uninstallTeamApp uninstalls appID from team, at the generation expected, or
// at its current one when expected is 0.
func uninstallTeamApp(cmd *cobra.Command, client *aweb.Client, team, appID string, expected int64) error {
	generation := expected
	if generation == 0 {
		current, _, err := readTeamInstallation(cmd.Context(), client, team, appID)
		if err != nil {
			return err
		}
		if current.InstallationID == "" {
			return refuse("app_not_installed", "%s has not installed %s", team, appID)
		}
		generation = current.Generation
	}
	var result pluginUninstallOutput
	if err := client.Post(cmd.Context(), "/v1/apps/"+url.PathEscape(appID)+"/uninstall?team_id="+url.QueryEscape(team), map[string]int64{"expected_generation": generation}, &result); err != nil {
		return installAdminRefusal(err, team, "uninstall app installation")
	}
	if result.AppID != appID || result.InstallationID == "" || result.State != "uninstalled" || result.Generation < generation {
		return refuse("installation_identity_required", "installation_identity_required: the team server returned an invalid uninstall receipt")
	}
	return printOutput(cmd, result, func(value any) string {
		receipt := value.(pluginUninstallOutput)
		return fmt.Sprintf("Uninstalled %s from team %s (generation %d).\n", receipt.AppID, team, receipt.Generation)
	})
}
