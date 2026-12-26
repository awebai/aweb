package main

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/spf13/cobra"
)

type pluginInstalledOutput struct {
	TeamID string   `json:"team_id"`
	Apps   []string `json:"apps"`
}

func newPluginInstalledCommand() *cobra.Command {
	var teamID, human, humanDomain string
	cmd := &cobra.Command{
		Use:   "installed",
		Short: "List the apps that a team has installed and its agents can use",
		Long: "List the apps that a team has installed and its agents can use, as its service\n" +
			"gives them now: aweb <app> help shows what each one does.\n\n" +
			"With --human DID --human-domain D, or signed in on this machine with no home\n" +
			"selected, the person asks as a member of the team; else the selected home does.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			person, err := actingPerson(cmd)
			if err != nil {
				return err
			}
			if person != nil {
				m, err := personMessaging(cmd.Context(), person, teamID, "read the apps of a team")
				if err != nil {
					return err
				}
				defer m.Close()
				return printInstalledApps(cmd, m.Client, m.Service.Team)
			}
			home, err := residentHome(cmd)
			if err != nil {
				return err
			}
			client, signed, err := signedTeamClient(cmd.Context(), home, teamID, nil)
			if err != nil {
				return err
			}
			return printInstalledApps(cmd, client, signed.Team)
		},
	}
	cmd.Flags().StringVar(&teamID, "team-id", "", "Team ID (team:domain); defaults to the home's or person's active team")
	addPersonFlags(cmd, &human, &humanDomain, "Read")
	return cmd
}

func printInstalledApps(cmd *cobra.Command, client *aweb.Client, team string) error {
	out, err := installedApps(cmd.Context(), client, team)
	if err != nil {
		return err
	}
	return printOutput(cmd, out, formatInstalledApps)
}

// installedApps never answers a failed read with an empty list.
func installedApps(ctx context.Context, client *aweb.Client, team string) (pluginInstalledOutput, error) {
	active, err := grantapps.ActiveInstallations(ctx, client, team)
	if err != nil {
		return pluginInstalledOutput{}, fmt.Errorf("the apps of %s could not be read: %w", team, err)
	}
	// Not nil: a team without apps answers with an empty list.
	apps := slices.AppendSeq([]string{}, maps.Keys(active))
	slices.Sort(apps)
	return pluginInstalledOutput{TeamID: team, Apps: apps}, nil
}

func formatInstalledApps(v any) string {
	out := v.(pluginInstalledOutput)
	if len(out.Apps) == 0 {
		return fmt.Sprintf("%s has installed no apps.\n", out.TeamID)
	}
	return fmt.Sprintf("Apps of %s:\n  %s\n", out.TeamID, strings.Join(out.Apps, "\n  "))
}
