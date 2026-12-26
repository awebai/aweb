package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

type pluginInstalledOutput struct {
	TeamID string   `json:"team_id"`
	Apps   []string `json:"apps"`
	// LeftOut are apps that the team has installed and a permanent agent's run
	// is without, because they could not be read at its start.
	LeftOut []string `json:"left_out,omitempty"`
}

func newPluginInstalledCommand() *cobra.Command {
	var teamID, human, humanDomain string
	cmd := &cobra.Command{
		Use:   "installed",
		Short: "List the apps that a team has installed and its agents can use",
		Long: "List the apps that a team has installed and its agents can use, as its service\n" +
			"gives them now: aweb <app> help shows what each one does.\n\n" +
			"With --human DID --human-domain D, or signed in on this machine with no home\n" +
			"selected, the person asks as a member of the team; else the selected home does.\n" +
			"A permanent agent's run lists the apps that it was given at its start,\n" +
			"and names those that it had to be started without.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			person, err := actingPerson(cmd)
			if err != nil {
				return err
			}
			if person != nil {
				if out, held, err := heldInstalledApps(cmd.Context(), person, teamID); err != nil {
					return err
				} else if held {
					return printOutput(cmd, out, formatInstalledApps)
				}
				m, err := personMessaging(cmd.Context(), person, teamID, "read the apps of a team")
				if err != nil {
					return err
				}
				defer m.Close()
				return printInstalledApps(cmd, m.Client, m.Service.Team)
			}
			if home, err := resolveHome(cmd); err == nil && home.State == standinghome.StateGrantSeat {
				out, err := seatApps(home, teamID)
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatInstalledApps)
			}
			home, err := selectedHome(cmd)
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

// seatApps are the apps that a permanent agent's run was given at its start. A
// run that could not read them then, and a grant made by hand, do not know: an
// empty list would say that the team has none.
func seatApps(home standinghome.Home, team string) (pluginInstalledOutput, error) {
	seat, err := standinghome.LoadGrantSeat(home, team)
	if err != nil {
		return pluginInstalledOutput{}, err
	}
	data, err := readFileBounded(seatInstalledPath(home.Root), maxManifestBytes)
	if errors.Is(err, os.ErrNotExist) {
		return pluginInstalledOutput{}, refuse("apps_unknown", "this grant does not know the apps of %s: a permanent agent's run reads them at its start, so start the agent again", seat.Service.Team)
	}
	if err != nil {
		return pluginInstalledOutput{}, err
	}
	var out pluginInstalledOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return pluginInstalledOutput{}, fmt.Errorf("read the apps of this run: %w", err)
	}
	return out, nil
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
	if len(out.Apps)+len(out.LeftOut) == 0 {
		return fmt.Sprintf("%s has installed no apps.\n", out.TeamID)
	}
	var text strings.Builder
	if len(out.Apps) > 0 {
		fmt.Fprintf(&text, "Apps of %s:\n  %s\n", out.TeamID, strings.Join(out.Apps, "\n  "))
	}
	if len(out.LeftOut) > 0 {
		fmt.Fprintf(&text, "Installed in %s, but this run was started without them:\n  %s\n", out.TeamID, strings.Join(out.LeftOut, "\n  "))
	}
	return text.String()
}
