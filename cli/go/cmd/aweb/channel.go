package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/internal/channelstdio"
	"github.com/awebai/aw/internal/standinghome"
	"github.com/awebai/aw/internal/wake"
	"github.com/spf13/cobra"
)

// newChannelCommand is the standing client's channel. `channel stdio` runs
// channel-core's channel loop for the selected standing home and writes each
// awakening as one JSON line on stdout, for an integration that is not an MCP
// host (the Hermes platform). It is hidden: integrations run it, people don't.
func newChannelCommand() *cobra.Command {
	channel := &cobra.Command{Use: "channel", Short: "Deliver aweb events to an integration", Hidden: true}
	channel.AddCommand(&cobra.Command{
		Use:   "stdio",
		Short: "Write each awakening of the selected standing home as one JSON line on stdout",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			// Every signed request goes to the home's verified binding: the
			// exact service base and the pinned registry, checked before node
			// starts (docs/design/aweb-cli.md:129-135, 660).
			// The team verified here is the team the channel signs as.
			teams, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
			if err != nil {
				return fmt.Errorf("read the service binding of %s: %w", home.Root, err)
			}
			team := strings.TrimSpace(teams.ActiveTeam)
			service, err := standinghome.LoadService(home, team)
			if err != nil {
				return err
			}
			userHome, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			self, err := os.Executable()
			if err != nil {
				return err
			}
			init, err := channelStdioInit(userHome, home.Root, self)
			if err != nil {
				return err
			}
			init.Team, init.ServiceBase, init.Registry = team, service.Base, service.Registry
			// The fields LoadService verified, as recorded: node refuses a load
			// that reads anything else, so a field changed after this check
			// stops it before it signs.
			identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
			if err != nil {
				return fmt.Errorf("read the identity of %s: %w", home.Root, err)
			}
			init.IdentityRegistry = strings.TrimSpace(identity.RegistryURL)
			if membership := teams.Membership(team); membership != nil {
				init.TeamService = strings.TrimSpace(membership.AwebURL)
				init.TeamRegistry = strings.TrimSpace(membership.RegistryURL)
			}
			// An interrupt or termination stops node with the channel.
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return channelstdio.Run(ctx, init, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	})
	return channel
}

// channelStdioInit places the channel's stores at aweb's own config
// location, keyed by the home: the trust pin store the pin-store command
// defaults to, and a delivery store and undelivered log per home.
func channelStdioInit(userHome, identityHome, awCommand string) (channelstdio.Init, error) {
	root := filepath.Join(userHome, ".config", "aweb-standing")
	pins, err := defaultKnownAgentsPathUnder(userHome)
	if err != nil {
		return channelstdio.Init{}, err
	}
	perHome := filepath.Join(root, "channel", wake.HomeKey(identityHome))
	return channelstdio.Init{
		IdentityHome:       identityHome,
		AwCommand:          awCommand,
		PinStorePath:       pins,
		DeliveryStorePath:  filepath.Join(perHome, "delivered-ids.json"),
		UndeliveredLogPath: filepath.Join(perHome, "undelivered.jsonl"),
	}, nil
}
