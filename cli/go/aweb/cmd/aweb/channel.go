package main

import (
	"encoding/json"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/channelstdio"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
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
			home, err := selectedMessagingHome(cmd)
			if err != nil {
				return err
			}
			// Every signed request goes to the home's verified binding, for
			// the team the channel signs as (docs/design/aweb-cli.md:129-135,
			// 658-661). The init is built only from what was checked.
			service, err := messagingService(home)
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
			init.UserAgent = userAgent("aweb-channel")
			init.Team, init.ServiceBase, init.Registry = service.Team, service.Base, service.Registry
			init.IdentityRegistry, init.TeamRegistry = service.RecordedIdentityRegistry, service.RecordedTeamRegistry
			// An interrupt or termination stops node with the channel.
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return channelstdio.Run(ctx, init, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	})
	channel.AddCommand(newChannelStandingCommand())
	return channel
}

// messagingService is the verified service binding of a home that messages: a
// standing member's, or that of a permanent agent's run, by its grant.
func messagingService(home standinghome.Home) (standinghome.Service, error) {
	if home.State != standinghome.StateGrantSeat {
		return standinghome.LoadService(home, "")
	}
	seat, err := standinghome.LoadGrantSeat(home, "")
	if err == nil && seatOfPerson(seat) {
		err = usage("the grant in %s reads for a person; only an agent's own mail wakes it", home.Root)
	}
	return seat.Service, err
}

// newChannelStandingCommand is where channel-core gets the member standing
// statements its signed team requests carry: the same source as aweb's own
// requests. A refusal's --renew acquires new ones.
func newChannelStandingCommand() *cobra.Command {
	var renew bool
	standing := &cobra.Command{
		Use:   "standing",
		Short: "Write the selected standing home's member standing statements as JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			team, err := cmd.Flags().GetString("team")
			if err != nil {
				return err
			}
			signed, err := standinghome.LoadSignedService(home, team)
			if err != nil {
				return err
			}
			source := ordinaryStandingSource(home, signed)
			if renew {
				source.Renew()
			}
			claims, err := awid.StandingClaims(cmd.Context(), source)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"statements": claims["standing"]})
		},
	}
	standing.Flags().BoolVar(&renew, "renew", false, "Acquire new statements: the service refused the last ones")
	return standing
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
