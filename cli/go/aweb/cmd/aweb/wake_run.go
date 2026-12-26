package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/githome"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingwake"
	"github.com/awebai/aw/aweb/internal/wake"
	"github.com/awebai/aw/aweb/internal/wake/session"
)

// newWakeRunCommand is aw's foreground broker (cli/go/cmd/aw/wake.go
// wakeRunCmd) on the standing store, which only register creates, running
// the release's own proved framework (docs/design/aweb-cli.md section
// 2.8.1). It holds the store's host lock, runs the broker and its control
// socket until an interrupt or SIGTERM, and a second start exits 0 naming
// the running broker.
func newWakeRunCommand(stateDir *string, stateDirFlag func(*cobra.Command), noArgs cobra.PositionalArgs) *cobra.Command {
	var maxStreams int
	var frameworkBin, frameworkNode string
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run the standing wake broker in the foreground",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			awid.SetDefaultUserAgent(userAgent("aweb-wake"))
			var cfg wake.Config
			store, err := wakeStore(*stateDir, false)
			if err != nil {
				return err
			}
			if store == nil {
				return refuse(standingwake.CodeNotStanding, "no standing wake store is selected; register a home with aweb wake register first, which creates it")
			}

			// The workers trust pins in the store every native command uses,
			// as channel stdio's do.
			userHome, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			pins, err := defaultKnownAgentsPathUnder(userHome)
			if err != nil {
				return err
			}

			// The managed start proves the framework before the store lock
			// and before anything runs it (docs/design/aweb-cli.md section
			// 2.8.1, When the proof runs).
			framework, err := wakeFramework(frameworkBin, frameworkNode)
			if err != nil {
				return refuse(wake.CodeServicePath, "%v", wake.ProofRefusal(wake.PhaseManagedStart, err))
			}
			logf := wakeLogger()
			started := time.Now()
			proof, interpreter, err := framework.Prove()
			if err != nil {
				return refuse(wake.CodeServicePath, "%v", wake.ProofRefusal(wake.PhaseManagedStart, err))
			}
			logf("framework proved at %s in %s: launcher=%s digest=%s node=%s (%s)",
				wake.PhaseManagedStart, time.Since(started), proof.Launcher, proof.Digest, interpreter.Path, interpreter.Version)

			lock, err := wake.AcquireLock(store.LockPath())
			if err != nil {
				var running *wake.ErrDaemonAlreadyRunning
				if errors.As(err, &running) {
					fmt.Fprintf(cmd.OutOrStdout(), "wake broker is already running (pid %d); nothing to do\n", running.PID)
					return nil
				}
				return err
			}
			defer func() { _ = lock.Release() }()

			// For what an earlier version wrote there (githome.KeepKeyOut).
			if state, err := awconfig.DefaultUserStateDir(); err == nil {
				if err := githome.IgnoreState(state); err != nil {
					logf("the keys in %s could not be kept out of Git: %v", state, err)
				}
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if *stateDir == "" {
				cfg.Store = store
				if err := configureMachineCustody(ctx, &cfg, proof); err != nil {
					logf("resident custody unavailable in the wake process: %v", err)
				}
			}
			broker, err := wake.NewBroker(wake.Config{
				AttachResidentCustody: cfg.AttachResidentCustody,
				Store:                 store,
				Session:               &session.ExecClient{Node: interpreter.Path, Launcher: proof.Launcher},
				Framework:             framework,
				ChannelCore:           wake.NewChannelCoreRunner(store),
				OpenCursorStream:      wakeStreamOpener,
				Heartbeat:             wakeHeartbeat,
				MaxStreams:            maxStreams,
				Version:               version,
				Commit:                commit,
				PinStorePath:          pins,
				// The exclusive register answers a stored registration as
				// held only when the standing loader accepts it.
				AcceptRegistration: acceptStandingRegistration,
				Log:                logf,
			})
			if err != nil {
				return err
			}

			controlErr, err := wake.StartControl(ctx, broker)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wake broker listening: state_dir=%s socket=%s max_streams=%d\n",
				store.Dir(), store.SocketPath(), broker.MaxStreams())
			// This service is also where a person's computer lets other
			// members' agents into the teams whose keys it holds.
			held := make(chan struct{})
			go func() {
				defer close(held)
				holder := newTeamKeyHolder(teamServiceResolver, logf)
				// What it holds, or why not, and its last error are kept in
				// the status file, which `aweb wake service status` shows.
				holder.report = broker.SetKeyHolder
				holder.run(ctx)
			}()
			defer func() { <-held }()
			// It also keeps this user's machine's ID statement, which the
			// local seats under the machine carry to a team at another
			// registry (aweb-adyx.43.3).
			kept := make(chan struct{})
			go func() {
				defer close(kept)
				runMachineStatementKeeper(ctx, teamServiceResolver, logf)
			}()
			defer func() { <-kept }()
			// And it takes the acts of the machine's owner from the service
			// the machine's home names, when it names one (aweb-aein.5).
			acted := make(chan struct{})
			go func() {
				defer close(acted)
				loop := &machineActLoop{
					home: machineStatementHome, seen: filepath.Join(store.Dir(), "machine-acts"), resolver: teamServiceResolver,
					framework: framework, now: time.Now, logf: logf, report: broker.SetMachineActs,
				}
				loop.run(ctx)
			}()
			defer func() { <-acted }()
			// And it tells each team's service what this machine's agents do.
			told := make(chan struct{})
			go func() {
				defer close(told)
				states := &agentStateLoop{
					home: machineStatementHome, resolver: teamServiceResolver, now: time.Now, logf: logf, report: broker.SetAgentStates,
					homes: func() (homes []string) {
						for _, instance := range broker.Status().Instances {
							homes = append(homes, instance.Home)
						}
						return homes
					},
					watch:  agentWatch{framework: framework, now: time.Now, logf: logf},
					allows: (&agentReports{resolver: &awid.NetTXTResolver{}, framework: framework, chosen: machineReportsAgents, now: time.Now, logf: logf}).allows,
				}
				states.run(ctx)
			}()
			defer func() { <-told }()
			runErr := make(chan error, 1)
			go func() { runErr <- broker.Run(ctx) }()
			select {
			case err := <-controlErr:
				stop()
				brokerErr := <-runErr
				if err != nil {
					return err
				}
				return brokerErr
			case err := <-runErr:
				stop()
				control := <-controlErr
				if err != nil {
					return err
				}
				return control
			}
		},
	}
	cmd.Flags().IntVar(&maxStreams, "max-streams", wake.DefaultMaxStreams, "Maximum concurrent identity event streams")
	cmd.Flags().StringVar(&frameworkBin, "framework-bin", "", "Absolute path of the launcher of a relocated copy of the bound framework bundle (default $"+frameworkBinEnv+", else framework/aweb-framework beside this executable)")
	cmd.Flags().StringVar(&frameworkNode, "framework-node", "", "Absolute canonical path of the pinned host Node.js that runs the framework")
	stateDirFlag(cmd)
	return cmd
}

// wakeStreamOpener builds one binding's event stream source, when it opens
// and again when a refused stream is retried, from the home's checked
// standing binding: the client every standing command signs a team request
// with (newTeamClient). The broker reads events and keeps presence; it never
// opens a message.
func wakeStreamOpener(ctx context.Context, identityHome, teamID string) (wake.CursorStream, error) {
	client, service, err := wakeTeamBinding(ctx, identityHome, teamID)
	if err != nil {
		return wake.CursorStream{}, err
	}
	return wake.CursorStream{
		Identity: client.DID(), Team: service.Team, Service: service.Base,
		Open: func(ctx context.Context, deadline time.Time, after *string) (awid.EventSource, error) {
			if after == nil {
				return client.EventStream(ctx, deadline)
			}
			return client.EventStreamAfter(ctx, deadline, *after)
		},
	}, nil
}

func wakeHeartbeat(ctx context.Context, identityHome, teamID string) error {
	client, _, err := wakeTeamBinding(ctx, identityHome, teamID)
	if err != nil {
		return err
	}
	_, err = client.Heartbeat(ctx)
	return err
}

// wakeTeamBinding resolves the team client of a binding's identity home: a
// standing home, or the grant of a permanent agent's run, read anew each time,
// since the next start puts another there. A frozen home is not served.
func wakeTeamBinding(ctx context.Context, identityHome, teamID string) (*aweb.Client, standinghome.Service, error) {
	value := identityHome
	home, err := standinghome.Resolve("", &value)
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	if home.State == standinghome.StateGrantSeat {
		return grantSeatClient(ctx, home, teamID)
	}
	if home.State != standinghome.StateStanding {
		return nil, standinghome.Service{}, fmt.Errorf("%s is not a standing identity home", identityHome)
	}
	return newTeamClient(ctx, home, teamID)
}

func wakeLogger() func(string, ...any) {
	return func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "%s wake: %s\n", time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, args...))
	}
}
