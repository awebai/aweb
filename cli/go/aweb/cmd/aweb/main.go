package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/spf13/cobra"
)

// Build stamps are empty when the build did not supply them.
var (
	version    string
	commit     string
	commitRepo string
	date       string
)

type versionAnswer struct {
	Version    string `json:"version"`
	Commit     string `json:"commit"`
	CommitRepo string `json:"commit_repo"`
	Built      string `json:"built"`
}

// stepLimitEnvVar is how long, in milliseconds, the starter of a seat
// binding's step lets it run before ending it (the seat start's runNative).
const stepLimitEnvVar = "AWEB_STEP_LIMIT_MS"

// stepReserve is what a step keeps of that limit, after any wait, for the
// rest of its reads and its write.
const stepReserve = 20 * time.Second

var errVersionOutput = errors.New("write version output")

func main() {
	os.Exit(run())
}

func run() int {
	awid.SetDefaultUserAgent(userAgent("aweb"))
	if len(os.Args) == 2 && os.Args[1] == foregroundOwnerChild {
		if err := nativeForegroundOwner(os.Stdin); err != nil {
			return 1
		}
		return 0
	}
	return runCLI(os.Args[1:], os.Stdout, os.Stderr)
}

// runCLI writes to stdout and stderr and returns the command's exit status.
func runCLI(args []string, out, errOut io.Writer) int {
	return runCLIContext(context.Background(), args, out, errOut)
}

// runCLIContext is runCLI with ctx as the context of the command that runs:
// for a run inside this process (defaultSendStartingLine).
func runCLIContext(ctx context.Context, args []string, out, errOut io.Writer) int {
	// Desktop probes the native binary before framework or installed app dispatch.
	if len(args) == 2 && args[0] == "--app-contract" && args[1] == "--json" {
		if _, err := io.WriteString(out, `{"app_contract_revision":6,"features":[]}`+"\n"); err != nil {
			fmt.Fprintf(errOut, "write app contract output: %v\n", err)
			return 1
		}
		return 0
	}

	root := newRootCommand(out, errOut)
	root.SetArgs(args)
	// newRootCommand sets the root's output to its tracked stdout.
	stdout := root.OutOrStdout().(*trackedWriter)
	// Before anything gets the arguments: a program's seat only sends mail to
	// its person.
	if err := checkProgramSeat(args); err != nil {
		return reportCommandError(root, stdout, err, slices.Contains(args, "--json") || slices.Contains(args, "--json=true"))
	}
	if attached, err := attachedPermanentForeground(args, stdout); attached {
		if err != nil {
			return reportCommandError(root, stdout, err, true)
		}
		return 0
	}
	// The commands dispatched before cobra runs read the same context.
	root.SetContext(ctx)
	if code, dispatched, err := dispatchFrameworkCommand(root, args); dispatched {
		if err == nil {
			return code
		}
		globals, _ := frameworkCommandGlobals(args)
		return reportCommandError(root, stdout, err, globals.json)
	}
	if code, dispatched, err := dispatchInstalledApp(root, args, stdout); dispatched {
		if err == nil {
			return code
		}
		globals, _ := parseDispatchGlobals(args)
		return reportCommandError(root, stdout, err, globals.json)
	}
	if err, jsonOutput := unknownSubcommand(root, args); err != nil {
		return reportCommandError(root, stdout, err, jsonOutput)
	}
	if err := root.ExecuteContext(ctx); err != nil {
		jsonOutput, _ := root.PersistentFlags().GetBool("json")
		return reportCommandError(root, stdout, err, jsonOutput)
	}
	return 0
}

// newRootCommand is aweb's root command and its subcommands, writing to out
// and errOut.
func newRootCommand(out, errOut io.Writer) *cobra.Command {
	var jsonOutput bool
	root := &cobra.Command{
		Use:   "aweb",
		Short: "Work with your teams and their agents",
		Long: "Work with your teams and their agents.\n\n" +
			"Start here:\n" +
			"  aweb auth login you@example.com    sign in\n" +
			"  aweb org create NAME               make an organisation, or\n" +
			"  aweb team join                     join one you were invited to\n" +
			"  aweb machine add                   let your agents run on this computer",
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRun: func(cmd *cobra.Command, _ []string) {
			cmd.SetContext(awid.WithSenderRosterRead(cmd.Context()))
			// A seat binding's step waits out the registry's rate limit: one it
			// ends midway leaves a half-made agent. A step that is not told its
			// limit does not wait, as it could be ended in its write.
			if !cmd.Flags().Changed("expected-binding-file") {
				return
			}
			if ms, err := strconv.ParseUint(os.Getenv(stepLimitEnvVar), 10, 31); err == nil {
				limit := time.Duration(ms) * time.Millisecond
				until := time.Now().Add(limit - stepReserve)
				cmd.SetContext(context.WithValue(awid.WithRegistryReadWait(cmd.Context(), until), stepDeadlineKey{}, until))
			}
		},
	}
	stdout := &trackedWriter{w: out}
	root.SetOut(stdout)
	root.SetErr(errOut)
	root.PersistentFlags().BoolVar(&jsonOutput, "json", false, "Output as JSON")
	root.PersistentFlags().String("identity-home", "", "Act as the agent whose identity directory this is (an absolute path)")
	root.PersistentFlags().String("team", "", "The team, as NAME:DOMAIN; yours when not given")
	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Probe the binary before loading identity state or contacting a service.
			var err error
			if jsonOutput {
				// The full v1 implementation will add integration_contract.
				err = json.NewEncoder(cmd.OutOrStdout()).Encode(versionAnswer{
					Version: version, Commit: commit, CommitRepo: commitRepo, Built: date,
				})
			} else {
				_, err = fmt.Fprint(cmd.OutOrStdout(), versionReport())
			}
			if err != nil {
				return fmt.Errorf("%w: %w", errVersionOutput, err)
			}
			return nil
		},
	})

	root.AddCommand(newWhoCmd())
	root.AddCommand(newVerifyCmd())
	root.AddCommand(newIDCommand())
	root.AddCommand(newTeamCommand())
	root.AddCommand(newOrgCommand())
	auth := foundercli.NewAuthCommand(teamServiceResolver)
	auth.AddCommand(newAuthCancelReplacementCommand())
	root.AddCommand(auth)
	root.AddCommand(newInitCommand())
	root.AddCommand(newChannelCommand())
	root.AddCommand(newWakeCommand())
	root.AddCommand(newWorkspaceCommand())
	root.AddCommand(newMailCommand())
	root.AddCommand(newChatCommand())
	root.AddCommand(newInboundModeCmd())
	root.AddCommand(newContactsCmd())
	root.AddCommand(newEventsCommand())
	root.AddCommand(newPluginCommand())
	root.AddCommand(newHooksCommand())
	root.AddCommand(newAppCommand())
	for verb := range frameworkVerbs {
		root.AddCommand(newFrameworkCommand(verb))
	}
	root.AddCommand(newRefreshCommand())
	root.AddCommand(newMachineCommand())
	root.AddCommand(newCoordinatorsCommand())
	root.AddCommand(newThreadCommand())
	root.AddCommand(newProtectedAdmissionWorker())
	hidePlumbing(root)
	return root
}

// reportCommandError reports a command's error as its exit code.
func reportCommandError(root *cobra.Command, stdout *trackedWriter, err error, jsonOutput bool) int {
	var retained *retainedResult
	if errors.As(err, &retained) {
		return retained.exit
	}
	var typed *refusal
	if errors.As(err, &typed) {
		if werr := reportRefusal(root.OutOrStdout(), root.ErrOrStderr(), typed, jsonOutput); werr != nil {
			fmt.Fprintln(root.ErrOrStderr(), werr)
			return 1
		}
		return typed.exit
	}
	if errors.Is(err, errVersionOutput) {
		fmt.Fprintln(root.ErrOrStderr(), err)
		return 1
	}
	if werr := reportCLIError(stdout, root.ErrOrStderr(), err, jsonOutput); werr != nil {
		fmt.Fprintln(root.ErrOrStderr(), werr)
		return 1
	}
	return 2
}

func displayVersion() string {
	if version == "" {
		return "dev"
	}
	return version
}

// userAgent is what this process's requests are sent as, so that a service
// can tell which versions are in use: name is "aweb", or what a process that
// goes on running is called by, "aweb-wake" or "aweb-channel".
func userAgent(name string) string {
	return fmt.Sprintf("%s/%s (%s/%s)", name, displayVersion(), runtime.GOOS, runtime.GOARCH)
}

// The human-readable report names the repository where a build's commit resolves.
func versionReport() string {
	var report strings.Builder
	fmt.Fprintf(&report, "aweb %s\n", displayVersion())
	if commit != "" {
		fmt.Fprintf(&report, "  commit: %s", commit)
		if commitRepo != "" {
			fmt.Fprintf(&report, " (%s)", commitRepo)
		}
		fmt.Fprintln(&report)
	}
	if date != "" {
		fmt.Fprintf(&report, "  built:  %s\n", date)
	}
	return report.String()
}
