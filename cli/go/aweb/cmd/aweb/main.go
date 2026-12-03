package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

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

var errVersionOutput = errors.New("write version output")

func main() {
	os.Exit(run())
}

func run() int {
	return runCLI(os.Args[1:], os.Stdout, os.Stderr)
}

// runCLI runs the command args name, writing to stdout and stderr, and
// returns its exit status.
func runCLI(args []string, out, errOut io.Writer) int {
	var jsonOutput bool
	root := &cobra.Command{
		Use:           "aweb",
		Short:         "aweb CLI for the standing service",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	stdout := &trackedWriter{w: out}
	root.SetOut(stdout)
	root.SetErr(errOut)
	root.SetArgs(args)
	root.PersistentFlags().BoolVar(&jsonOutput, "json", false, "Output as JSON")
	root.PersistentFlags().String("identity-home", "", "Use this absolute identity directory for commands that select an identity")
	root.PersistentFlags().String("team", "", "Canonical AWID team id for team requests; defaults to the home's active team")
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
	root.AddCommand(newIDCommand())
	root.AddCommand(newInitCommand())
	root.AddCommand(newChannelCommand())
	root.AddCommand(newWakeCommand())
	root.AddCommand(newWorkspaceCommand())
	root.AddCommand(newMailCommand())
	root.AddCommand(newChatCommand())
	root.AddCommand(newEventsCommand())

	if err := root.Execute(); err != nil {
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
	return 0
}

// The human-readable report names the repository where a build's commit resolves.
func versionReport() string {
	var report strings.Builder
	displayVersion := version
	if displayVersion == "" {
		displayVersion = "dev"
	}
	fmt.Fprintf(&report, "aweb %s\n", displayVersion)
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
