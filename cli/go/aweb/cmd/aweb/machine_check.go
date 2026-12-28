package main

import (
	"context"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// newMachineCheckCommand is `aweb machine check`: the app's server asks it
// whose machine sent a report (docs/machine-link.md). It reads DNS and the
// registry of the domain, and nothing of this computer.
func newMachineCheckCommand() *cobra.Command {
	var id, key, domain string
	cmd := &cobra.Command{
		Use:   "check --id ID --key KEY --domain DOMAIN",
		Short: "Say who a machine answers to, by its registry now",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !strings.HasPrefix(id, "did:aw:") || !strings.HasPrefix(key, "did:key:") || domain == "" {
				return usage("a machine is named by --id did:aw:…, --key did:key:… and --domain")
			}
			out := executeMachineCheck(cmd.Context(), id, key, domain, verifyOptions{TXTResolver: teamServiceResolver})
			if err := printOutput(cmd, out, formatVerifiedMessage); err != nil {
				return err
			}
			if out.Outcome == "unavailable" {
				return &retainedResult{exit: 2, message: "the machine cannot be checked now: " + out.Reason}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "The machine's ID (did:aw)")
	cmd.Flags().StringVar(&key, "key", "", "The key that it signs with (did:key)")
	cmd.Flags().StringVar(&domain, "domain", "", "The domain that it says it is of")
	return cmd
}

// executeMachineCheck answers as who does for the machine id at key. The
// domain only says where to ask: the answer's is the registry's own.
func executeMachineCheck(ctx context.Context, id, key, domain string, opts verifyOptions) whoAnswer {
	machine := awid.InboxMessage{FromStableID: id, FromDID: key, VerificationStatus: awid.Verified}
	return verifySender(ctx, machine, func(awid.IDChainSubject) (string, error) { return domain, nil }, opts)
}
