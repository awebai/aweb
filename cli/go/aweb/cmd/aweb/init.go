package main

import "github.com/spf13/cobra"

// The standing edition deliberately refuses aw's setup-key global resident
// and hosted account creation before selecting a home or using a service:
// neither authority has a standing owner. Their approved v1 disposition is
// one standing_owner_unavailable envelope and exit 2, with no writes or
// requests (docs/design/aweb-cli.md section 1.3, Admission;
// standing-integration-contract-v1: init_global_resident, init_new_account).
// The flags keep the contract's invocations parseable; aw's onboarding owners
// are not called from these unsupported forms.
func newInitCommand() *cobra.Command {
	var global, newAccount bool
	cmd := &cobra.Command{
		Use:    "init",
		Short:  "Prepare a standing workspace through its admission flow",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			switch {
			case global:
				return refuse("standing_owner_unavailable", "This client cannot create a global resident from a setup key. Ask the organisation owner to prepare the resident identity or provide a standing invitation.")
			case newAccount:
				return refuse("standing_owner_unavailable", "This client cannot create a hosted account. Ask the organisation owner for a standing invitation.")
			default:
				return usage("Choose a standing admission flow; ask the organisation owner for a standing invitation.")
			}
		},
	}
	cmd.Flags().BoolVar(&global, "global", false, "Create a global resident (unsupported in the standing edition)")
	cmd.Flags().BoolVar(&newAccount, "new-account", false, "Create a hosted account (unsupported in the standing edition)")
	cmd.Flags().String("name", "", "Name requested for the identity")
	cmd.Flags().String("username", "", "Username requested for a hosted account")
	cmd.MarkFlagsMutuallyExclusive("global", "new-account")
	return cmd
}
