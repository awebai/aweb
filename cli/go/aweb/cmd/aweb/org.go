package main

import (
	"fmt"

	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/spf13/cobra"
)

// Both public entrypoints use the same founder custody, flags, authority,
// reconciliation and result owners. The release pair builds this entrypoint.
func newOrgCommand() *cobra.Command {
	org := &cobra.Command{Use: "org", Short: "Create and manage an organisation"}
	options := func(cmd *cobra.Command, name string) (orgcreate.Options, error) {
		identity, _ := cmd.Root().PersistentFlags().GetString("identity-home")
		return foundercli.Options(cmd, name, identity, "aweb")
	}
	answer := func(cmd *cobra.Command, out orgcreate.Result, err error) error {
		asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
		return foundercli.WriteAnswer(cmd, asJSON, out, err)
	}
	prepare := &cobra.Command{Use: "prepare --root-domain DOMAIN", Short: "Prepare protected founder keys offline and print the DNS record", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		o, err := options(cmd, "")
		if err != nil {
			return err
		}
		out, err := orgcreate.Prepare(o)
		return answer(cmd, out, err)
	}}
	foundercli.AddFlags(prepare, false)
	create := &cobra.Command{Use: "create [--root-domain DOMAIN] NAME", Short: "Create an organisation or verify its retained original", Args: func(cmd *cobra.Command, args []string) error {
		if len(args) != 1 {
			return fmt.Errorf("Usage: %s\nSupply NAME, the organisation name, exactly once.", cmd.UseLine())
		}
		return nil
	}, RunE: func(cmd *cobra.Command, args []string) error {
		if !cmd.Flags().Changed("root-domain") {
			return fmt.Errorf("hosted founder sign-in is not ready in this candidate; own-domain creation requires --root-domain DOMAIN")
		}
		o, err := options(cmd, args[0])
		if err != nil {
			return err
		}
		out, err := orgcreate.Create(cmd.Context(), o)
		return answer(cmd, out, err)
	}}
	foundercli.AddFlags(create, true)
	org.AddCommand(prepare, create)
	return org
}
