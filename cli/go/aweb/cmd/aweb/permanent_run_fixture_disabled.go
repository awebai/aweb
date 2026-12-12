//go:build !permanent_run_fixture || !unix

package main

import "github.com/spf13/cobra"

// Ordinary builds of this disposable tree leave the private factory detached.
func attachPermanentRunFixture(_ *cobra.Command, _ []string) error {
	return nil
}
