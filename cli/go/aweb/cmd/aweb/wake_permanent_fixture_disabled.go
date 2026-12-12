//go:build !permanent_run_fixture || !unix

package main

import (
	"fmt"

	"github.com/awebai/aw/aweb/internal/wake"
	"github.com/spf13/cobra"
)

const permanentWakeFixtureEnabled = false

func permanentWakeFixtureOptions(*cobra.Command) *bool { return new(bool) }

func configurePermanentWakeFixture(*wake.Config, string) error {
	return fmt.Errorf("permanent wake fixture owner is unavailable")
}
