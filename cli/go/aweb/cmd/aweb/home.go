package main

import (
	"fmt"
	"os"

	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// selectedHome resolves the standing home through the one resolver, passing
// --identity-home by presence so an empty value is refused, not ignored.
func selectedHome(cmd *cobra.Command) (standinghome.Home, error) {
	home, err := resolveSelectedHome(cmd)
	if err != nil {
		return standinghome.Home{}, err
	}
	if home.State == standinghome.StateGrantSeat {
		// A grant seat holds no resident authority, as aw refuses a grant
		// home's root commands (cli/go/cmd/aw/id_grant.go:99-158).
		return standinghome.Home{}, usage("this is a grant seat; run from the resident's own standing home")
	}
	if home.State != standinghome.StateStanding {
		return standinghome.Home{}, fmt.Errorf("no standing identity at %s", home.Root)
	}
	return home, nil
}

// resolveSelectedHome is the one resolver's answer for the selection, a
// grant seat included, for a caller that refuses a seat with its own code.
func resolveSelectedHome(cmd *cobra.Command) (standinghome.Home, error) {
	var explicit *string
	if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
		value := flag.Value.String()
		explicit = &value
	}
	wd, err := os.Getwd()
	if err != nil {
		return standinghome.Home{}, err
	}
	return standinghome.Resolve(wd, explicit)
}
