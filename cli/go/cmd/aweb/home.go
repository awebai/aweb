package main

import (
	"fmt"
	"os"

	"github.com/awebai/aw/internal/standinghome"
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

// selectedMessagingHome is the selected home for a messaging command: a
// standing member home, or a grant seat, which messages as its grant's
// subject.
func selectedMessagingHome(cmd *cobra.Command) (standinghome.Home, error) {
	home, err := resolveSelectedHome(cmd)
	if err != nil {
		return standinghome.Home{}, err
	}
	if home.State != standinghome.StateStanding && home.State != standinghome.StateGrantSeat {
		return standinghome.Home{}, fmt.Errorf("no standing identity at %s", home.Root)
	}
	return home, nil
}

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
