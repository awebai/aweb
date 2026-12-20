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
	home, err := resolveHome(cmd)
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
	home, err := resolveHome(cmd)
	if err != nil {
		return standinghome.Home{}, err
	}
	if home.State != standinghome.StateStanding && home.State != standinghome.StateGrantSeat {
		return standinghome.Home{}, fmt.Errorf("no standing identity at %s", home.Root)
	}
	return home, nil
}

// inspectingHome is selectedHome for a public read that needs no identity: it
// also accepts a fresh home, which records nothing and holds no key, and
// writes nothing to it.
func inspectingHome(cmd *cobra.Command) (standinghome.Home, error) {
	home, err := resolveHome(cmd)
	if err != nil {
		return standinghome.Home{}, err
	}
	if home.State != standinghome.StateFresh && home.State != standinghome.StateStanding {
		return standinghome.Home{}, fmt.Errorf("no standing identity at %s", home.Root)
	}
	return home, nil
}

// creatableHome is selectedHome for a command that may make the home's first
// record: it also accepts a fresh home, but only one named explicitly with
// --identity-home, as aw requires of identity creation, never one inherited
// from the environment or the working directory.
func creatableHome(cmd *cobra.Command) (standinghome.Home, error) {
	home, err := resolveHome(cmd)
	if err != nil {
		return standinghome.Home{}, err
	}
	if home.State == standinghome.StateFresh {
		if flag := cmd.Flag("identity-home"); flag == nil || !flag.Changed {
			return standinghome.Home{}, fmt.Errorf("no standing identity at %s; name a fresh home explicitly with --identity-home", home.Root)
		}
		return home, nil
	}
	if home.State != standinghome.StateStanding {
		return standinghome.Home{}, fmt.Errorf("no standing identity at %s", home.Root)
	}
	return home, nil
}

// resolveHome runs the one resolver, passing --identity-home by presence so
// an empty value is refused, not ignored.
func resolveHome(cmd *cobra.Command) (standinghome.Home, error) {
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
