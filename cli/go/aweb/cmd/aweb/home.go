package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// notSignedIn is what a command that needs an identity says to a new person:
// no home here, nobody signed in on this machine, and no agent runtime. It is
// the one text for that state, every command's (the first-run analysis, J1).
var notSignedIn = personlocal.ErrNoSelection.Error()

// notSignedInAgentSession is what any command says inside an agent session
// with nobody signed in: a person signs in at a terminal of their own, never
// from the agent's (the first-run analysis, T3). The variable that marks the
// session is named, because it is what makes this a session. noAgent adds
// that no agent is in this directory, for a command that would have acted as
// one.
func notSignedInAgentSession(marker string, noAgent bool) string {
	here := " Nobody is signed in on this machine."
	if noAgent {
		here = " There is no agent in this directory, and nobody is signed in on this machine."
	}
	return fmt.Sprintf("You are inside an agent session (%s is set).%s\n"+
		"To sign in, open a terminal of your own and run this, with your email address in place of EMAIL:\n\n  aweb auth login EMAIL", marker, here)
}

// notSignedInText is what a refusal for nobody signed in says where it is
// read: inside an agent session, that it is one.
func notSignedInText(err error, msg string) string {
	if marker := agentRuntimeMarker(); marker != "" && errors.Is(err, personlocal.ErrNoSelection) && msg == notSignedIn {
		return notSignedInAgentSession(marker, false)
	}
	return msg
}

// noAgentHere is what it says to a person signed in on this machine, in a
// directory with no agent: the next steps after signing in
// (docs/native-aweb-install.md, sections 4 to 6). An own-domain founder
// has an organization already; an email sign-in may have none, or one made
// on the site or on another computer, which status lists; org create makes a
// hosted one, or gives one the person has its directory here.
func noAgentHere(selection personlocal.Selection) string {
	agent := "in your organization's directory, add this machine once with: aweb machine add, and start an agent with: " + foundercli.FirstAgentCommand()
	if selection.Kind == "founder" {
		return "there is no agent in this directory; you are signed in, so next, " + agent
	}
	return "there is no agent in this directory; you are signed in, so next, see your organizations with: aweb status; make one, or give one you already have a directory, with: aweb org create <name>; then, " + agent
}

// noIdentity is a command's refusal of a home that holds no identity. When
// nothing selected that home (noHome), it tells a person what to do next:
// with a person signed in on this machine, that there is no agent here and
// how to make one, from any runtime, an agent session included; with
// nobody signed in, how to sign in, and inside an agent session that it is
// one; a selection that cannot be read says why. A home named by flag or
// environment is the one named, and the refusal says which.
func noIdentity(home standinghome.Home) error {
	if noHome(home) {
		selection, err := personlocal.Selected()
		switch {
		case err == nil:
			return errors.New(noAgentHere(selection))
		case !errors.Is(err, personlocal.ErrNoSelection):
			return err
		case agentRuntimeMarker() != "":
			return errors.New(notSignedInAgentSession(agentRuntimeMarker(), true))
		default:
			return errors.New(notSignedIn)
		}
	}
	return fmt.Errorf("There is no aweb ID at %s. Name the directory that holds an agent's ID with --identity-home DIR, or run the command in that agent's own directory.", home.Root)
}

var errGrantSeat = usage("this is a grant seat; run from the resident's own standing home")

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
		return standinghome.Home{}, errGrantSeat
	}
	if home.State != standinghome.StateStanding {
		return standinghome.Home{}, noIdentity(home)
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
		return standinghome.Home{}, noIdentity(home)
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
		return standinghome.Home{}, noIdentity(home)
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
			return standinghome.Home{}, errors.New("This directory holds no aweb ID. To make one, name a new, empty directory to keep it in, with --identity-home DIR.")
		}
		return home, newKeyPlace(home.Root, "signing.key")
	}
	if home.State != standinghome.StateStanding {
		return standinghome.Home{}, noIdentity(home)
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
