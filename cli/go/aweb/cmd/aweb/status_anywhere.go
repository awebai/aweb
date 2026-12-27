package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// statusAnywhere is aweb status outside an organization's directory, where
// the framework knows no organization (aweb-adyx.11.20, W12b): five lines a
// person can act on, all read from this computer. Inside an organization's
// directory the framework's status answers, as before.
type statusAnywhere struct {
	Person        *statusPerson `json:"person"`
	Organizations []string      `json:"organizations"`
	// OrganizationsUnread is why the person's organizations at their
	// service could not be read: Organizations then holds only those this
	// computer keeps.
	OrganizationsUnread string        `json:"organizations_unread,omitempty"`
	Machine             statusMachine `json:"machine"`
	WakeService         statusService `json:"wake_service"`
	Next                string        `json:"next"`

	lines []string
	step  string
	login string // the aweb auth login command of a signed-out person
	kept  string // where a damaged sign-in is kept
	// undirected is the organizations the person has at their
	// service that have no directory on this computer
	// (founderauth.Undirected).
	undirected []founderauth.Organisation
}

// statusPerson is the person in use on this computer. signed_out is a
// hosted sign-in whose session has ended: aweb auth logout keeps the
// person, and what they do at the service needs a session again.
type statusPerson struct {
	Name      string `json:"name"`
	ID        string `json:"did_aw"`
	SignedOut bool   `json:"signed_out"`
	Damaged   bool   `json:"damaged,omitempty"`
}

// statusMachine is this machine's identity: not_added, unfinished (an add
// that stopped before its chain was installed), added (by the person
// signed in), removed (the same, and the person removed it since), ended (the
// same, and its ID no longer stands for another reason), unknown
// (the same, and the registry did not say) or other_person, with added_by
// the person who added it.
type statusMachine struct {
	State   string `json:"state"`
	ID      string `json:"did_aw,omitempty"`
	AddedBy string `json:"added_by,omitempty"`
}

// statusService is the wake service: not_installed, not_running, running,
// or unknown when it could not be read, with why.
type statusService struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// statusHereIsOurs reports whether aweb answers this status itself: the
// verb's arguments ask for nothing but --json, no agent's home is named,
// and the working directory is in no organization's directory.
func statusHereIsOurs(args []string, globals dispatchGlobals) bool {
	if globals.identityHome != nil || slices.ContainsFunc(args, func(arg string) bool { return arg != "--json" }) {
		return false
	}
	dir, err := os.Getwd()
	return err == nil && !inOrganizationDirectory(dir)
}

// inOrganizationDirectory reports whether dir is in a directory the
// framework reads as a deployment: an aweb-org.yaml or oats-local.yaml
// walking up, as its loadLocal finds one with existsSync
// (framework/lib/workspace.mjs).
func inOrganizationDirectory(dir string) bool {
	_, in := organizationDirectoryOf(dir)
	return in
}

// organizationDirectoryOf is the directory inOrganizationDirectory finds dir
// in.
func organizationDirectoryOf(dir string) (string, bool) {
	for current := filepath.Clean(dir); ; current = filepath.Dir(current) {
		for _, name := range []string{"aweb-org.yaml", "oats-local.yaml"} {
			// existsSync follows a link, and a dangling one is no file.
			if _, err := os.Stat(filepath.Join(current, name)); err == nil {
				return current, true
			}
		}
		if filepath.Dir(current) == current {
			return "", false
		}
	}
}

// runStatusAnywhere prints the status to out, as JSON when asked.
func runStatusAnywhere(cmd *cobra.Command, jsonOutput bool) error {
	status, err := readStatusAnywhere(cmd)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if jsonOutput {
		return json.NewEncoder(out).Encode(status)
	}
	next := "  " + status.Next + "\n"
	if status.Next == foundercli.FirstAgentCommand() {
		next = foundercli.FirstAgent()
	}
	text := strings.Join(status.lines, "\n") + "\n" + status.step + ":\n\n" + next
	_, err = io.WriteString(out, termtext.Body(text))
	return err
}

func readStatusAnywhere(cmd *cobra.Command) (statusAnywhere, error) {
	s := statusAnywhere{Organizations: []string{}}
	// Whoever is signed in is in use here, an account with no ID yet too.
	selected, err := personlocal.SignedIn()
	switch {
	case err == nil:
		s.Person = &statusPerson{Name: selected.Name(), ID: selected.ID}
		session := "held"
		if selected.Kind == "hosted" {
			session = founderauth.SessionStateOf(selected.Home)
		}
		switch session {
		case "signed_out":
			s.Person.SignedOut = true
			s.login = "aweb auth login " + strings.TrimPrefix(selected.SelectCommand(), "aweb auth select ")
			s.lines = append(s.lines, selected.Name()+" is in use on this computer, and is signed out.")
		case "damaged":
			s.Person.SignedOut, s.Person.Damaged = true, true
			s.kept = filepath.Join(selected.Home, "login.json")
			s.lines = append(s.lines, selected.Name()+" is in use on this computer, and its saved sign-in is damaged, so signing in again cannot recover it.")
		default:
			s.lines = append(s.lines, "Signed in as "+selected.Name()+".")
		}
		if s.Organizations, err = personlocal.Organizations(selected); err != nil {
			return statusAnywhere{}, err
		}
		// A person signed in at a service is also in the organizations it
		// knows: one made on the site, or on another computer.
		if selected.Kind == "hosted" && session == "held" {
			served, undirected, err := servedOrganizations(cmd.Context(), selected)
			if sessionEnded(err) {
				// The service ended it, as when a person removes the
				// computer that signed in.
				s.Person.SignedOut = true
				s.login = "aweb auth login " + strings.TrimPrefix(selected.SelectCommand(), "aweb auth select ")
				s.lines = []string{"Your sign-in has ended."}
			} else if err != nil {
				s.OrganizationsUnread = err.Error()
			}
			s.undirected = undirected
			for _, organization := range served {
				s.Organizations = append(s.Organizations, organization.Domain)
			}
			slices.Sort(s.Organizations)
			s.Organizations = slices.Compact(s.Organizations)
		}
	case errors.Is(err, personlocal.ErrNoSelection):
		s.lines = append(s.lines, "Nobody is signed in on this computer.")
	default:
		return statusAnywhere{}, err
	}
	switch {
	case s.OrganizationsUnread != "":
		known := "none on this computer"
		if len(s.Organizations) > 0 {
			known = strings.Join(s.Organizations, ", ")
		}
		s.lines = append(s.lines, "Organizations: "+known+". Those you have at aweb could not be read: "+strings.SplitN(s.OrganizationsUnread, "\n", 2)[0])
	case len(s.Organizations) == 0:
		s.lines = append(s.lines, "Organizations: none yet.")
	default:
		s.lines = append(s.lines, "Organizations: "+strings.Join(s.Organizations, ", ")+".")
	}
	for _, o := range s.undirected {
		s.lines = append(s.lines, "If "+o.Domain+" has no directory on this computer yet, run: "+foundercli.DirectoryCommand(o))
	}

	if s.Machine, err = thisMachine(cmd.Context()); err != nil {
		return statusAnywhere{}, err
	}
	switch s.Machine.State {
	case "not_added":
		s.lines = append(s.lines, "This machine is not added yet.")
	case "unfinished":
		s.lines = append(s.lines, "Adding this machine stopped before it finished.")
	case "added":
		s.lines = append(s.lines, "This machine is added, for "+selected.Name()+".")
	case "removed":
		s.lines = append(s.lines, "This computer was removed from your account.")
	case "ended":
		s.lines = append(s.lines, "This computer's ID no longer stands.")
	case "unknown":
		s.lines = append(s.lines, "This computer has a saved setup for "+selected.Name()+". We couldn't check whether it's still on your account. Try aweb status again in a moment.")
	default:
		if name := signInName(s.Machine.AddedBy); name != "" {
			s.lines = append(s.lines, "This machine was added by "+name+".")
		} else {
			s.lines = append(s.lines, "This machine was added by another person, who is not signed in on this computer.")
		}
	}

	s.WakeService = wakeServiceState(cmd)
	unreached := ""
	if s.Machine.State == "added" {
		unreached = ", so mail does not reach your agents"
	}
	switch s.WakeService.State {
	case "running":
		s.lines = append(s.lines, "The wake service is running.")
	case "not_running":
		s.lines = append(s.lines, "The wake service is installed and not running"+unreached+".")
	case "not_installed":
		s.lines = append(s.lines, "The wake service is not installed"+unreached+".")
	default:
		s.lines = append(s.lines, "The wake service could not be read: "+s.WakeService.Reason+".")
	}

	s.step, s.Next = nextStep(s)
	return s, nil
}

// nextStep is the one command a person runs next, and what it does.
func nextStep(s statusAnywhere) (string, string) {
	const inOrg = " run this in your organization's directory"
	switch {
	case s.Person == nil:
		return "To sign in with your email (EMAIL), run", "aweb auth login EMAIL"
	case s.Person.Damaged:
		return "Restore " + s.kept + " from a backup. To see the other sign-ins on this computer, run", "aweb auth list"
	case s.Person.SignedOut:
		return "To sign in again as " + s.Person.Name + ", run", s.login
	case len(s.Organizations) == 0 && s.OrganizationsUnread != "":
		return "To read your organizations again, run", "aweb status"
	case len(s.Organizations) == 0:
		return "To make your organization, run", "aweb org create NAME"
	case s.Machine.State == "other_person":
		if adder, ok := signInFor(s.Machine.AddedBy); ok {
			return "To carry on as " + adder.Name() + ", run", adder.SelectCommand()
		}
		return "To remove it, so that you can add it, run", "aweb machine remove"
	case s.Machine.State == "removed", s.Machine.State == "ended":
		return "To add it again," + inOrg, "aweb machine add"
	case s.Machine.State == "unknown":
		return "To check again, run", "aweb status"
	case s.Machine.State != "added" && len(s.undirected) > 0:
		return foundercli.DirectoryStep(s.undirected[0]), foundercli.DirectoryCommand(s.undirected[0])
	case s.Machine.State != "added":
		return "To let your agents run on this computer," + inOrg, "aweb machine add"
	case s.WakeService.State != "running":
		return "To start it, run", "aweb wake service install"
	}
	return "To start an agent," + inOrg, foundercli.FirstAgentCommand()
}

// sessionEnded reports whether the service answered that this sign-in is
// over: only a new one goes on.
func sessionEnded(err error) bool {
	var refused *founderauth.Error
	return errors.As(err, &refused) && slices.Contains([]string{"session_gone", "expired", "consumed"}, refused.Code)
}

// thisMachine reads this machine's identity from its home: its installed
// chain's leaf, and that leaf's parent, the person who added it; and, where
// that is the person signed in, from the registry, whether they removed it.
func thisMachine(ctx context.Context) (statusMachine, error) {
	root, err := machineHomePath()
	if err != nil {
		return statusMachine{}, err
	}
	if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
		return statusMachine{State: "not_added"}, nil
	}
	chain, err := standinghome.LoadInstalledChain(root)
	if err != nil {
		return statusMachine{}, err
	}
	if chain == nil {
		if _, err := os.Lstat(filepath.Join(root, "identity.yaml")); err == nil {
			return statusMachine{State: "unfinished"}, nil
		}
		return statusMachine{State: "not_added"}, nil
	}
	checked, err := awid.IDChainFromBundle(chain)
	if err != nil {
		return statusMachine{}, fmt.Errorf("this machine's installed chain cannot be read: %w", err)
	}
	leaf := checked.Leaf()
	machine := statusMachine{State: "other_person", ID: leaf.ID(), AddedBy: leaf.Parent().ID()}
	if selected, err := personlocal.Selected(); err == nil && selected.ID == machine.AddedBy {
		machine.State = "added"
		if ctx == nil {
			ctx = context.Background()
		}
		ctx, cancel := context.WithTimeout(ctx, removedMachineRead)
		defer cancel()
		switch owner, err := installedMachineOwner(ctx, agentMachineResolver); {
		case err != nil:
			machine.State = "unknown"
		case owner.reason == awid.IDRefusalRevoked:
			machine.State = "removed"
		case owner.ended:
			machine.State = "ended"
		}
	}
	return machine, nil
}

// wakeServiceState is the wake service as aweb wake service status reads it.
func wakeServiceState(cmd *cobra.Command) statusService {
	service, err := bareWakeService()
	if err != nil {
		return statusService{State: "unknown", Reason: err.Error()}
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	status, err := service.Status(ctx)
	switch {
	case err != nil:
		return statusService{State: "unknown", Reason: err.Error()}
	case !status.Installed:
		return statusService{State: "not_installed"}
	case status.PID == 0:
		return statusService{State: "not_running"}
	}
	return statusService{State: "running"}
}
