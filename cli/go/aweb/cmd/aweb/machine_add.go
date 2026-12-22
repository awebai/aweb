package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wakeservice"
	"github.com/spf13/cobra"
)

// machineAddOutput is a machine's own id, the person it answers to, and what
// starting its wake service did.
type machineAddOutput struct {
	Status  string `json:"status"`
	ID      string `json:"did_aw"`
	HumanID string `json:"human_id"`

	WakeService wakeServiceOutput `json:"wake_service"`
}

// machineInvitationExpiry is how long the machine's invitation stays open:
// the one command that makes it also uses it.
const machineInvitationExpiry = time.Hour

// newMachineCommand is `aweb machine add`: the person signed in on this
// machine adds it (product spec section 10).
func newMachineCommand() *cobra.Command {
	machine := &cobra.Command{Use: "machine", Short: "The machine your agents run on"}
	machine.AddCommand(&cobra.Command{
		Use:   "add",
		Short: "Add this machine: you sign for it once, and the agents it runs are yours",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
				return usage("machine add takes no --identity-home: a machine has one identity")
			}
			selection, err := personlocal.Selected()
			if err != nil {
				return err
			}
			person := &personSelection{ID: selection.ID, Domain: selection.Domain, Address: selection.Address, Confirm: awid.TerminalConfirmPrompt(), Show: cmd.ErrOrStderr()}
			personAt(person)
			return runMachineAdd(cmd, person, selection.Registry, &awid.NetTXTResolver{}, hostWakeService)
		},
	})
	return machine
}

// runMachineAdd adds this machine, then installs and starts the wake service
// given names. It says the machine is added only with the service running,
// and what to do next (the first-run analysis, T4a and J19). A machine whose
// service cannot run, or fails to start, stays added: the command says so
// first, then why and what to run, and exits 1; the next add tries the
// service again.
func runMachineAdd(cmd *cobra.Command, person *personSelection, registry string, resolver awid.TXTResolver, service func() (wakeservice.Service, error)) error {
	out, err := executeMachineAdd(cmd.Context(), person, registry, resolver)
	if err != nil {
		return err
	}
	added := "This machine is added"
	if out.Status == "already_added" {
		added = "This machine is already added"
	}
	started, err := startWakeService(cmd.Context(), service)
	if err != nil {
		return serviceNotRunning(added, err)
	}
	out.WakeService = started
	return printOutput(cmd, out, func(any) string {
		text := added + ": the agents it runs answer to you. aweb runs in the background on it, so mail reaches your agents.\n"
		for _, warning := range started.Warnings {
			text += "Warning: " + warning + "\n"
		}
		return text + "Next, in your organization's directory, start an agent:\n\n  aweb spawn aweb-agent\n"
	})
}

// serviceNotRunning is machine add's answer when the machine is added and
// its wake service does not run: "Done, but", the cause, and the command to
// run once it is fixed, unless the cause gives its own; exit 1, as a step
// that ran and failed (the first-run analysis, T4a and P5). --json keeps
// the cause's code.
func serviceNotRunning(added string, err error) error {
	code, cause := "wake_service_failed", err.Error()
	var not *refusal
	if errors.As(err, &not) {
		code, cause = not.code, not.message
	}
	// What the refusal shows is that the background service could not be
	// set up; whether mail reaches the agents another way (an aweb run by
	// hand) it does not know (aweb-expert-reviewer's return of PR 562, 3).
	text := added + ", but aweb could not set up its background service on it.\n" + cause
	if !strings.Contains(cause, "\n  aweb ") {
		text += "\nWhen that is fixed, run:\n\n  aweb wake service install"
	}
	return &refusal{code: code, message: text, exit: 1}
}

// machineAtAnotherRegistry refuses a machine whose ID is registered at
// another registry than the person in use (the first-run analysis, J17). A
// sign-in alone does not change who is in use, so the way on is to switch:
// to the saved sign-in whose ID is at the machine's registry, by its exact
// select command, or else to sign in with one, then add the machine
// (aweb-expert-reviewer's return of PR 562, item 2). The registry says
// where the machine is registered, not who should own it, so with several
// such sign-ins each is offered and the person chooses (the second return).
func machineAtAnotherRegistry(machineRegistry, personRegistry string) error {
	text := fmt.Sprintf("This machine's ID is registered at %s, and the ID of the person in use here at %s, so it cannot be added for them.", machineRegistry, personRegistry)
	var there []personlocal.Selection
	if saved, err := founderauth.SignIns(); err == nil {
		for _, s := range saved {
			if awid.SameRegistryOrigin(s.Registry, machineRegistry) {
				there = append(there, s)
			}
		}
	}
	switch len(there) {
	case 0:
	case 1:
		return refuse("machine_registry", "%s It can be added for %s, whose ID is registered there. To switch to them and add it, run:\n\n  %s\n  aweb machine add", text, there[0].Name(), there[0].SelectCommand())
	default:
		names, commands := make([]string, len(there)), make([]string, len(there))
		for i, s := range there {
			names[i], commands[i] = s.Name(), "  "+s.SelectCommand()
		}
		return refuse("machine_registry", "%s It can be added for any of these, whose IDs are registered there: %s. Choose who should own it, and switch to them with their line:\n\n%s\n\nThen add it:\n\n  aweb machine add", text, strings.Join(names, ", "), strings.Join(commands, "\n"))
	}
	return refuse("machine_registry", "%s To add it, sign in with the email address whose ID is registered there, in place of EMAIL, switch to it, and add the machine:\n\n  %s\n  %s\n  aweb machine add", text,
		personlocal.AuthCommand("login", "", "--registry", machineRegistry), personlocal.AuthCommand("select", "", "--registry", machineRegistry))
}

// machineHomePath is the one home of this machine's identity, for this user.
func machineHomePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if home, err = filepath.EvalSymlinks(home); err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "aw", "machine"), nil
}

// executeMachineAdd gives this machine its identity, registered at registry,
// and the person's signature for it: the machine's own `id create
// --no-address`, the person's `id child invite`, the machine's `id parent
// request`, the person's receive and approve, and the machine's import. The
// person confirms once, at their terminal, and an add stopped after that goes
// on with what they signed. A machine already theirs answers so, and one that
// answers to somebody else is refused.
func executeMachineAdd(ctx context.Context, person *personSelection, registry string, resolver awid.TXTResolver) (machineAddOutput, error) {
	root, err := machineHomePath()
	if err != nil {
		return machineAddOutput{}, err
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); err == nil {
		return addedMachine(ctx, root, person.ID, resolver)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return machineAddOutput{}, err
	}
	// Before anything is made: the person signs for the machine in person.
	if err := person.Terminal(); err != nil {
		return machineAddOutput{}, err
	}
	machineID, machineKey, err := machineIdentity(ctx, root, registry, resolver)
	if err != nil {
		return machineAddOutput{}, err
	}
	machine, err := standinghome.Resolve(root, &root)
	if err != nil {
		return machineAddOutput{}, err
	}
	issuer := issuerSelection{Person: person}
	requestID, err := issuedRequest(ctx, machine, issuer, person.Domain, resolver)
	if err != nil {
		return machineAddOutput{}, err
	}
	if requestID == "" {
		if requestID, err = machineRequest(ctx, machine, machineID, machineKey, issuer, resolver); err != nil {
			return machineAddOutput{}, err
		}
	}
	// The request was made here, by this command, so there is nothing for the
	// person to compare its fingerprint with, or to read: they are asked only
	// whether the machine is theirs.
	confirm := *person
	confirm.Show = io.Discard
	name := person.Address
	if name == "" {
		name = "you"
	}
	confirm.Confirm = func(string) (bool, error) {
		return person.Confirm(fmt.Sprintf("Add this machine, so the agents on it act for %s? aweb will also run in the background so mail reaches them, and Claude Code will trust their folders. [y/N] ", name))
	}
	response, read, err := approveIDChild(ctx, issuerSelection{Person: &confirm}, requestID, resolver, nil)
	if err != nil {
		return machineAddOutput{}, err
	}
	if _, err := executeIDParentImport(ctx, machine, response, idParentImportInput{Domain: person.Domain, Resolver: resolver, Issuer: read}); err != nil {
		return machineAddOutput{}, err
	}
	return machineAddOutput{Status: "added", ID: machineID, HumanID: person.ID}, nil
}

// machineRequest is the request the machine makes of the person, and the
// person has received.
func machineRequest(ctx context.Context, machine standinghome.Home, machineID, machineKey string, issuer issuerSelection, resolver awid.TXTResolver) (string, error) {
	person := issuer.Person
	invitation, err := executeIDChildInvite(ctx, issuer, idChildInviteRequest{Kind: "agent", Recipient: machineID, SubjectID: machineID, SubjectKey: machineKey, Expires: machineInvitationExpiry, Resolver: resolver})
	if err != nil {
		return "", err
	}
	requested, request, err := executeIDParentRequest(machine, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: person.ID, Domain: person.Domain})
	if err != nil {
		return "", err
	}
	if _, err := executeIDChildReceive(ctx, issuer, request, resolver); err != nil {
		return "", err
	}
	return requested.RequestID, nil
}

// issuedRequest is the machine's outstanding request that the person has
// already signed, from an add stopped before its chain was installed, or
// empty: approving it again answers the same certificate and asks nothing.
func issuedRequest(ctx context.Context, machine standinghome.Home, issuer issuerSelection, domain string, resolver awid.TXTResolver) (string, error) {
	r, err := selectRequester(machine, domain, resolver)
	if err != nil {
		return "", err
	}
	defer r.close()
	made, err := r.requests().Requests()
	if err != nil {
		return "", err
	}
	for _, request := range made {
		if request.State != awconfig.IDRequestOutstanding {
			continue
		}
		selected, err := selectChildIssuer(ctx, issuer, resolver)
		if err != nil {
			return "", err
		}
		received, err := awid.FindIDInvitationForRequest(selected.invitations, request.RequestID)
		selected.close()
		if err != nil {
			return "", err
		}
		if received != nil && received.Request.State == awid.IDRequestIssued {
			return request.RequestID, nil
		}
	}
	return "", nil
}

// machineIdentity is the registered identity in root, and its key, created
// when root holds none; an add stopped before its certificate goes on with it.
func machineIdentity(ctx context.Context, root, registry string, resolver awid.TXTResolver) (id, key string, err error) {
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err == nil {
		if !awid.SameRegistryOrigin(registry, identity.RegistryURL) {
			return "", "", machineAtAnotherRegistry(identity.RegistryURL, registry)
		}
		return identity.StableID, identity.DID, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", "", err
	}
	if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
		return "", "", err
	}
	home, err := standinghome.Resolve(filepath.Dir(root), &root)
	if err != nil {
		return "", "", err
	}
	create, err := newUnaddressedCreate(resolver, registry)
	if err != nil {
		return "", "", err
	}
	created, err := executeUnaddressedCreate(ctx, home, create)
	if err != nil {
		return "", "", err
	}
	return created["did_aw"].(string), created["did_key"].(string), nil
}

// addedMachine is the machine in root when its nearest person is personID.
func addedMachine(ctx context.Context, root, personID string, resolver awid.TXTResolver) (machineAddOutput, error) {
	home, err := standinghome.Resolve(root, &root)
	if err != nil {
		return machineAddOutput{}, err
	}
	who, err := executeWho(ctx, home, "", resolver)
	if err != nil {
		return machineAddOutput{}, err
	}
	if who.Outcome != string(awid.IDChainOutcomeNearestHuman) || who.HumanID == nil {
		return machineAddOutput{}, refuse("machine_unverified", "this machine's id could not be verified now: %s", who.Reason)
	}
	if *who.HumanID != personID {
		return machineAddOutput{}, machineNotYours(*who.HumanID, personID)
	}
	return machineAddOutput{Status: "already_added", ID: who.ID, HumanID: *who.HumanID}, nil
}

// machineNotYours refuses a machine whose person is adderID to personID. It
// names both by the email a person knows them by, when a sign-in on this
// computer holds the ID (founderauth.SignIns, or the selected person), and
// gives the exact command that switches to the person who added it. The
// IDs follow as a trailing detail (aweb-adyx.11.20).
func machineNotYours(adderID, personID string) *refusal {
	detail := fmt.Sprintf("Detail: added by %s; you are %s", adderID, personID)
	you := "you"
	if name := signInName(personID); name != "" {
		you = name
	}
	if adder, ok := signInFor(adderID); ok {
		return refuse("machine_not_yours", "This machine was added by %s, not by the sign-in you are using now (%s).\nTo carry on as %s, run:\n\n  %s\n\n%s",
			adder.Name(), you, adder.Name(), adder.SelectCommand(), detail)
	}
	return refuse("machine_not_yours", "This machine was added by another person, who is not signed in on this computer, so it cannot be added as %s.\nThis machine cannot be handed over from here yet.\n%s", you, detail)
}

// signInFor is the sign-in on this computer whose person is id: the selected
// person, or one of the email sign-ins kept here.
func signInFor(id string) (personlocal.Selection, bool) {
	if selected, err := personlocal.Selected(); err == nil && selected.ID == id {
		return selected, true
	}
	signIns, err := founderauth.SignIns()
	if err != nil {
		return personlocal.Selection{}, false
	}
	for _, s := range signIns {
		if s.ID == id {
			return s, true
		}
	}
	return personlocal.Selection{}, false
}

func signInName(id string) string {
	if s, ok := signInFor(id); ok {
		return s.Name()
	}
	return ""
}
