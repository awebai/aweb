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

// machineAddOutput is a machine's own id, the person it answers to, what
// starting its wake service did, and what it did to the timer that runs the
// organisation's automations.
type machineAddOutput struct {
	Status  string `json:"status"`
	ID      string `json:"did_aw"`
	HumanID string `json:"human_id"`

	WakeService wakeServiceOutput `json:"wake_service"`
	Tick        machineTickOutput `json:"tick"`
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
			resolver := &awid.NetTXTResolver{}
			// A person whose key the service holds approves this machine in
			// the browser, and the service signs (aweb-aeie); one whose key is
			// here signs for it here.
			if held, err := founderauth.OpenHeld(selection, resolver); err == nil {
				held.Close()
				return runMachineAddWith(cmd, func(ctx context.Context) (machineAddOutput, error) {
					return executeHeldMachineAdd(ctx, selection, resolver, cmd.ErrOrStderr(), heldMachinePoll)
				}, hostWakeService, hostMachineTick)
			} else if !founderauth.IsNotHeld(err) {
				return err
			}
			person := &personSelection{ID: selection.ID, Domain: selection.Domain, Address: selection.Address, Confirm: awid.TerminalConfirmPrompt(), Show: cmd.ErrOrStderr()}
			personAt(person)
			return runMachineAdd(cmd, person, selection.Registry, resolver, hostWakeService, hostMachineTick)
		},
	})
	machine.AddCommand(newMachineRemoveCommand())
	machine.AddCommand(newMachineReparentCommand())
	return machine
}

// runMachineAdd adds this machine, then installs and starts the wake service
// given names, then tick: the timer that runs the automations of the
// organisation whose directory the add runs in. A machine that cannot have the
// service is added with a warning, and installs no timer either. One whose
// service or timer fails says both, and the next add tries again. A machine
// whose framework cannot run (no node on PATH) is added with a warning.
func runMachineAdd(cmd *cobra.Command, person *personSelection, registry string, resolver awid.TXTResolver, service func() (wakeservice.Service, error), tick func(context.Context) (machineTickOutput, error)) error {
	return runMachineAddWith(cmd, func(ctx context.Context) (machineAddOutput, error) {
		return executeMachineAdd(ctx, person, registry, resolver)
	}, service, tick)
}

// runMachineAddWith is runMachineAdd with the add itself given: the person
// signs here, or the service signs for a person whose key it holds.
func runMachineAddWith(cmd *cobra.Command, add func(context.Context) (machineAddOutput, error), service func() (wakeservice.Service, error), tick func(context.Context) (machineTickOutput, error)) error {
	out, err := add(cmd.Context())
	if err != nil {
		return err
	}
	added, yours := "This machine is yours: the agents it runs answer to you.\n", "This machine is yours"
	if out.Status == "already_added" {
		added, yours = "This machine is already yours.\n", "This machine is already yours"
	}
	started, err := startWakeService(cmd.Context(), service)
	var not *refusal
	ticked := machineTickOutput{Reason: "the timer that runs the organisation's automations is not installed either"}
	if errors.As(err, &not) && (not.code == wakeservice.CodeUnsupported || not.code == codeWakeServiceHome) {
		started, err = wakeServiceOutput{Warnings: []string{not.message + "."}}, nil
	} else if err != nil {
		// The machine is added and its service is not running: one refusal
		// says both, and the command fails, so a rerun starts the service.
		return addNotFinished(serviceNotStarted, yours, err)
	} else {
		ticked, err = tick(cmd.Context())
		if frameworkUnavailable(err) {
			ticked, err = machineTickOutput{Warnings: []string{"the organisation's automations cannot run here: " + err.(*refusal).message}}, nil
		}
		if err != nil {
			// The service runs and the timer is not installed: one refusal
			// says so, and a rerun installs the timer.
			return addNotFinished(timerNotInstalled, yours, err)
		}
	}
	out.WakeService, out.Tick = started, ticked
	return printOutput(cmd, out, func(any) string { return added + started.lines() + ticked.lines() })
}

// hostMachineTick installs the timer of this release for the organisation's
// directory the add runs in (installMachineTick).
func hostMachineTick(ctx context.Context) (machineTickOutput, error) {
	framework, err := releaseFramework()
	if err != nil {
		return machineTickOutput{}, refuse(codeFrameworkRefused, "%v", err)
	}
	dir, err := os.Getwd()
	if err != nil {
		return machineTickOutput{}, err
	}
	return installMachineTick(ctx, framework, dir)
}

// The refusals of a machine add whose machine is added and whose wake
// service did not start, or started while the timer of the organisation's
// automations was not installed.
const (
	serviceNotStarted = "%s, but its wake service did not start: %w. Once that is fixed, run aweb machine add again to start it."
	timerNotInstalled = "%s and its wake service runs, but the timer of the organisation's automations was not installed: %w. Once that is fixed, run aweb machine add again to install it."
)

// addNotFinished is the refusal, in format, of a machine add whose machine is
// added, as yours says, and which did not finish, for cause. A refused cause
// keeps its code and exit.
func addNotFinished(format, yours string, cause error) error {
	err := fmt.Errorf(format, yours, wrapped{cause})
	var refused *refusal
	if errors.As(cause, &refused) {
		again := *refused
		again.message = err.Error()
		return &again
	}
	return err
}

// wrapped prints its error without a final full stop and keeps it for
// errors.Is.
type wrapped struct{ err error }

func (w wrapped) Error() string { return strings.TrimSuffix(w.err.Error(), ".") }
func (w wrapped) Unwrap() error { return w.err }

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
		name = "your id " + person.ID
	}
	confirm.Confirm = func(string) (bool, error) {
		return person.Confirm(fmt.Sprintf("Add this machine to %s? The agents it runs will be yours, and Claude will trust their folders. [y/N] ", name))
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
			return "", "", refuse("machine_registry", "this machine's id is at the registry %s, not yours, %s", identity.RegistryURL, registry)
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
// gives the exact command that switches to the person who added it, and the
// one that removes the machine so that the person signed in can add it
// (aweb-aehn). The IDs follow as a trailing detail (aweb-adyx.11.20).
func machineNotYours(adderID, personID string) *refusal {
	detail := fmt.Sprintf("Detail: added by %s; you are %s", adderID, personID)
	you, asYou := "you", "yourself"
	if name := signInName(personID); name != "" {
		you, asYou = name, "as "+name
	}
	if adder, ok := signInFor(adderID); ok {
		return refuse("machine_not_yours", "This machine was added by %s, not by the sign-in you are using now (%s).\nTo carry on as %s, run:\n\n  %s\n\nTo use it %s instead, remove it first: every agent started on it stops working, %s's included.\n\n  aweb machine remove\n\n%s",
			adder.Name(), you, adder.Name(), adder.SelectCommand(), asYou, adder.Name(), detail)
	}
	return refuse("machine_not_yours", "This machine was added by another person, who is not signed in on this machine, so it cannot be added as %s.\n%s\n%s", you, moveOrRemove, detail)
}

// moveOrRemove is how a person chooses, for a machine another ID added:
// the same person with a new ID moves it, another person removes it
// (aweb-aegm.25.2).
const moveOrRemove = "If that was you, under an ID you have replaced, move it to you:\n\n  aweb machine re-parent\n\nIf it was another person, remove it:\n\n  aweb machine remove\n"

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
