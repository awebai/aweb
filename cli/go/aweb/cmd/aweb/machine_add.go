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
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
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

	// ReportAgents is this machine's own choice (docs/agent-state.md).
	ReportAgents bool `json:"report_agents"`

	machineActServiceOutput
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
	var enrolment bool
	add := &cobra.Command{
		Use:   "add",
		Short: "Add this machine: you sign for it once, and the agents it runs are yours",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
				return usage("machine add takes no --identity-home: a machine has one identity")
			}
			resolver := &awid.NetTXTResolver{}
			// A machine the service rents to a person is added at its first
			// boot, with nobody signed in on it (aweb-aein.4).
			if enrolment {
				in := cmd.InOrStdin()
				if readerIsTerminal(in) {
					return usage("--enrolment-stdin is for a rented machine's first boot: it reads the machine's enrolment from standard input, which is a terminal here. To add a machine of your own, run aweb machine add.")
				}
				reports, _ := cmd.Flags().GetBool("report-agents")
				return runMachineAddWith(cmd, func(ctx context.Context) (machineAddOutput, error) {
					return executeEnrolledMachineAdd(ctx, in, resolver, reports, heldMachinePoll, machineEnrolmentLife)
				}, hostWakeService, hostMachineTick)
			}
			selection, err := personlocal.Selected()
			if err != nil {
				return err
			}
			// A person whose key the service holds approves this machine in
			// the browser, and the service signs (aweb-aeie); one whose key is
			// here signs for it here.
			if held, err := founderauth.OpenHeld(selection, resolver); err == nil {
				held.Close()
				return runMachineAddWith(cmd, func(ctx context.Context) (machineAddOutput, error) {
					out, err := executeHeldMachineAdd(ctx, selection, resolver, cmd.ErrOrStderr(), heldMachinePoll)
					if err != nil {
						return out, err
					}
					// The service that signed for the person is the one this
					// machine takes their requests from (aweb-aein.5).
					root, err := machineHomePath()
					if err != nil {
						return out, err
					}
					dir, err := os.Getwd()
					if err != nil {
						return out, err
					}
					out.machineActServiceOutput = recordSignInActService(root, selection.Origin, dir)
					return out, nil
				}, hostWakeService, hostMachineTick)
			} else if !founderauth.IsNotHeld(err) {
				return err
			}
			person := &personSelection{ID: selection.ID, Domain: selection.Domain, Address: selection.Address, Confirm: awid.TerminalConfirmPrompt(), Show: cmd.ErrOrStderr()}
			personAt(person)
			return runMachineAdd(cmd, person, selection.Registry, resolver, hostWakeService, hostMachineTick)
		},
	}
	add.Flags().Bool("report-agents", false, "Let your team see whether the agents on this computer work, are idle or stopped, and when they ran, where no organization's file says so")
	add.Flags().BoolVar(&enrolment, "enrolment-stdin", false, "At a rented machine's first boot: read its enrolment from standard input, and add it with nobody at its terminal")
	machine.AddCommand(add)
	machine.AddCommand(newMachineActServiceCommand())
	machine.AddCommand(newMachineReportAgentsCommand(confirmReports))
	machine.AddCommand(newMachineRemoveCommand())
	machine.AddCommand(newMachineReparentCommand())
	return machine
}

// runMachineAdd adds this machine, then installs and starts the wake service
// given names, then tick: the timer that runs the automations of the
// organisation whose directory the add runs in. It says the machine is added
// only with the service running, and what to do next (the first-run
// analysis, T4a and J19). A machine whose service cannot run, or fails to
// start, stays added: the command says so first, then why and what to run,
// and exits 1; the next add tries the service again, and installs the timer
// once the service runs. One whose timer is not installed says so, and the
// next add tries again. A machine whose framework cannot run (no node on
// PATH) is added with a warning.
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
	if err := choiceOfAdd(cmd, out.Status == "added"); err != nil {
		return err
	}
	if out.ReportAgents, err = machineReportsAgents(); err != nil {
		return err
	}
	added := "This machine is added"
	if out.Status == "already_added" {
		added = "This machine is already added"
	}
	started, err := startWakeService(cmd.Context(), service)
	if err != nil {
		return serviceNotRunning(added, out.ID, err)
	}
	ticked, err := tick(cmd.Context())
	unavailable := ""
	if frameworkUnavailable(err) {
		unavailable = err.(*refusal).message
		ticked, err = machineTickOutput{Warnings: []string{"no agent and no automation of the organization can start here yet: " + unavailable}}, nil
	}
	if err != nil {
		// The service runs and the timer is not installed: one refusal
		// says so, and a rerun installs the timer.
		return addNotFinished(timerNotInstalled+machineIDDetail(out.ID), added, err)
	}
	out.WakeService, out.Tick = started, ticked
	return printOutput(cmd, out, func(any) string {
		text := added + ": the agents it runs answer to you. aweb runs in the background on it, so mail reaches your agents.\n"
		for _, warning := range started.Warnings {
			text += "Warning: " + warning + "\n"
		}
		text += reportAgentsText(out.ReportAgents) + out.machineActServiceOutput.lines() + ticked.lines()
		if unavailable != "" {
			// A start needs the same framework, so it is not the next step.
			return text + "When that is fixed, " + finishAdd + machineIDDetail(out.ID) + "\n"
		}
		return text + "Next, in your organization's directory, start an agent:\n\n" + strings.TrimSuffix(foundercli.FirstAgent(), "\n") + machineIDDetail(out.ID) + "\n"
	})
}

// hostMachineTick installs the timer of this release for the organisation's
// directory the add runs in (installMachineTick).
func hostMachineTick(ctx context.Context) (machineTickOutput, error) {
	framework, err := releaseFramework()
	var refused *frameworkbundle.Refusal
	if errors.As(err, &refused) && refused.Step == frameworkbundle.StepInterpreter {
		return machineTickOutput{}, refuse(codeFrameworkRefused, "they need %s, and the terminal this ran in finds none that it can use", frameworkbundle.SupportedNodeWords)
	}
	if err != nil {
		return machineTickOutput{}, refuse(codeFrameworkRefused, "%v", err)
	}
	dir, err := os.Getwd()
	if err != nil {
		return machineTickOutput{}, err
	}
	return installMachineTick(ctx, framework, dir)
}

// timerNotInstalled is the refusal of a machine add whose machine is added
// and whose wake service runs, while the timer of the organisation's
// automations was not installed.
const timerNotInstalled = "%s and aweb runs in the background on it, but the timer that runs the organization's automations was not installed: %w. Once that is fixed, run aweb machine add again to install it."

// addNotFinished is the refusal, in format, of a machine add whose machine is
// added, as added says, and which did not finish, for cause. A refused cause
// keeps its code and exit.
func addNotFinished(format, added string, cause error) error {
	err := fmt.Errorf(format, added, wrapped{cause})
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

// serviceNotRunning is machine add's answer when the machine is added and
// its wake service does not run: "Done, but", the cause, and the command to
// run once it is fixed, unless the cause gives its own; exit 1, as a step
// that ran and failed (the first-run analysis, T4a and P5). --json keeps
// the cause's code.
//
// The command that finishes the add is the add itself, in the
// organization's directory: it starts the service and then installs the
// timer of the organization's automations, which aweb wake service install
// does not (aweb-expert-reviewer's return of PR 562, round 3). A cause whose
// own step is that install gets this one in its place; one that says to run
// aweb by hand, with no service manager, keeps its step.
func serviceNotRunning(added, id string, err error) error {
	code, cause := "wake_service_failed", err.Error()
	var not *refusal
	if errors.As(err, &not) {
		code, cause = not.code, not.message
	}
	// What the refusal shows is that the background service could not be
	// set up; whether mail reaches the agents another way (an aweb run by
	// hand) it does not know (aweb-expert-reviewer's return of PR 562, 3).
	text := added + ", but aweb could not set up its background service on it.\n"
	switch {
	case strings.HasSuffix(cause, wakeservice.RerunInstall):
		text += strings.TrimSuffix(cause, wakeservice.RerunInstall) + finishAdd
	case strings.Contains(cause, "\n  aweb "):
		text += cause
	default:
		text += cause + "\nWhen that is fixed, " + finishAdd
	}
	return &refusal{code: code, message: text + machineIDDetail(id), exit: 1}
}

// machineIDDetail is the last line of every answer of an add that added the
// machine: aweb id revoke needs the ID when the machine is lost, and nothing
// shows it from another computer.
func machineIDDetail(id string) string {
	return "\n\nDetail: this machine's ID is " + id
}

// finishAdd is the step that finishes a machine add whose service did not
// run.
const finishAdd = "run this in your organization's directory to finish adding the machine:\n\n  aweb machine add"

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
		out, err := addedMachine(ctx, root, person.ID, resolver)
		if err == nil {
			return out, nil
		}
		adding := personlocal.Selection{ID: person.ID, Domain: person.Domain, Registry: registry}
		again := addAgain{Person: adding, Standing: func(ctx context.Context) error { _, err := openOwnerStanding(ctx, adding, resolver); return err }, At: machineRemover{Terminal: person.Terminal, Confirm: person.Confirm},
			Allows: fmt.Sprintf("Agents on it act for %s. aweb also runs in the background so mail reaches them, and Claude Code will trust their folders.", personAddress(person))}
		if out, added, err := addStandingAgain(ctx, root, again, resolver, err); err != nil || added {
			return out, err
		}
		// That yes was to the add too: it is not asked again.
		confirmed := *person
		confirmed.Confirm = func(string) (bool, error) { return true, nil }
		person = &confirmed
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
	name := personAddress(person)
	question := fmt.Sprintf("Add this machine, so the agents on it act for %s? aweb will also run in the background so mail reaches them, and Claude Code will trust their folders. [y/N] ", name)
	declined, asked := false, *person
	asked.Confirm = func(question string) (bool, error) {
		yes, err := person.Confirm(question)
		declined = err == nil && !yes
		return yes, err
	}
	if err := personSignsFor(ctx, machine, machineID, machineKey, &asked, question, resolver); err != nil {
		if declined {
			err = machineNotAdded(err)
		}
		return machineAddOutput{}, err
	}
	return machineAddOutput{Status: "added", ID: machineID, HumanID: person.ID}, nil
}

// personAddress is how an add names the person to themselves.
func personAddress(person *personSelection) string {
	if person.Address == "" {
		return "you"
	}
	return person.Address
}

// personSignsFor gives the registered identity id in home, on this machine,
// the person's signature for it: the person's `id child invite`, the home's
// `id parent request`, the person's receive and approve, and the home's
// import. The person is asked question once, at their terminal; one stopped
// after that goes on with what they signed.
func personSignsFor(ctx context.Context, home standinghome.Home, id, key string, person *personSelection, question string, resolver awid.TXTResolver) error {
	issuer := issuerSelection{Person: person}
	requestID, err := issuedRequest(ctx, home, issuer, person.Domain, resolver)
	if err != nil {
		return err
	}
	if requestID == "" {
		if requestID, err = machineRequest(ctx, home, id, key, issuer, resolver); err != nil {
			return err
		}
	}
	// The request was made here, by this command, so there is nothing for the
	// person to compare its fingerprint with, or to read: they are asked only
	// the question.
	confirm := *person
	confirm.Show = io.Discard
	confirm.Confirm = func(string) (bool, error) { return person.Confirm(question) }
	response, read, err := approveIDChild(ctx, issuerSelection{Person: &confirm}, requestID, resolver, nil)
	if err != nil {
		return err
	}
	_, err = executeIDParentImport(ctx, home, response, idParentImportInput{Domain: person.Domain, Resolver: resolver, Issuer: read})
	return err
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
	out, err := verifiedMachine(ctx, root, resolver)
	if err != nil {
		return machineAddOutput{}, err
	}
	if out.HumanID != personID {
		return machineAddOutput{}, machineNotYours(out.HumanID, personID)
	}
	return out, nil
}

// verifiedMachine is the added machine in root and the person it answers to,
// read back now: its installed chain verified at its registry.
func verifiedMachine(ctx context.Context, root string, resolver awid.TXTResolver) (machineAddOutput, error) {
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
		return refuse("machine_not_yours", "This machine was added by %s, not by the sign-in you are using now (%s).\nTo carry on as %s, run:\n\n  %s\n\nTo use it %s instead, remove it first: the agents started on it, %s's included, cannot be started again.\n\n  aweb machine remove\n\n%s",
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
