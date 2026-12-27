package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// machineRemover is whoever is at this machine: removing it needs no sign-in,
// only the machine's own key, which is on this computer (aweb-adyx.11.20,
// Fable 657ab676).
type machineRemover struct {
	Terminal func() error
	Confirm  awid.ConfirmPrompt
}

type machineRemoveOutput struct {
	Status  string `json:"status"`
	ID      string `json:"did_aw,omitempty"`
	HumanID string `json:"human_id,omitempty"`
	// Stopped is the agents remove stopped in the organisation's directory
	// it ran in; NotStopped each one it could not stop there, with why.
	Stopped    []string `json:"stopped,omitempty"`
	NotStopped []string `json:"not_stopped,omitempty"`
}

func newMachineRemoveCommand() *cobra.Command {
	var human, humanDomain string
	var also []string
	cmd := &cobra.Command{
		Use:   "remove [did:aw | name]",
		Short: "Remove this machine, or a lost one of yours by its ID or name",
		Long: "Remove this machine, so that it can be added again. Its ID is revoked,\n" +
			"and the agents started on it cannot be started again. Those running in this\n" +
			"directory are stopped.\n\n" +
			"The agents stay members of their teams. Remove each of them as well: run\n" +
			"`aweb retire NAME` in its organization's directory.\n\n" +
			"For a machine that is lost or stolen, run it on another machine where you\n" +
			"are signed in, with the lost one's ID, or its name:\n\n" +
			"  aweb machine remove did:aw:...\n\n" +
			"It takes the agents started there out of their teams, where you may, and\n" +
			"then revokes the machine's ID. It names each agent that it could not remove,\n" +
			"and what to do about it. An agent whose machine aweb does not know is only\n" +
			"named; if it ran there, take it out with --also and its team certificate's ID.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				person, err := selectedOrNamedPerson(cmd, human, humanDomain)
				if err != nil {
					return err
				}
				if err := person.Terminal(); err != nil {
					return err
				}
				held, _, err := heldSignIn(cmd.Context(), person.ID, person.Domain, teamServiceResolver)
				if err != nil {
					return err
				}
				if held != nil {
					held.Close()
					return refuse("held_key_unsupported", "Your service holds your key, so it removes your computers for you: sign in on its site, and remove this one under Computers. Nothing was changed.")
				}
				out, err := executeMachineEnd(cmd.Context(), person, awid.TerminalConfirmPrompt(), args[0], also, &awid.NetTXTResolver{})
				if err != nil && out.Status != "" {
					// What is done already is said, whatever stopped the rest.
					fmt.Fprint(cmd.ErrOrStderr(), out.agentLines()+out.permanentLines())
				}
				if err != nil {
					return err
				}
				if err := printOutput(cmd, out, func(any) string { return out.lines() }); err != nil {
					return err
				}
				if out.Status == removalPartial {
					return &retainedResult{exit: 1}
				}
				return nil
			}
			if len(also) > 0 {
				return usage("--also is for a machine named by its ID or name")
			}
			if personRequested(cmd) {
				return usage("--human is for a machine named by its ID or name: this machine is removed with its own key")
			}
			if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
				return usage("machine remove takes no --identity-home: a machine has one identity")
			}
			out, err := executeMachineRemove(cmd.Context(), removerHere(), &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, func(any) string { return out.lines() })
		},
	}
	cmd.Flags().StringArrayVar(&also, "also", nil, "Team certificate ID of another agent of yours that ran on the lost machine; may be repeated")
	addPersonFlags(cmd, &human, &humanDomain, "Remove a lost machine")
	return cmd
}

func (o machineRemoveOutput) lines() string {
	if o.Status == "not_added" {
		return "This machine is not added, so there is nothing to remove.\n"
	}
	next := "To add it again, run:\n\n  aweb machine add\n"
	if selected, err := personlocal.Selected(); err == nil {
		next = fmt.Sprintf("To add it for %s, run:\n\n  aweb machine add\n", selected.Name())
	}
	text := "This machine is removed.\n"
	if len(o.Stopped) > 0 {
		text += "Stopped here: " + strings.Join(o.Stopped, ", ") + ".\n"
	}
	for _, failed := range o.NotStopped {
		text += "Not stopped: " + failed + ".\n"
	}
	return text + agentsLeft + next
}

// executeMachineRemove removes this machine: the machine revokes its own ID
// at its registry, with its own key (docs/id-certificates.md, "Revocation
// authority": proof from the ID itself), and its home is then cleared, all of
// it, so that the next aweb machine add makes a fresh identity. It says first
// what stops and asks at the terminal; nobody there, a no, or a revocation
// the registry refuses changes nothing. A machine whose add stopped before
// it installed its chain may still have a registered certificate: that one is
// revoked the same way before its key goes (removeUnfinishedMachine).
//
// What else knows the machine: the organization record's machine_ids holds
// names from aweb-org.yaml, never this ID, so nothing there is left behind.
// Neither the service nor the registry keeps a machine table. The agents
// started here lose their authority when their chain is next checked: with
// member standing on, the registry ends the standing of every credential
// whose verified chain holds the revoked machine and appends it to its feed
// (docs/awid-sot.md, member standing), so a server refuses once it applies
// that range; with it off, within the 60-second status bound. Their team
// memberships stay until they are removed
// (docs/design/oats-machine-identity.md section 5).
func executeMachineRemove(ctx context.Context, at machineRemover, resolver awid.TXTResolver) (machineRemoveOutput, error) {
	root, err := machineHomePath()
	if err != nil {
		return machineRemoveOutput{}, err
	}
	if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
		return machineRemoveOutput{Status: "not_added"}, nil
	} else if err != nil {
		return machineRemoveOutput{}, err
	}
	if err := custodyLetsMachineGo(); err != nil {
		return machineRemoveOutput{}, err
	}
	if err := at.Terminal(); err != nil {
		return machineRemoveOutput{}, err
	}
	chain, err := standinghome.LoadInstalledChain(root)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	if chain == nil {
		return removeUnfinishedMachine(ctx, root, at, resolver)
	}
	checked, err := awid.IDChainFromBundle(chain)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	leaf := checked.Leaf()
	confirmed, err := readMachineOwner(root)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		return machineRemoveOutput{}, err
	}
	if identity.StableID != leaf.ID() {
		return machineRemoveOutput{}, refuse("machine_unverified", "this machine's identity does not match its installed chain; nothing was removed")
	}
	out := machineRemoveOutput{Status: "removed", ID: leaf.ID()}
	home, err := standinghome.Resolve(root, &root)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	// A machine that is refused already names its person in its own chain.
	adder := leaf.Parent().ID()
	if who, err := executeWho(ctx, home, "", resolver); err == nil && who.HumanID != nil {
		out.HumanID, adder = *who.HumanID, *who.HumanID
	}
	question := machineRemoveQuestion(adder)
	ok, err := at.Confirm(question)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	if !ok {
		return machineRemoveOutput{}, refuse("machine_remove_declined", "Nothing was removed.")
	}
	key, err := awid.LoadSigningKey(filepath.Join(root, "signing.key"))
	if err != nil {
		return machineRemoveOutput{}, err
	}
	registry, err := registrysel.Client(resolver, identity.RegistryURL)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	head, err := leaf.CertificateID()
	if err != nil {
		return machineRemoveOutput{}, err
	}
	if _, err := registry.RevokeIDCertificateAt(ctx, identity.RegistryURL, leaf.Domain(), leaf.ID(), awid.KeySigner(key), &head, nil); err != nil {
		return machineRemoveOutput{}, fmt.Errorf("the registry did not revoke this machine, so nothing was removed: %w", err)
	}
	if err := clearMachineHome(root, confirmed.standing); err != nil {
		return out, err
	}
	out.Stopped, out.NotStopped = stopAgentsHere(ctx)
	return out, nil
}

// machineRemoveQuestion names the person adder, who added this computer, by
// the sign-in that this computer has of them.
func machineRemoveQuestion(adder string) string {
	asked := "Someone else added this computer. Remove it?"
	if name := signInName(adder); name != "" {
		asked = fmt.Sprintf("Remove this computer, added by %s?", name)
	} else if selected, err := personlocal.Selected(); err != nil || selected.ID == adder {
		asked = "Remove this computer?"
	}
	return asked + " Ordinary agents started on it cannot be started again, and those running in this directory are stopped. They stay members of their teams until you remove each of them. [y/N] "
}

// custodyLetsMachineGo refuses to clear the machine while a change of its
// background service, which holds permanent agents for the machine's owner,
// is recorded and not finished: that one drains through the machine.
func custodyLetsMachineGo() error {
	store, err := wakeStore("", false)
	if err != nil || store == nil {
		return err
	}
	recorded, err := machineCustodyDrainRecorded(store.Dir())
	if err != nil {
		return err
	}
	if recorded {
		return refuse("machine_custody", "This machine's background service holds agents for its owner, so the machine cannot be removed while it runs.\nAs the person who added this machine, run:\n\n  aweb wake service remove\n\nThen remove the machine.")
	}
	return nil
}

// removerHere is whoever is at this terminal; a test gives its own.
var removerHere = func() machineRemover {
	return machineRemover{Terminal: humanAtTerminal, Confirm: awid.TerminalConfirmPrompt()}
}

// clearMachineHome removes the whole machine home, and what is kept beside
// it: a partial clear would let the next add reuse the old identity
// (machineIdentity), its requests or the service it asked. still answers, under
// the lock that every writer of the home takes, whether it is what the person
// said yes to; an error of it clears nothing.
func clearMachineHome(root string, still func() error) error {
	if root == "" || filepath.Base(root) != "machine" {
		return fmt.Errorf("refusing to clear %q as the machine's home", root)
	}
	remove := func() error {
		if err := still(); err != nil {
			return err
		}
		if err := standinghome.RemoveBeside(root); err != nil {
			return err
		}
		return os.RemoveAll(root)
	}
	// One whose add stopped at its beginning has no lock yet, and nobody's
	// effect on it (machineOwner.whileStanding).
	if _, err := os.Lstat(filepath.Join(root, standinghome.MarkerFile)); errors.Is(err, fs.ErrNotExist) {
		return remove()
	}
	return withHomeLock(standinghome.Home{Root: root}, remove)
}

// stillUnfinished is an error once the add of the machine id that had stopped,
// or that had made no identity, has gone on or another has begun.
func stillUnfinished(root, id string) error {
	chain, err := standinghome.LoadInstalledChain(root)
	if err != nil {
		return err
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if id == "" && chain == nil {
			return nil
		}
	case err != nil:
		return err
	case chain == nil && identity.StableID == id:
		return nil
	}
	return errAddedMeanwhile
}

// removeUnfinishedMachine removes a machine whose add stopped before its
// chain was installed. The add registered the machine's ID first, and its
// certificate under the person may be registered too: a live one is revoked
// with the machine's key, as a finished machine's is, before the key that
// alone can do so is removed. A registry that cannot answer changes nothing.
func removeUnfinishedMachine(ctx context.Context, root string, at machineRemover, resolver awid.TXTResolver) (machineRemoveOutput, error) {
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if errors.Is(err, fs.ErrNotExist) {
		// No identity was made: nothing is registered, nothing stops.
		ok, err := at.Confirm("This machine's add stopped before it began. Clear what it left, so that it can be added afresh? [y/N] ")
		if err != nil {
			return machineRemoveOutput{}, err
		}
		if !ok {
			return machineRemoveOutput{}, refuse("machine_remove_declined", "Nothing was removed.")
		}
		return machineRemoveOutput{Status: "removed"}, clearMachineHome(root, func() error { return stillUnfinished(root, "") })
	}
	if err != nil {
		return machineRemoveOutput{}, err
	}
	registry, err := registrysel.Client(resolver, identity.RegistryURL)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	domain, head, err := liveMachineCertificate(ctx, registry, identity.RegistryURL, identity.StableID)
	if err != nil {
		return machineRemoveOutput{}, fmt.Errorf("the registry could not say whether this machine was added, so nothing was removed: %w", err)
	}
	question := "This machine's add stopped before it finished. Clear it, so that it can be added afresh? [y/N] "
	if head != "" {
		question = "This machine's add stopped before it finished, but the machine is registered. Remove it? An agent started on it cannot be started again. [y/N] "
	}
	ok, err := at.Confirm(question)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	if !ok {
		return machineRemoveOutput{}, refuse("machine_remove_declined", "Nothing was removed.")
	}
	if head != "" {
		key, err := awid.LoadSigningKey(filepath.Join(root, "signing.key"))
		if err != nil {
			return machineRemoveOutput{}, err
		}
		if _, err := registry.RevokeIDCertificateAt(ctx, identity.RegistryURL, domain, identity.StableID, awid.KeySigner(key), &head, nil); err != nil {
			return machineRemoveOutput{}, fmt.Errorf("the registry did not revoke this machine, so nothing was removed: %w", err)
		}
	}
	out := machineRemoveOutput{Status: "removed", ID: identity.StableID}
	if err := clearMachineHome(root, func() error { return stillUnfinished(root, identity.StableID) }); err != nil {
		return out, err
	}
	if head != "" {
		out.Stopped, out.NotStopped = stopAgentsHere(ctx)
	}
	return out, nil
}

// liveMachineCertificate is the domain and current certificate of id at
// registryURL when a certificate is registered for it and not revoked, or
// empty when none is. Anything the registry cannot answer is an error.
func liveMachineCertificate(ctx context.Context, registry *awid.RegistryClient, registryURL, id string) (domain, head string, err error) {
	key, err := registry.ResolveKeyAtOnce(ctx, registryURL, id)
	if err != nil {
		return "", "", err
	}
	enrollment := key.IDTreeEnrollment(time.Now())
	switch {
	case enrollment.State == "not_enrolled":
		return "", "", nil
	case enrollment.State != "enrolled" || enrollment.Domain == nil:
		return "", "", fmt.Errorf("the machine's certificate state is %s", enrollment.State)
	}
	domain = *enrollment.Domain
	status := &awid.IDStatusClient{Registry: registry, Route: func(context.Context, string) (string, error) { return registryURL, nil }}
	answer, err := status.FetchIDCertificateStatus(ctx, domain, map[string]any{"v": 1, "domain": domain, "ids": []any{id}})
	if err != nil {
		return "", "", err
	}
	rows, _ := answer["identities"].([]any)
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		if row == nil || row["id"] != id {
			continue
		}
		if row["revocation"] != nil {
			return "", "", nil
		}
		current, _ := row["current_certificate_id"].(string)
		if current == "" {
			return "", "", fmt.Errorf("the registry names no current certificate for this machine")
		}
		return domain, current, nil
	}
	if missing, _ := answer["missing"].([]any); len(missing) == 1 && missing[0] == id {
		return "", "", nil
	}
	return "", "", fmt.Errorf("the registry's answer does not mention this machine")
}
