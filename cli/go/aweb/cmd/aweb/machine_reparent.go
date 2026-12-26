package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// newMachineReparentCommand is aweb machine re-parent: the person signed in
// here takes over a machine an ID of theirs, now replaced, added.
func newMachineReparentCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "re-parent",
		Short: "Move this machine to the person signed in here. Agents you start on it from now on answer to you",
		Long: "Move this machine to the person signed in here. " + agentsAfterMove + "\n\n" +
			"Use it when you added this machine under an ID you no longer have, such as a lost key, and you are signed in with your new one. " +
			"Whoever is at this machine and signed in can move it to themselves: it asks once, naming from whom to whom, before you sign.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
				return usage("machine re-parent takes no --identity-home: a machine has one identity")
			}
			selection, err := personlocal.Selected()
			if err != nil {
				return err
			}
			person := &personSelection{ID: selection.ID, Domain: selection.Domain, Address: selection.Address, Confirm: awid.TerminalConfirmPrompt(), Show: cmd.ErrOrStderr()}
			personAt(person)
			out, err := executeMachineReparent(cmd.Context(), person, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, func(any) string {
				if out.Status == "already_yours" {
					return "This machine is already yours.\n"
				}
				return "This machine is yours now. " + agentsAfterMove + "\n" + reportAgentsText(false)
			})
		},
	}
}

// machineReparentOutput is aweb machine re-parent's answer: the machine, the
// person it answers to now and the one it answered to.
type machineReparentOutput struct {
	Status  string `json:"status"`
	ID      string `json:"did_aw"`
	HumanID string `json:"human_id"`
	From    string `json:"from,omitempty"`
}

// executeMachineReparent moves this machine to the person signed in here
// (aweb-aegm.25.2; id-certificates.md, "explicit registered re-parent"): the
// person signs the machine's certificate under themselves, the machine's own
// key proves it, and the registry replaces the head the machine has
// installed. Its ID, key and team memberships stay, and its agents, whose
// parent is the machine, answer to the person from their next start. A
// machine already theirs answers so.
func executeMachineReparent(ctx context.Context, person *personSelection, resolver awid.TXTResolver) (machineReparentOutput, error) {
	machine, err := addedMachineHome()
	if err != nil {
		return machineReparentOutput{}, err
	}
	return reparentMachine(ctx, machine, person, resolver)
}

// reparentMachine moves machine, the added machine's home, to person at the
// head it has installed. A machine whose chain was revoked, or cut off by a
// replaced organisation key, can no longer be moved: re-parenting comes
// before revocation (id-certificates.md, "Preview retained branches and
// re-parent them before offboarding/revoking their human").
func reparentMachine(ctx context.Context, machine standinghome.Home, person *personSelection, resolver awid.TXTResolver) (machineReparentOutput, error) {
	who, err := executeWho(ctx, machine, "", resolver)
	if err != nil {
		return machineReparentOutput{}, err
	}
	switch {
	case who.Reason == string(awid.IDRefusalRevoked) || who.Reason == string(awid.IDRefusalRootReplaced):
		return machineReparentOutput{}, refuse("machine_unverified", "This machine's ID no longer verifies (%s), so it can no longer be moved: remove it with aweb machine remove, then add it again with aweb machine add.", who.Reason)
	case who.Outcome != string(awid.IDChainOutcomeNearestHuman) || who.HumanID == nil:
		return machineReparentOutput{}, refuse("machine_unverified", "this machine's id could not be verified now: %s", who.Reason)
	}
	if *who.HumanID == person.ID {
		return machineReparentOutput{Status: "already_yours", ID: who.ID, HumanID: person.ID}, nil
	}
	head, err := machineHead(machine)
	if err != nil {
		return machineReparentOutput{}, err
	}
	return reparentMachineAt(ctx, machine, person, resolver, head)
}

// reparentMachineAt is the move of machine at head, the certificate ID the
// registry is to replace: the person's invitation for the machine's own ID and key, the
// machine's request recording head, the person's one confirmation and
// signature, and the machine's import, which registers at head. A head that
// has moved since is refused (head_conflict), and the machine keeps the chain
// it has.
func reparentMachineAt(ctx context.Context, machine standinghome.Home, person *personSelection, resolver awid.TXTResolver, head string) (machineReparentOutput, error) {
	if err := person.Terminal(); err != nil {
		return machineReparentOutput{}, err
	}
	who, err := executeWho(ctx, machine, "", resolver)
	if err != nil {
		return machineReparentOutput{}, err
	}
	from := ""
	if who.HumanID != nil {
		from = *who.HumanID
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(machine.Root, "identity.yaml"))
	if err != nil {
		return machineReparentOutput{}, err
	}
	issuer := issuerSelection{Person: person}
	invitation, err := executeIDChildInvite(ctx, issuer, idChildInviteRequest{Kind: "agent", Recipient: who.ID, SubjectID: who.ID, SubjectKey: identity.DID, Expires: machineInvitationExpiry, Resolver: resolver})
	if err != nil {
		return machineReparentOutput{}, err
	}
	requested, request, err := executeIDParentRequest(machine, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: person.ID, Domain: person.Domain, Replaces: head})
	if err != nil {
		return machineReparentOutput{}, err
	}
	if _, err := executeIDChildReceive(ctx, issuer, request, resolver); err != nil {
		return machineReparentOutput{}, err
	}
	// The request was made here, by this command: the person is asked only
	// whether to move the machine, from whom to whom.
	confirm := *person
	confirm.Show = io.Discard
	to := person.Address
	if to == "" {
		to = "your id " + person.ID
	}
	was := signInName(from)
	if was == "" {
		was = from
	}
	confirm.Confirm = func(string) (bool, error) {
		return person.Confirm(fmt.Sprintf("Move this machine from %s to %s? %s [y/N] ", was, to, agentsAfterMove))
	}
	response, read, err := approveIDChild(ctx, issuerSelection{Person: &confirm}, requested.RequestID, resolver, nil)
	if err != nil {
		return machineReparentOutput{}, err
	}
	// The yes of one person to reports does not hold for the next. It goes first:
	// a move that then fails has at most taken it back.
	if err := chooseReportAgents(false); err != nil {
		return machineReparentOutput{}, err
	}
	if _, err := executeIDParentImport(ctx, machine, response, idParentImportInput{Domain: person.Domain, Resolver: resolver, Issuer: read}); err != nil {
		var moved *awid.RegistryError
		if errors.As(err, &moved) && moved.Code == "head_conflict" {
			return machineReparentOutput{}, refuse("head_conflict", "This machine's certificate changed after this move began, so nothing was moved. Run aweb machine re-parent again.")
		}
		return machineReparentOutput{}, err
	}
	return machineReparentOutput{Status: "moved", ID: who.ID, HumanID: person.ID, From: from}, nil
}

// addedMachineHome is this user's machine identity, once it has been added:
// one with an installed chain.
func addedMachineHome() (standinghome.Home, error) {
	root, err := machineHomePath()
	if err != nil {
		return standinghome.Home{}, err
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); errors.Is(err, fs.ErrNotExist) {
		return standinghome.Home{}, refuse("machine_not_added", "This machine has not been added yet, so there is nothing to move: run aweb machine add.")
	} else if err != nil {
		return standinghome.Home{}, err
	}
	return standinghome.Resolve(root, &root)
}

// machineHead is the certificate ID of the head the machine has installed:
// the one a move replaces.
func machineHead(machine standinghome.Home) (string, error) {
	bundle, err := standinghome.LoadInstalledChain(machine.Root)
	if err != nil {
		return "", err
	}
	chain, err := awid.IDChainFromBundle(bundle)
	if err != nil {
		return "", err
	}
	return chain.Leaf().CertificateID()
}

// agentsAfterMove is what a move does to the machine's agents and the rest:
// a running agent carries the machine's chain from its start, so it answers
// to the new person once restarted (id-certificates.md: descendants keep the
// old ancestry until refreshed; aweb-fable 609f871c).
const agentsAfterMove = "Agents you start on it from now on answer to you; agents running now do once restarted. Its ID, key and team memberships stay."
