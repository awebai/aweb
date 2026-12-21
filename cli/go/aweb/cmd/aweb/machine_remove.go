package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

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
}

func newMachineRemoveCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "remove",
		Short: "Remove this machine, so that it can be added again: the agents started on it stop",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
				return usage("machine remove takes no --identity-home: a machine has one identity")
			}
			out, err := executeMachineRemove(cmd.Context(), machineRemover{Terminal: humanAtTerminal, Confirm: awid.TerminalConfirmPrompt()}, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, func(any) string { return out.lines() })
		},
	}
}

func (o machineRemoveOutput) lines() string {
	if o.Status == "not_added" {
		return "This machine is not added, so there is nothing to remove.\n"
	}
	next := "To add it again, run:\n\n  aweb machine add\n"
	if selected, err := personlocal.Selected(); err == nil {
		next = fmt.Sprintf("To add it for %s, run:\n\n  aweb machine add\n", selected.Name())
	}
	return "This machine is removed: the agents started on it no longer run.\n" + next
}

// executeMachineRemove removes this machine: the machine revokes its own ID
// at its registry, with its own key (docs/id-certificates.md, "Revocation
// authority": proof from the ID itself), and its home is then cleared, all of
// it, so that the next aweb machine add makes a fresh identity. It says first
// what stops and asks at the terminal; nobody there, a no, or a revocation
// the registry refuses changes nothing. A machine whose add never installed
// its chain has nothing registered under it to stop, and its home is cleared
// after the same question.
//
// What else knows the machine: the organization record's machine_ids holds
// names from aweb-org.yaml, never this ID, so nothing there is left behind.
// Neither the service nor the registry keeps a machine table: the agents
// started here lose their authority at the registry's next check (the
// 60-second status bound), and their team memberships stay until they are
// removed (docs/design/oats-machine-identity.md section 5).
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
	// The resident custody unit drains through the machine's owner, so it
	// must go before the machine does.
	if store, err := wakeStore("", false); err != nil {
		return machineRemoveOutput{}, err
	} else if store != nil {
		if recorded, err := machineCustodyDrainRecorded(store.Dir()); err != nil {
			return machineRemoveOutput{}, err
		} else if recorded {
			return machineRemoveOutput{}, refuse("machine_custody", "This machine's background service holds agents for its owner, so the machine cannot be removed while it runs.\nAs the person who added this machine, run:\n\n  aweb wake service remove\n\nThen remove the machine.")
		}
	}
	if err := at.Terminal(); err != nil {
		return machineRemoveOutput{}, err
	}
	chain, err := standinghome.LoadInstalledChain(root)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	if chain == nil {
		ok, err := at.Confirm("This machine was not fully added. Clear what its add left, so that it can be added afresh? [y/N] ")
		if err != nil {
			return machineRemoveOutput{}, err
		}
		if !ok {
			return machineRemoveOutput{}, refuse("machine_remove_declined", "Nothing was removed.")
		}
		return machineRemoveOutput{Status: "removed"}, clearMachineHome(root)
	}
	checked, err := awid.IDChainFromBundle(chain)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	leaf := checked.Leaf()
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		return machineRemoveOutput{}, err
	}
	if identity.StableID != leaf.ID() {
		return machineRemoveOutput{}, refuse("machine_unverified", "this machine's identity does not match its installed chain; nothing was removed")
	}
	out := machineRemoveOutput{Status: "removed", ID: leaf.ID()}
	owner := "the person who added it"
	home, err := standinghome.Resolve(root, &root)
	if err != nil {
		return machineRemoveOutput{}, err
	}
	if who, err := executeWho(ctx, home, "", resolver); err == nil && who.HumanID != nil {
		out.HumanID = *who.HumanID
		if name := signInName(*who.HumanID); name != "" {
			owner = name
		}
	}
	question := fmt.Sprintf("Remove this machine, added by %s? Every agent started on it stops, %s's included, until the machine is added again. [y/N] ", owner, owner)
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
	return out, clearMachineHome(root)
}

// clearMachineHome removes the whole machine home: a partial clear would let
// the next add reuse the old identity (machineIdentity) or its requests.
func clearMachineHome(root string) error {
	if root == "" || filepath.Base(root) != "machine" {
		return fmt.Errorf("refusing to clear %q as the machine's home", root)
	}
	return os.RemoveAll(root)
}
