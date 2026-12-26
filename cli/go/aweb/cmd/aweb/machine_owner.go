package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// machineOwner is the person who added this computer, whoever is selected on
// it: a change of the background service, and its own start, are for them
// (docs/design/aweb-cli.md, "Resident custody drain").
type machineOwner struct {
	personlocal.Selection
	// machine is the certificate that they signed for this computer. Added
	// again, for them or for another person, it has another.
	machine string
	// ended is set where the registry holds the ID of the computer or of the
	// person revoked: the service still changes, and serves none of their
	// runs.
	ended bool
}

// installedMachineOwner reads the owner from the computer's installed chain
// and asks the registry whether it stands. An answer that does not come
// decides nothing, and is an error.
func installedMachineOwner(ctx context.Context, resolver awid.TXTResolver) (machineOwner, error) {
	root, err := machineHomePath()
	if err != nil {
		return machineOwner{}, err
	}
	owner, err := readMachineOwner(root)
	if err != nil {
		return machineOwner{}, err
	}
	home, err := standinghome.Resolve(root, &root)
	if err != nil {
		return machineOwner{}, err
	}
	who, err := executeWho(ctx, home, "", resolver)
	switch {
	case err != nil:
		return machineOwner{}, withErrorCode("machine_unverified", fmt.Errorf("%s: %w", ownerUnread, err))
	case who.Outcome == string(awid.IDChainOutcomeNearestHuman) && who.HumanID != nil && *who.HumanID == owner.ID:
		return owner, nil
	case who.Reason == string(awid.IDRefusalRevoked):
		owner.ended = true
		return owner, nil
	}
	return machineOwner{}, refuse("machine_unverified", "%s: %s", ownerUnread, who.Reason)
}

const ownerUnread = "aweb couldn't check now who added this computer, so its background service stays as it is. Run the same command again in a moment"

// readMachineOwner is the owner that this computer's own files name, with
// nothing asked of the registry.
func readMachineOwner(root string) (machineOwner, error) {
	chain, err := standinghome.LoadInstalledChain(root)
	if err != nil {
		return machineOwner{}, err
	}
	if chain == nil {
		return machineOwner{}, refuse("machine_not_added", "This computer isn't added yet. In your organization's directory, run aweb machine add first.")
	}
	checked, err := awid.IDChainFromBundle(chain)
	if err != nil {
		return machineOwner{}, err
	}
	leaf := checked.Leaf()
	certificate, err := leaf.CertificateID()
	if err != nil {
		return machineOwner{}, err
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		return machineOwner{}, err
	}
	id := leaf.Parent().ID()
	person, saved := signInFor(id)
	if !saved {
		// A person whose key is on this computer has no sign-in to save.
		person = personlocal.Selection{ID: id, Domain: leaf.Domain(), Registry: identity.RegistryURL}
	}
	return machineOwner{Selection: person, machine: certificate}, nil
}

// standing refuses once this computer is another's, or was added again.
func (o machineOwner) standing() error {
	root, err := machineHomePath()
	if err != nil {
		return err
	}
	now, err := readMachineOwner(root)
	if err != nil {
		return err
	}
	if now.ID != o.ID || now.machine != o.machine {
		return errors.New("this computer was added again while its background service ran")
	}
	return nil
}

// whileStanding runs effect as long as the computer is still this owner's. It
// needs nobody selected, and selects nobody.
func (o machineOwner) whileStanding(effect func() error) error {
	if err := o.standing(); err != nil {
		return err
	}
	return effect()
}
