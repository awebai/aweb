package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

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
	// computer is the ID that this computer has.
	computer string
	// ended is set where the registry answered that the computer's ID no
	// longer stands (endedReasons): the service still changes, and serves none
	// of its person's runs. reason is that answer.
	ended  bool
	reason awid.IDRefusal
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
	case slices.Contains(endedReasons, awid.IDRefusal(who.Reason)):
		owner.ended, owner.reason = true, awid.IDRefusal(who.Reason)
		return owner, nil
	case slices.Contains(unansweredReasons, awid.IDRefusal(who.Reason)):
		return machineOwner{}, refuse("machine_unverified", "%s: %s", ownerUnread, who.Reason)
	}
	return machineOwner{}, refuse("machine_unverified", "This computer's ID is refused (%s), so its background service stays as it is.", who.Reason)
}

// endedReasons are the registry's answers that this computer does not stand,
// some of them for good: an update that waited for another would wait for
// ever.
var endedReasons = []awid.IDRefusal{awid.IDRefusalRevoked, awid.IDRefusalParentRevoked, awid.IDRefusalRootReplaced,
	awid.IDRefusalSupersededCertificate, awid.IDRefusalUnregisteredIdentity, awid.IDRefusalUnregisteredParent}

// unansweredReasons say that there was no answer, or one too old to go by.
var unansweredReasons = []awid.IDRefusal{awid.IDRefusalEvidenceUnavailable, awid.IDRefusalStatusExpired, awid.IDRefusalStaleIssuerKey}

// endedOwnerNote is what a change of the service says of a computer that no
// longer stands: else somebody learns it from an agent that is silent.
func endedOwnerNote(ctx context.Context, resolver awid.TXTResolver) string {
	if owner, err := installedMachineOwner(ctx, resolver); err != nil || !owner.ended {
		return ""
	}
	return "This computer's ID no longer stands, so permanent agents don't run here until the person who added it runs aweb machine add again."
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
	return machineOwner{Selection: person, machine: certificate, computer: leaf.ID()}, nil
}

// errAddedMeanwhile says that this computer is no longer the one that was read.
var errAddedMeanwhile = errors.New("this computer was added again in the meantime, so nothing was changed on it. Run the same command again")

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
		return errAddedMeanwhile
	}
	return nil
}

// whileStanding runs effect as long as the computer is still this owner's: it
// holds the lock of the computer's home, which whatever replaces or clears the
// computer's ID takes too, so the owner is the same to the effect's end. It
// needs nobody selected, and selects nobody. The caller finishes its network
// work first.
func (o machineOwner) whileStanding(effect func() error) error {
	root, err := machineHomePath()
	if err != nil {
		return err
	}
	return withHomeLock(standinghome.Home{Root: root}, func() error {
		if err := o.standing(); err != nil {
			return err
		}
		return effect()
	})
}
