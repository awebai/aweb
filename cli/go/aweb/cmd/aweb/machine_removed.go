package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A computer that its person removed, on Home or with aweb id revoke, keeps
// what it had: its files say that it is added, and nothing on it works
// (aweb-aeld.150). aweb asks the registry about the computer's own ID, never
// about its chain alone: that is refused as revoked too where the person's
// ID was.

// removedMachineRead bounds the read of this computer's ID for status.
const removedMachineRead = 3 * time.Second

// thisMachineRemoved reports whether the registry holds the ID of the added
// machine in root revoked, and the ID of the person who added it.
func thisMachineRemoved(ctx context.Context, root string, resolver awid.TXTResolver) (removed bool, machineID, personID string, err error) {
	chain, err := standinghome.LoadInstalledChain(root)
	if err != nil {
		return false, "", "", err
	}
	if chain == nil {
		return false, "", "", errors.New("this computer is not added")
	}
	checked, err := awid.IDChainFromBundle(chain)
	if err != nil {
		return false, "", "", err
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		return false, "", "", err
	}
	leaf := checked.Leaf()
	removed, err = idRevokedBy(ctx, resolver, identity.RegistryURL, leaf.Domain(), leaf.ID())
	return removed, leaf.ID(), leaf.Parent().ID(), err
}

// addAgain is what one yes to add a removed computer again needs of the add
// that follows it.
type addAgain struct {
	// PersonID is who adds it now.
	PersonID string
	At       machineRemover
	// Allows is what adding a computer allows, where this yes is the only
	// one asked here.
	Allows string
	// InBrowser is said of a person who approves the computer there next.
	InBrowser bool
}

// clearRemovedMachine is what an add does where root holds a machine that is
// refused with refused: when its person removed it, it asks once, and with a
// yes clears what is left of it, so that the add makes a new identity.
// Everything else stays refused as it was.
func clearRemovedMachine(ctx context.Context, root string, again addAgain, resolver awid.TXTResolver, refused error) error {
	var unverified *refusal
	if !errors.As(refused, &unverified) || unverified.code != "machine_unverified" {
		return refused
	}
	removed, machineID, personID, err := thisMachineRemoved(ctx, root, resolver)
	if err != nil || !removed {
		return refused
	}
	if err := custodyLetsMachineGo(); err != nil {
		return err
	}
	if err := again.At.Terminal(); err != nil {
		return err
	}
	ordinary, permanent := agentsOfMachine(ctx, machineID)
	yes, err := again.At.Confirm(addAgainQuestion(personID == again.PersonID, ordinary, permanent, again.Allows, again.InBrowser))
	if err != nil {
		return err
	}
	if !yes {
		return machineNotAdded(errors.New("not confirmed"))
	}
	return clearMachineHome(root)
}

// machineNotAdded says that a person's no added nothing, and the way back.
func machineNotAdded(cause error) error {
	return withErrorCode("human_approval_required", &plainRefusal{text: "This computer wasn't added. To add it later, run this in your organization's directory:\n\n  aweb machine add", err: cause})
}

// addAgainQuestion says what adding a removed computer again does, and what
// becomes of the agents that ran on it, where there are any.
func addAgainQuestion(own bool, ordinary, permanent []string, allows string, inBrowser bool) string {
	from := ""
	if own {
		from = " from your account"
	}
	paragraphs := []string{"This computer was removed" + from + ". Adding it again replaces its old ID with a new one."}
	switch len(ordinary) {
	case 0:
	case 1:
		paragraphs = append(paragraphs, fmt.Sprintf("You can't restart %s, which ran here. Its notes and files stay in its folder. You can start a new agent.", ordinary[0]))
	default:
		paragraphs = append(paragraphs, "You can't restart ordinary agents that ran here. Their notes and files stay in their folders. You can start new agents.")
	}
	switch len(permanent) {
	case 0:
	case 1:
		paragraphs = append(paragraphs, fmt.Sprintf("You can restart %s after you add this computer again.", permanent[0]))
	default:
		paragraphs = append(paragraphs, "You can restart your permanent agents after you add this computer again.")
	}
	if allows != "" {
		paragraphs = append(paragraphs, allows)
	}
	if inBrowser {
		paragraphs = append(paragraphs, "You'll confirm in your browser next.")
	}
	return strings.Join(append(paragraphs, "Add this computer again? [y/N] "), "\n\n")
}

// agentsOfMachine is the agents in the organization's directory aweb runs in
// whose ID the machine machineID signed, and the permanent agents there. It
// finds none outside such a directory, and none where the framework cannot
// say: the question then leaves them out.
func agentsOfMachine(ctx context.Context, machineID string) (ordinary, permanent []string) {
	dir, err := os.Getwd()
	if err != nil || !inOrganizationDirectory(dir) {
		return nil, nil
	}
	stdout, _, _, err := runFrameworkCapture(ctx, dir, "status", "--json")
	var answer struct {
		Agents []struct {
			Instances []struct {
				Instance       string `json:"instance"`
				CapabilityMeta struct {
					Messaging struct {
						Kind    string `json:"kind"`
						Binding struct {
							Issuer struct {
								ID string `json:"id"`
							} `json:"issuer"`
						} `json:"binding"`
					} `json:"aweb.messaging"`
				} `json:"capabilityMeta"`
			} `json:"instances"`
		} `json:"agents"`
	}
	if err != nil || json.Unmarshal(stdout, &answer) != nil {
		return nil, nil
	}
	for _, agent := range answer.Agents {
		for _, instance := range agent.Instances {
			messaging := instance.CapabilityMeta.Messaging
			switch {
			case instance.Instance == "":
			case messaging.Kind == permanentRunKind:
				permanent = append(permanent, instance.Instance)
			case messaging.Binding.Issuer.ID == machineID:
				ordinary = append(ordinary, instance.Instance)
			}
		}
	}
	return ordinary, permanent
}
