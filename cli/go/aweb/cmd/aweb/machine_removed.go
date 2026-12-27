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
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A computer that no longer stands at its registry keeps what it had: its
// files say that it is added, and nothing on it works (aweb-aeld.150). What
// is done about it follows from the registry's answer (Protocol 56ae94ed).

// removedMachineRead bounds the read of this computer's ID for status.
const removedMachineRead = 3 * time.Second

// addAgain is what an add needs to know that finds this computer added, and
// no longer standing.
type addAgain struct {
	// Person is who adds it now.
	Person personlocal.Selection
	// Standing checks at the registry that they are current, in the way that
	// their open sign-in or key allows.
	Standing func(context.Context) error
	At       machineRemover
	// Allows is what adding a computer allows, where the yes to add it again
	// is the only one asked here.
	Allows string
	// InBrowser is said of a person who approves the computer there next.
	InBrowser bool
}

// addStandingAgain is what an add does with the machine in root, which was
// refused with refused.
//
//   - Its certificate was replaced and never reached it: its ID stands, and
//     its agents hang on that. It gets the current one, and nobody is asked.
//     It is then added, and answers so.
//   - It was removed, or its person's ID was, or the registry doesn't know it:
//     with one yes, what is left of it is cleared, for the add to make it anew.
//     A registry that was set back answers the last one too, so nothing is
//     cleared without that yes.
//   - Everything else stays refused.
func addStandingAgain(ctx context.Context, root string, again addAgain, resolver awid.TXTResolver, refused error) (out machineAddOutput, added bool, err error) {
	var unverified *refusal
	if !errors.As(refused, &unverified) || unverified.code != "machine_unverified" {
		return out, false, refused
	}
	owner, err := installedMachineOwner(ctx, resolver)
	if err != nil || !owner.ended {
		return out, false, refused
	}
	if owner.reason == awid.IDRefusalSupersededCertificate {
		out, err := installCurrentMachineChain(ctx, root, owner, again.Person.ID, resolver)
		return out, err == nil, err
	}
	// The add has to be possible before anything is cleared for it.
	if err := again.Standing(ctx); err != nil {
		return out, false, err
	}
	if err := custodyLetsMachineGo(); err != nil {
		return out, false, err
	}
	if err := again.At.Terminal(); err != nil {
		return out, false, err
	}
	ordinary, permanent := agentsOfMachine(ctx, owner.computer)
	if owner.ID != again.Person.ID {
		permanent = nil // they are the other person's, and don't start for this one
	}
	yes, err := again.At.Confirm(addAgainQuestion(whyAddedAgain(owner, again.Person.ID), ordinary, permanent, again.Allows, again.InBrowser))
	if err != nil {
		return out, false, err
	}
	if !yes {
		return out, false, machineNotAdded(errors.New("not confirmed"))
	}
	// The yes was to this computer as it was read, and to no later one.
	return out, false, clearMachineHome(root, owner.standing)
}

// whyAddedAgain says why the computer has to be added again.
func whyAddedAgain(owner machineOwner, personID string) string {
	switch {
	case owner.reason == awid.IDRefusalUnregisteredIdentity, owner.reason == awid.IDRefusalUnregisteredParent:
		return "The registry doesn't know this computer."
	case owner.reason == awid.IDRefusalRevoked && owner.ID == personID:
		return "This computer was removed from your account."
	case owner.reason == awid.IDRefusalRevoked:
		return "This computer was removed."
	}
	return "The ID of the person who added this computer has ended."
}

// installCurrentMachineChain puts the chain that the registry has of this
// computer now in place of the superseded one that owner was read from. It is
// taken only where it verifies for this computer's own ID and key, by the
// verifier that judges every chain, and only for the person who adds it: a
// computer that answers to another is refused with who that is.
func installCurrentMachineChain(ctx context.Context, root string, owner machineOwner, personID string, resolver awid.TXTResolver) (machineAddOutput, error) {
	var none machineAddOutput
	home, err := standinghome.Resolve(root, &root)
	if err != nil {
		return none, err
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil {
		return none, err
	}
	installed, err := standinghome.LoadInstalledChain(root)
	if err != nil {
		return none, err
	}
	checked, err := awid.IDChainFromBundle(installed)
	if err != nil {
		return none, err
	}
	registry, err := registrysel.Client(resolver, identity.RegistryURL)
	if err != nil {
		return none, err
	}
	status := &awid.IDStatusClient{Registry: registry, Route: func(context.Context, string) (string, error) { return identity.RegistryURL, nil }}
	domain := checked.Leaf().Domain()
	answer, err := status.FetchIDCertificateStatus(ctx, domain, map[string]any{"v": 1, "domain": domain, "ids": []any{identity.StableID}})
	if err != nil {
		return none, err
	}
	bundle, err := currentChainOf(answer, identity.StableID)
	if err != nil {
		return none, err
	}
	who, err := verifyOwnIdentityReading(ctx, identity, bundle, resolver, nil)
	if err != nil {
		return none, err
	}
	if who.Outcome != string(awid.IDChainOutcomeNearestHuman) || who.HumanID == nil {
		return none, refuse("machine_unverified", "this machine's id could not be verified now: %s", who.Reason)
	}
	if *who.HumanID != personID {
		return none, machineNotYours(*who.HumanID, personID)
	}
	if err := withHomeLock(home, func() error {
		if err := owner.standing(); err != nil {
			return err
		}
		op := awconfig.CredentialOperation{Command: "machine-chain", Intent: awconfig.CredentialIntent(map[string]any{"id": identity.StableID, "replaces": owner.machine})}
		return awconfig.UpdateCredentials(root, op, func(begin func() error) error {
			if err := begin(); err != nil {
				return err
			}
			return awconfig.SaveInstalledIDChain(root, bundle)
		})
	}); err != nil {
		return none, err
	}
	return verifiedMachine(ctx, root, resolver)
}

// currentChainOf is the chain of id in the registry's status answer: the
// certificate that each identity has now, from the root down to id. The
// answer is only read here; the verifier decides whether it holds.
func currentChainOf(status map[string]any, id string) (map[string]any, error) {
	current := map[string]map[string]any{}
	identities, _ := status["identities"].([]any)
	for _, raw := range identities {
		row, _ := raw.(map[string]any)
		name, _ := row["id"].(string)
		certificates, _ := row["certificates"].([]any)
		for _, raw := range certificates {
			if entry, _ := raw.(map[string]any); entry != nil && entry["superseded_at"] == nil {
				current[name], _ = entry["signed"].(map[string]any)
			}
		}
	}
	chain := []any{}
	for next := id; ; {
		signed := current[next]
		if signed == nil || len(chain) == len(current) {
			return nil, refuse("machine_unverified", "the registry does not name the current certificate of %s", next)
		}
		chain = append([]any{signed}, chain...)
		certificate, _ := signed["certificate"].(map[string]any)
		parent, _ := certificate["parent"].(map[string]any)
		if parent["kind"] != "identity" {
			return map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": chain}, nil
		}
		next, _ = parent["id"].(string)
	}
}

// machineNotAdded says that a person's no added nothing, and the way back.
func machineNotAdded(cause error) error {
	return withErrorCode("human_approval_required", &plainRefusal{text: "This computer wasn't added. To add it later, run this in your organization's directory:\n\n  aweb machine add", err: cause})
}

// addAgainQuestion says why and what adding a computer again does, and what
// becomes of the agents that ran on it, where there are any.
func addAgainQuestion(why string, ordinary, permanent []string, allows string, inBrowser bool) string {
	paragraphs := []string{why + " Adding it again replaces its old ID with a new one."}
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
