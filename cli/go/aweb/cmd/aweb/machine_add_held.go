package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// heldMachinePoll is how often a held person's machine add reads whether
// they have approved it in the browser (agreed with the service: 3 s).
const heldMachinePoll = 3 * time.Second

// executeHeldMachineAdd adds this machine for the selected person whose key
// the service holds (aweb-aeie; docs/design/oats-machine-identity.md §3.2).
// The machine makes its own key and genesis, as for any person (step 1). The
// service invites it (2); the machine requests (3); the person approves this
// exact machine in the browser, against the fingerprint shown here, and the
// service's custody signs (4); the machine imports and registers the
// certificate (5) and reads it back (6). Nothing here holds or asks for the
// person's key. A rerun goes on with the same machine and request.
func executeHeldMachineAdd(ctx context.Context, selection personlocal.Selection, resolver awid.TXTResolver, show io.Writer, poll time.Duration) (machineAddOutput, error) {
	held, err := founderauth.OpenHeld(selection, resolver)
	if err != nil {
		return machineAddOutput{}, err
	}
	defer held.Close()
	root, err := machineHomePath()
	if err != nil {
		return machineAddOutput{}, err
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); err == nil {
		out, err := addedMachine(ctx, root, selection.ID, resolver)
		if err == nil {
			return out, nil
		}
		again := addAgain{Person: selection, At: removerHere(), InBrowser: true, Standing: func(ctx context.Context) error {
			// The service holds their key, and their sign-in is open here.
			_, err := resolveInvitedPerson(ctx, resolver, selection.ID, selection.Domain, selection.Registry)
			return err
		}}
		if out, added, err := addStandingAgain(ctx, root, again, resolver, err); err != nil || added {
			return out, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return machineAddOutput{}, err
	}
	machineID, machineKey, err := machineIdentity(ctx, root, selection.Registry, resolver)
	if err != nil {
		return machineAddOutput{}, err
	}
	machine, err := standinghome.Resolve(root, &root)
	if err != nil {
		return machineAddOutput{}, err
	}
	invitation, err := held.MachinePrepare(ctx, machineID, machineKey)
	if err != nil {
		return machineAddOutput{}, machineApprovalEnded(err)
	}
	_, request, err := executeIDParentRequest(machine, idParentRequestInput{InvitationID: invitation.ID, Parent: selection.ID, Domain: selection.Domain, Retain: keptMachineRequest})
	if err != nil {
		return machineAddOutput{}, err
	}
	fingerprint, err := awid.IDKeyFingerprint(machineKey)
	if err != nil {
		return machineAddOutput{}, err
	}
	issue, err := held.MachineRequest(ctx, request)
	if err != nil {
		return machineAddOutput{}, machineApprovalEnded(err)
	}
	if issue.State == "pending" {
		// The fingerprint shown is the machine's own; the service's must be
		// the same, or the person would be asked to approve another key.
		if issue.KeyFingerprint != fingerprint {
			return machineAddOutput{}, refuse("machine_fingerprint_mismatch", "The service names key %s for this machine, which is %s: nothing was approved. Run aweb machine add again; if it says the same, the service is not answering for this machine.", issue.KeyFingerprint, fingerprint)
		}
		fmt.Fprintf(show, "To add this machine, approve it in your browser:\n  %s\nCheck that the page shows this key: %s\nWaiting for your approval…\n", issue.ApproveURL, fingerprint)
		for issue.State == "pending" {
			if !time.Now().Before(issue.ExpiresAt) {
				return machineAddOutput{}, refuse("request_expired", "%s", machineApprovalEnds["request_expired"])
			}
			timer := time.NewTimer(poll)
			select {
			case <-ctx.Done():
				timer.Stop()
				return machineAddOutput{}, refuse("approval_pending", "Still waiting for your approval in the browser. Approve it there, then run aweb machine add again: it goes on with the same request.")
			case <-timer.C:
			}
			if issue, err = held.MachineIssued(ctx); err != nil {
				return machineAddOutput{}, machineApprovalEnded(err)
			}
		}
	}
	if _, err := executeIDParentImport(ctx, machine, issue.Response, idParentImportInput{Domain: selection.Domain, Resolver: resolver}); err != nil {
		return machineAddOutput{}, err
	}
	return machineAddOutput{Status: "added", ID: machineID, HumanID: selection.ID}, nil
}

// machineApprovalEnds says how a request to add a computer ended without
// adding it. The next add asks anew.
var machineApprovalEnds = map[string]string{
	"approval_refused":  "This computer was refused in the browser, so it was not added. If that was not meant, run aweb machine add again.",
	"request_expired":   "The approval was not given in time. Run aweb machine add again for a new one.",
	"not_added":         "The service did not add this computer. Run aweb machine add again.",
	"too_many_requests": "Too many of your computers wait for your approval in the browser. Approve or refuse one there, then run aweb machine add again.",
}

// machineApprovalEnded is err in those words, where they say it.
func machineApprovalEnded(err error) error {
	var refused *founderauth.Error
	if errors.As(err, &refused) && machineApprovalEnds[refused.Code] != "" {
		return refuse(refused.Code, "%s", machineApprovalEnds[refused.Code])
	}
	return err
}

// keptMachineRequest answers the outstanding request the machine already
// keeps for the same invitation, so a rerun presents the same bytes and the
// service answers the same request.
func keptMachineRequest(store awconfig.IDRequestFileStore, made *awconfig.IDOutgoingRequest) (*awconfig.IDOutgoingRequest, error) {
	requests, err := store.Requests()
	if err != nil {
		return nil, err
	}
	for _, r := range requests {
		if r.InvitationID == made.InvitationID && r.State == awconfig.IDRequestOutstanding {
			return r, nil
		}
	}
	return nil, nil
}
