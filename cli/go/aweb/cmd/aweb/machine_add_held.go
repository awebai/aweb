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
		return addedMachine(ctx, root, selection.ID, resolver)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return machineAddOutput{}, err
	}
	// The fingerprint shown is the machine's own key's, made before the
	// service is asked anything.
	var fingerprint string
	machineID, _, err := addMachineThrough(ctx, root, selection.Registry, resolver, poll, machineSigner{
		prepare: func(ctx context.Context, machineID, machineKey string) (founderauth.MachineInvitation, error) {
			var err error
			if fingerprint, err = awid.IDKeyFingerprint(machineKey); err != nil {
				return founderauth.MachineInvitation{}, err
			}
			return held.MachinePrepare(ctx, machineID, machineKey)
		},
		request: held.MachineRequest,
		issued:  func(ctx context.Context, _ []byte) (founderauth.MachineIssue, error) { return held.MachineIssued(ctx) },
		waiting: func(issue founderauth.MachineIssue) error {
			// The service's fingerprint must be the machine's own, or the
			// person would be asked to approve another key.
			if issue.KeyFingerprint != fingerprint {
				return refuse("machine_fingerprint_mismatch", "The service names key %s for this machine, which is %s: nothing was approved. Run aweb machine add again; if it says the same, the service is not answering for this machine.", issue.KeyFingerprint, fingerprint)
			}
			fmt.Fprintf(show, "To add this machine, approve it in your browser:\n  %s\nCheck that the page shows this key: %s\nWaiting for your approval…\n", issue.ApproveURL, fingerprint)
			return nil
		},
		late: func() error {
			return refuse("request_expired", "The approval was not given in time. Run aweb machine add again for a new one.")
		},
		stopped: func() error {
			return refuse("approval_pending", "Still waiting for your approval in the browser. Approve it there, then run aweb machine add again: it goes on with the same request.")
		},
	})
	if err != nil {
		return machineAddOutput{}, err
	}
	return machineAddOutput{Status: "added", ID: machineID, HumanID: selection.ID}, nil
}

// machineSigner is whoever signs for the person a machine is added for, as
// the machine reaches them: the signed-in session of a person whose key the
// service holds, or the service that rents the machine.
type machineSigner struct {
	// prepare answers the invitation for the machine, checked to be for
	// exactly that machine.
	prepare func(ctx context.Context, machineID, machineKey string) (founderauth.MachineInvitation, error)
	// request gives the signer the machine's request, and issued asks
	// whether that request is signed yet.
	request, issued func(ctx context.Context, request []byte) (founderauth.MachineIssue, error)
	// waiting is told once that the request waits for the signer, when
	// somebody is to be shown that.
	waiting func(issue founderauth.MachineIssue) error
	// room refuses a wait the signer's own bound leaves no time for, where
	// it has one.
	room func(wait time.Duration) error
	// late refuses a request not signed by the time the signer named, and
	// stopped one whose wait this command was told to end.
	late, stopped func() error
}

// addMachineThrough is the machine's side of its add, whoever signs (docs/
// design/oats-machine-identity.md §3): it makes the key and genesis of the
// machine in root at registry (step 1), takes the signer's invitation (2),
// requests (3), waits every poll for the signature (4), and imports and
// registers the certificate (5). It answers the machine's ID and the
// invitation it was added by. A rerun goes on with the same machine and
// request.
func addMachineThrough(ctx context.Context, root, registry string, resolver awid.TXTResolver, poll time.Duration, signer machineSigner) (string, founderauth.MachineInvitation, error) {
	var none founderauth.MachineInvitation
	machineID, machineKey, err := machineIdentity(ctx, root, registry, resolver)
	if err != nil {
		return "", none, err
	}
	machine, err := standinghome.Resolve(root, &root)
	if err != nil {
		return "", none, err
	}
	invitation, err := signer.prepare(ctx, machineID, machineKey)
	if err != nil {
		return "", none, err
	}
	_, request, err := executeIDParentRequest(machine, idParentRequestInput{InvitationID: invitation.ID, Parent: invitation.Parent.ID, Domain: invitation.Domain, Retain: keptMachineRequest})
	if err != nil {
		return "", none, err
	}
	issue, err := signer.request(ctx, request)
	if err != nil {
		return "", none, err
	}
	if issue.State == "pending" && signer.waiting != nil {
		if err := signer.waiting(issue); err != nil {
			return "", none, err
		}
	}
	for issue.State == "pending" {
		if !time.Now().Before(issue.ExpiresAt) {
			return "", none, signer.late()
		}
		if signer.room != nil {
			if err := signer.room(poll); err != nil {
				return "", none, err
			}
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", none, signer.stopped()
		case <-timer.C:
		}
		if issue, err = signer.issued(ctx, request); err != nil {
			return "", none, err
		}
	}
	if _, err := executeIDParentImport(ctx, machine, issue.Response, idParentImportInput{Domain: invitation.Domain, Resolver: resolver}); err != nil {
		return "", none, err
	}
	return machineID, invitation, nil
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
