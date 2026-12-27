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
	"github.com/awebai/aw/aweb/internal/termtext"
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
	issue, err = approvedInBrowser(ctx, issue, heldApproval{
		fingerprint: fingerprint, show: show, poll: poll,
		asks:    "To add this machine, approve it in your browser",
		subject: "this machine", again: "aweb machine add", ended: machineApprovalEnds,
		read: held.MachineIssued,
	})
	if err != nil {
		return machineAddOutput{}, machineApprovalEnded(err)
	}
	if _, err := executeIDParentImport(ctx, machine, issue.Response, idParentImportInput{Domain: selection.Domain, Resolver: resolver}); err != nil {
		return machineAddOutput{}, err
	}
	return machineAddOutput{Status: "added", ID: machineID, HumanID: selection.ID}, nil
}

// heldApproval is a request that a held person approves in their browser: what
// it is for, how it is read again, and the words for it.
type heldApproval struct {
	fingerprint string
	show        io.Writer
	poll        time.Duration
	asks        string
	// compares is what the person compares with the page: the key, when empty.
	compares       string
	subject, again string
	ended          map[string]string
	read           func(context.Context) (founderauth.MachineIssue, error)
}

// approvedInBrowser shows a held person where to approve the request that has
// come to issue, with the key to compare, and waits until it is not pending.
func approvedInBrowser(ctx context.Context, issue founderauth.MachineIssue, a heldApproval) (founderauth.MachineIssue, error) {
	if issue.State != "pending" {
		return issue, nil
	}
	// The fingerprint shown is the subject's own; the service's must be the
	// same, or the person would be asked to approve another key.
	if issue.KeyFingerprint != a.fingerprint {
		return issue, refuse("machine_fingerprint_mismatch", "The service names key %s for %s, which is %s: nothing was approved. Run %s again; if it says the same, the service is not answering for %s.", issue.KeyFingerprint, a.subject, a.fingerprint, a.again, a.subject)
	}
	compares := a.compares
	if compares == "" {
		compares = "Check that the page shows this key: " + a.fingerprint + "\nWaiting for your approval…\n"
	}
	fmt.Fprintf(a.show, "%s:\n  %s\n%s", a.asks, termtext.Line(issue.ApproveURL), compares)
	for issue.State == "pending" {
		if !time.Now().Before(issue.ExpiresAt) {
			return issue, refuse("request_expired", "%s", a.ended["request_expired"])
		}
		timer := time.NewTimer(a.poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return issue, refuse("approval_pending", "Still waiting for your approval in the browser. Approve it there, then run %s again: it goes on with the same request.", a.again)
		case <-timer.C:
		}
		var err error
		if issue, err = a.read(ctx); err != nil {
			return issue, err
		}
	}
	return issue, nil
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
