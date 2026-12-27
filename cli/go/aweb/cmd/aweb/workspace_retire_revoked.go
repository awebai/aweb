package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// The retirement of a member that cannot delete its own workspace: the team
// refuses its requests as revoked, since its machine was removed and its chain
// is dead (aweb-aehv; Protocol 5c68e09f), or its own key is lost and it can
// sign none. Membership lives at the registry,
// so the team's controller ends it, as for any retirement. The service's
// records of the member then follow: once the workspace has been idle for the
// presence TTL, a live teammate may release it through the same route and
// cascade as a self-delete (docs/aweb-sot.md, the stale rule), and the person
// whose agent it is, a member of the team, is that teammate. Nothing signs
// with the dead or lost key, and no new authority is used.

// errMemberRevoked is cleanup's answer when the team refused the member's
// own delete as revoked; the receipt records it.
var errMemberRevoked = errors.New("the team refuses this member as revoked")

// stillActive is the service's refusal of a peer's delete before the
// workspace is stale (server lifecycle.py, WorkspaceActivityRefusal).
const stillActive = "local_workspace_still_active"

// workspaceReleasePending is the retirement's code while the membership has
// ended and the workspace is not yet releasable.
const workspaceReleasePending = "workspace_release_pending"

// releaseRevoked ends the membership with the selected controller, then
// releases the workspace as the person in use here, a live member of the
// team. Before the workspace is stale it is retained, saying when it can be
// released; a rerun goes on from the receipt.
func (r *retirement) releaseRevoked(registry *awid.RegistryClient, base string, receipt retirementReceipt) (workspaceRetireOutput, error) {
	out := workspaceRetireOutput{workspaceDeleteRecord: receipt.Delete, Release: r.release}
	out.WorkspaceID, out.ReceiptPath = r.workspaceID, r.receiptPath
	retained := func(outcome, code, nextStep, format string, args ...any) (workspaceRetireOutput, error) {
		out.RetirementCode, out.AliasReleasedReason, out.NextStep = code, code, nextStep
		out.Release.Outcome, out.Release.Code, out.Release.NextStep = outcome, code, nextStep
		return out, &retainedResult{exit: 1, message: fmt.Sprintf(format, args...)}
	}
	unknown := "Retain this identity home and its receipt and rerun: " + r.retry
	domain, team, err := awid.ParseTeamID(receipt.TeamID)
	if err != nil {
		return retained("unknown", retiredRevocationPending, unknown, "the receipt's team: %v", err)
	}
	if !receipt.Revoked {
		status, err := registry.GetTeamCertificateStatus(r.ctx, receipt.RegistryURL, domain, team, receipt.CertificateID)
		if err != nil || status.TeamID != receipt.TeamID {
			return retained("unknown", retiredRevocationPending, unknown, "the membership's end is unconfirmed: %v", err)
		}
		if status.Status != "revoked" {
			err := r.revoke(registry, base, domain, team, receipt, status.TeamDIDKey)
			if errors.Is(err, errRetireControllerMissing) {
				return retained("pending", retiredKeyHolderRequired,
					fmt.Sprintf("Retain this identity home and its receipt; the key holder of %s revokes certificate %s, then rerun: %s", receipt.TeamID, receipt.CertificateID, r.retry),
					"ending the membership needs the team's key holder")
			}
			var waiting *refusal
			if errors.As(err, &waiting) && waiting.code == codeKeyHolderWaiting {
				return retained("pending", retiredKeyHolderRequired, unknown, "%v", err)
			}
			if err != nil {
				return retained("unknown", retiredRevocationPending, unknown, "the membership's end is unconfirmed: %v", err)
			}
			if status, err = registry.GetTeamCertificateStatus(r.ctx, receipt.RegistryURL, domain, team, receipt.CertificateID); err != nil || status.Status != "revoked" {
				return retained("unknown", retiredRevocationPending, unknown, "the registry did not confirm the membership's end: %v", err)
			}
		}
		receipt.Revoked = true
		if err := saveRetirementReceipt(r.receiptPath, receipt); err != nil {
			return retained("unknown", retiredRevocationPending, unknown, "the membership ended but saving its receipt failed: %v", err)
		}
	}

	teammate, err := r.teammate(receipt.TeamID)
	if err != nil {
		return retained("pending", workspaceReleasePending, unknown,
			"%s's membership has ended; its workspace is released by a live member of %s, and the person in use here cannot act as one: %v", termtext.Line(receipt.Delete.Alias), receipt.TeamID, err)
	}
	defer teammate.Close()
	deleted, err := retireDeleteWorkspace(r.ctx, teammate.Client, receipt.Delete.WorkspaceID)
	if words, ok := workspaceNotYetReleasable(err, receipt.Delete.Alias, r.command(), r.keyGone, time.Now()); ok {
		return retained("pending", workspaceReleasePending, words, "%s", words)
	}
	if err != nil {
		return retained("unknown", workspaceReleasePending, unknown, "%s's membership has ended; releasing its workspace is unconfirmed: %v", termtext.Line(receipt.Delete.Alias), err)
	}
	if deleted == nil || !strings.EqualFold(deleted.WorkspaceID, receipt.Delete.WorkspaceID) || deleted.Alias != receipt.Delete.Alias || !deleted.IdentityDeleted {
		return retained("unknown", workspaceReleasePending, unknown, "the release of the workspace did not confirm this exact member and workspace")
	}
	receipt.Delete.DeletedAt, receipt.Delete.IdentityDeleted = deleted.DeletedAt, true
	if err := saveRetirementReceipt(r.receiptPath, receipt); err != nil {
		return retained("unknown", retiredRevocationPending, unknown, "the workspace was released but saving its receipt failed: %v", err)
	}
	return r.finish(registry, base, receipt)
}

// teammate is the team client of the person in use here, as a member of
// team: the live teammate who releases the workspace. It never prompts: the
// retirement runs where nobody may be at the terminal.
func (r *retirement) teammate(team string) (messaging, error) {
	selection, err := personlocal.Selected()
	if err != nil {
		return messaging{}, err
	}
	person := &personSelection{ID: selection.ID, Domain: selection.Domain, Address: selection.Address, Show: io.Discard, Terminal: func() error {
		return errors.New("releasing the workspace signs as the person in use here only through custody that needs no terminal")
	}}
	personAt(person)
	return personMessaging(r.ctx, person, team, "release the workspace of an agent that cannot release it itself")
}

// command is the command by which a person ends the retired seat.
func (r *retirement) command() string {
	if programSeatAt(r.home.Root) != nil {
		return "aweb program remove"
	}
	return "aweb retire"
}

// workspaceNotYetReleasable is what to say when err is the service's refusal
// to release a workspace that is not yet stale: the membership has ended,
// then when the workspace can be released, from the refusal's stale_after in
// now's zone, to the minute rounded up, with the date when it is not now's;
// from a service that names no time, the presence window.
// command is the person's command that asked for this retirement.
func workspaceNotYetReleasable(err error, name, command string, keyGone bool, now time.Time) (string, bool) {
	status, ok := awid.HTTPStatusCode(err)
	if !ok || status != http.StatusConflict {
		return "", false
	}
	body, _ := awid.HTTPErrorBody(err)
	var answer struct {
		Detail struct {
			Code       string `json:"code"`
			StaleAfter string `json:"stale_after"`
		} `json:"detail"`
	}
	if json.Unmarshal([]byte(body), &answer) != nil || answer.Detail.Code != stillActive {
		return "", false
	}
	why := "Its machine was removed"
	if keyGone {
		why = "Its key is gone"
	}
	name = termtext.Line(name)
	ended := name + "'s membership has ended. " + why + ", so its workspace "
	again := " Run " + command + " " + name + " again then."
	at, err := time.Parse(time.RFC3339, answer.Detail.StaleAfter)
	if err != nil {
		return ended + "is released once it has been idle for the team service's presence window (30 minutes by default)." + again, true
	}
	at = at.In(now.Location())
	if minute := at.Truncate(time.Minute); !minute.Equal(at) {
		at = minute.Add(time.Minute)
	}
	when := at.Format("15:04")
	if y, m, d := at.Date(); y != now.Year() || m != now.Month() || d != now.Day() {
		when += " on " + at.Format("2 January")
	}
	return ended + "can be released after " + when + "." + again, true
}
