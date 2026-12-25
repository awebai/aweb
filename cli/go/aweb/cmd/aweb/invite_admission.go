package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/spf13/cobra"
)

// An inviter whose computer holds a team's key may say, when making an ID
// invitation, that the person it issues is to be admitted to that team
// (docs/id-certificates.md, "A person's address at issuance"). The invitation
// conveys no membership and its issuer is told nothing: the instruction stays
// in the founder home, and the holder of the team's key there, the wake
// service, carries it out once.

const (
	inviteAdmissionsDir = "invite-admissions"

	inviteAdmissionWaiting  = "waiting"
	inviteAdmissionAdmitted = "admitted"
	inviteAdmissionEnded    = "ended"
)

// inviteAdmission is one such instruction, and what came of it.
type inviteAdmission struct {
	InvitationID string `json:"invitation_id"`
	Issuer       string `json:"issuer"`
	Domain       string `json:"domain"`
	TeamID       string `json:"team_id"`
	Inviter      string `json:"inviter"`
	// Name is the name the inviter proposed.
	Name      string `json:"name"`
	ExpiresAt string `json:"expires_at"`
	State     string `json:"state"`
	// PersonID is the one ID it admits: the first the issuer showed as
	// issued, kept before anything is signed for them.
	PersonID string `json:"did_aw,omitempty"`
	// Address is the address they were admitted under, whose name they may
	// have chosen in place of the inviter's.
	Address       string `json:"address,omitempty"`
	CertificateID string `json:"certificate_id,omitempty"`
	// Reason says why an ended instruction admitted nobody.
	Reason string `json:"reason,omitempty"`
}

func inviteAdmissionFile(home, invitationID string) awconfig.RecoveryFile {
	return awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: home}, Name: filepath.Join(inviteAdmissionsDir, invitationID+".json")}
}

func (a *inviteAdmission) keep(home string) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return inviteAdmissionFile(home, a.InvitationID).Write(raw)
}

// readInviteAdmission is home's instruction for an invitation, nil for none.
func readInviteAdmission(home, invitationID string) (*inviteAdmission, error) {
	raw, err := inviteAdmissionFile(home, invitationID).ReadBounded(idInviteMaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var a inviteAdmission
	if err := json.Unmarshal(raw, &a); err != nil || a.InvitationID != invitationID {
		return nil, fmt.Errorf("the instruction kept for invitation %s is unreadable", invitationID)
	}
	return &a, nil
}

// waitingInviteAdmissions are home's instructions still to be carried out.
func waitingInviteAdmissions(home string) (waiting []*inviteAdmission, errs error) {
	entries, err := os.ReadDir(filepath.Join(home, inviteAdmissionsDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok {
			continue
		}
		a, err := readInviteAdmission(home, id)
		if err != nil {
			errs = errors.Join(errs, err)
		} else if a != nil && a.State == inviteAdmissionWaiting {
			waiting = append(waiting, a)
		}
	}
	return waiting, errs
}

// lockInviteAdmissions is held while an instruction is carried out or
// withdrawn, so that a withdrawn one admits nobody afterwards.
func lockInviteAdmissions(home string) (io.Closer, error) {
	return awconfig.LockExclusive(filepath.Join(home, inviteAdmissionsDir+".lock"))
}

// foundingOf is the founding's home of p, when p is the person signed in here
// and founded domain. Their key there signs with nobody at the keyboard,
// which an instruction carried out later needs.
func foundingOf(p *personSelection, domain string) string {
	selection, err := personlocal.Selected()
	if err != nil || selection.Kind != "founder" || selection.Domain != domain || selection.ID != strings.TrimSpace(p.ID) {
		return ""
	}
	return selection.Home
}

// teamToAdmitTo checks, before an invitation is made, that this computer can
// admit to team later: the inviter founded domain here, their home holds the
// team's key, and the team has no powers.
func teamToAdmitTo(ctx context.Context, p *personSelection, domain, team string, resolver awid.TXTResolver) (home, teamID string, err error) {
	if teamID = strings.TrimSpace(team); !strings.Contains(teamID, ":") {
		teamID = awid.BuildTeamID(domain, teamID)
	}
	teamDomain, name, err := awid.ParseTeamID(teamID)
	if err != nil || teamDomain != domain {
		return "", "", usage("--team is a team of %s", domain)
	}
	if home = foundingOf(p, domain); home != "" {
		held, err := orgcreate.HeldTeams(home)
		if err != nil {
			return "", "", err
		}
		for _, one := range held {
			if one.Home == home && one.TeamID == teamID {
				plan, err := orgRecordAtPin(ctx, resolver, domain, one.Registry)
				if err != nil {
					return "", "", err
				}
				return home, teamID, teamWithoutPowers(plan, seatBindingTeam{ID: teamID, Namespace: domain, Name: name})
			}
		}
	}
	return "", "", refuse("team_key_not_here", "this computer cannot admit anybody to %s by itself: that takes the person who founded %s, signed in, on the computer that holds the team's key. Invite without --team, and admit them with `aweb team invite` once they have enrolled", teamID, domain)
}

// carryOutInvitations admits the people whose invitations home's founder made
// for a team, once each is issued and has an address. The round that calls it
// also answers the machines that wait for the team's key, so an issuer or a
// registry that does not answer is waited for once, and then left alone for
// every invitation of that issuer.
func (h *teamKeyHolder) carryOutInvitations(ctx context.Context, home string) error {
	waiting, errs := waitingInviteAdmissions(home)
	for _, a := range waiting {
		pause, away := h.invited[a.InvitationID], h.invited[a.Issuer]
		if now := time.Now(); now.Before(pause.until) || now.Before(away.until) {
			continue
		}
		done, err := h.carryOut(ctx, home, a.InvitationID)
		errs = errors.Join(errs, err)
		// A request that got no answer, the issuer's or the registry's.
		var unanswered *url.Error
		if errors.As(err, &unanswered) {
			h.invited[a.Issuer] = away.longer()
			continue
		}
		delete(h.invited, a.Issuer)
		if done {
			delete(h.invited, a.InvitationID)
			continue
		}
		h.invited[a.InvitationID] = pause.longer()
	}
	return errs
}

// carryOut takes one instruction as far as it goes now, and reports whether
// it is over, which it is only once that is kept. The founder's key is used for one thing: reading their own
// invitation.
func (h *teamKeyHolder) carryOut(ctx context.Context, home, invitationID string) (done bool, err error) {
	lock, err := lockInviteAdmissions(home)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	a, err := readInviteAdmission(home, invitationID)
	if err != nil {
		return false, err
	}
	if a == nil || a.State != inviteAdmissionWaiting {
		return true, nil
	}
	end := func(reason string) (bool, error) {
		a.State, a.Reason = inviteAdmissionEnded, reason
		if err := a.keep(home); err != nil {
			return false, err
		}
		h.logf("key holder: invitation %s admits nobody to %s: %s", a.InvitationID, a.TeamID, reason)
		return true, nil
	}
	expires, err := time.Parse(time.RFC3339, a.ExpiresAt)
	if err != nil {
		return false, err
	}
	if !time.Now().Before(expires) {
		return end("the invitation expired")
	}
	request, err := openFounderRequest(ctx, home, a.Domain, "read invitation "+a.InvitationID)
	if err != nil {
		return false, err
	}
	defer request.close()
	shown, err := showIssuanceInvitation(ctx, request, a.Issuer, a.InvitationID)
	if err != nil {
		return false, err
	}
	switch {
	case shown.State == "void" || shown.State == "expired":
		return end("the invitation is " + shown.State)
	case shown.State != "issued" || shown.Request == nil || shown.Address == "":
		return false, nil
	case a.PersonID != "" && a.PersonID != shown.Request.ID:
		return end("the issuer now says it issued another ID than " + a.PersonID)
	}
	domain, team, err := awid.ParseTeamID(a.TeamID)
	if err != nil {
		return false, err
	}
	// The inviter's standing and the team's powers are read when it admits:
	// both may have changed since the invitation.
	if err := request.checkMayStillInvite(ctx, h.resolver); err != nil {
		return endOrAgain(err, end)
	}
	plan, err := orgRecordAtPin(ctx, h.resolver, domain, request.selected.record.RegistryURL)
	if err != nil {
		return false, err
	}
	if err := teamWithoutPowers(plan, seatBindingTeam{ID: a.TeamID, Namespace: domain, Name: team}); err != nil {
		return endOrAgain(err, end)
	}
	if a.PersonID == "" {
		a.PersonID = shown.Request.ID
		if err := a.keep(home); err != nil {
			return false, err
		}
	}
	source := founderTeamController(home, h.resolver)
	before, err := certificateGiven(ctx, source, domain, team, a.PersonID)
	switch {
	case err != nil:
		return false, err
	case before != nil && before.RevokedAt != "":
		return end("they were already admitted, and taken out of the team since")
	case before != nil:
		a.CertificateID = before.CertificateID
	default:
		invited, err := inviteToTeam(ctx, teamInviteRequest{Recipient: a.PersonID, HumanDomain: a.Domain, Team: a.TeamID}, h.resolver, source)
		if err != nil {
			return false, err
		}
		a.CertificateID = invited.CertificateID
	}
	a.State, a.Address = inviteAdmissionAdmitted, shown.Address
	if err := a.keep(home); err != nil {
		return false, err
	}
	h.logf("key holder: admitted %s to %s on invitation %s, made for %s", a.Address, a.TeamID, a.InvitationID, a.Name)
	return true, nil
}

// endOrAgain ends an instruction that a check refused, and leaves one whose
// check could not be made to be tried again.
func endOrAgain(err error, end func(string) (bool, error)) (bool, error) {
	var refused *refusal
	if errors.As(err, &refused) {
		return end(refused.Error())
	}
	return false, err
}

// certificateGiven is the certificate that team gave the person id, current or
// revoked, nil for none, read with the team's key. The issuer issued the ID on
// the invitation, so one there is from this instruction, in a round that did
// not get to keep it, or from the inviter's own hand since.
func certificateGiven(ctx context.Context, source teamControllerSource, domain, team, id string) (*awid.RegistryCertificate, error) {
	controller, _, release, err := source(ctx, domain, team)
	if err != nil {
		return nil, err
	}
	defer release()
	listed, err := controller.registry.ListCertificates(ctx, controller.pin, domain, team, false, controller.key)
	if err != nil {
		return nil, err
	}
	var found *awid.RegistryCertificate
	for i, one := range listed {
		if one.MemberDIDAW == id && (found == nil || one.RevokedAt == "") {
			found = &listed[i]
		}
	}
	return found, nil
}

// memberOrNone reads a registry's answer for one member: nobody of that name,
// or a private team that the asker is not in yet, is none.
func memberOrNone(member *awid.TeamMemberReference, err error) (*awid.TeamMemberReference, error) {
	if code, ok := awid.HTTPStatusCode(err); ok && (code == http.StatusNotFound || code == http.StatusForbidden) {
		return nil, nil
	}
	return member, err
}

var (
	// enrolAdmissionWait is how long an enrolment waits for the inviter's
	// computer to admit the person, which asks the issuer at least once in
	// keyHolderRests.
	enrolAdmissionWait = 2 * keyHolderRests
	enrolAdmissionAsks = keyHolderAsks
)

// joinInvitedTeam waits for the team the invitation names to have the person
// admitted, and joins and connects them. The code's word for the team admits
// nobody: the registry says whether they are in it.
func joinInvitedTeam(ctx context.Context, in idEnrollInput, p *personSelection, inv idInvitation, out idEnrollOutput) (idEnrollOutput, error) {
	out.Team = &idEnrollTeam{TeamID: inv.Team}
	domain, team, err := awid.ParseTeamID(inv.Team)
	if err != nil {
		return out, err
	}
	_, name, err := parseAddress(out.Address)
	if err != nil {
		return out, err
	}
	request, err := openPersonRequest(ctx, p, "read whether you are in "+inv.Team)
	if err != nil {
		return out, err
	}
	record, sign := request.selected.record, request.sign
	registry, err := registrysel.Client(in.Resolver, record.RegistryURL)
	if err != nil {
		request.close()
		return out, err
	}
	var member *awid.TeamMemberReference
	told, until := false, time.Now().Add(enrolAdmissionWait)
	for {
		member, err = memberOrNone(registry.ResolveTeamMemberWithSigner(ctx, record.RegistryURL, domain, team, name, record.DIDKey, sign))
		if member != nil || time.Until(until) <= enrolAdmissionAsks {
			break
		}
		if !told {
			fmt.Fprintf(personOutput(p), "Waiting for the computer of the person who invited you to admit you to %s.\n", inv.Team)
			told = true
		}
		select {
		case <-ctx.Done():
			request.close()
			return out, ctx.Err()
		case <-time.After(enrolAdmissionAsks):
		}
	}
	request.close()
	if member == nil {
		// Whatever the last read failed on, the next run reads it again.
		out.WaitingFor = "team_admission"
		return out, nil
	}
	code, err := encodeTeamInvitation(teamInvitation{
		V: 1, TeamID: inv.Team, RegistryURL: record.RegistryURL, CertificateID: member.CertificateID, MemberDIDAW: out.ID, MemberDomain: inv.Domain,
	})
	if err != nil {
		return out, err
	}
	if _, err := executeTeamJoin(ctx, p, code, in.Resolver); err != nil {
		return out, err
	}
	out.Team.Joined = true
	out.Team.Connected = connectJoined(ctx, p, "", inv.Team, in.Resolver, personOutput(p))
	return out, nil
}

func newIDInviteWithdrawTeamCommand() *cobra.Command {
	var domain, human, humanDomain string
	cmd := &cobra.Command{
		Use:   "withdraw-team INVITATION_ID",
		Short: "Stop your computer admitting the person you invited to a team",
		Long: "Withdraw what --team asked for when you made INVITATION_ID: the person it issues\n" +
			"is not admitted to the team. The invitation itself stands, and they still get\n" +
			"their ID. Somebody already admitted stays in the team until you remove them.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(humanDomain) == "" {
				humanDomain = domain
			}
			person, err := selectPerson(cmd, human, humanDomain)
			if err != nil {
				return err
			}
			out, err := withdrawInviteAdmission(person, args[0])
			if err != nil {
				return err
			}
			return printOutput(cmd, out, func(v any) string {
				a := v.(*inviteAdmission)
				return fmt.Sprintf("Withdrawn: nobody is admitted to %s on invitation %s. The invitation still issues an ID.\n", a.TeamID, a.InvitationID)
			})
		},
	}
	cmd.Flags().StringVar(&domain, "domain", "", "The domain the invitation is for")
	addPersonFlags(cmd, &human, &humanDomain, "Withdraw")
	return cmd
}

func withdrawInviteAdmission(p *personSelection, invitationID string) (*inviteAdmission, error) {
	if !invitationIDPattern.MatchString(invitationID) {
		return nil, usage("%q is not an invitation ID", invitationID)
	}
	nothing := refuse("nothing_to_withdraw", "this computer is not asked to admit anybody on invitation %s", invitationID)
	home := foundingOf(p, awconfig.NormalizeDomain(p.Domain))
	if home == "" {
		return nil, nothing
	}
	lock, err := lockInviteAdmissions(home)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	a, err := readInviteAdmission(home, invitationID)
	if err != nil {
		return nil, err
	}
	if a == nil || a.State == inviteAdmissionEnded {
		return nil, nothing
	}
	if a.State == inviteAdmissionAdmitted {
		return nil, refuse("already_admitted", "%s was already admitted to %s; to take them out, run `aweb id team remove-member`", a.Address, a.TeamID)
	}
	a.State, a.Reason = inviteAdmissionEnded, "the inviter withdrew it"
	return a, a.keep(home)
}
