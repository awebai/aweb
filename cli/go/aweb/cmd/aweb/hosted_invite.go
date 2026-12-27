package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// hostedInviteRequest is a hosted team's address invitation, minted by a
// person who holds the organisation's admission authority through their
// membership of AdmissionTeam, into Team, which invitedTeam completes.
type hostedInviteRequest struct {
	Address, Team, Name, Service, AdmissionTeam string
}

type hostedInviteOutput struct {
	Status     string `json:"status"`
	InviteID   string `json:"invite_id"`
	TeamID     string `json:"team_id"`
	Address    string `json:"address"`
	AliasHint  string `json:"alias_hint,omitempty"`
	ExpiresAt  string `json:"expires_at"`
	Invitation string `json:"invitation"`
	Service    string `json:"service"`
	// Replaced is whether an earlier invitation of theirs stopped working.
	Replaced bool `json:"replaced,omitempty"`
	// IssuesIDs is whether the invitation gives an ID to somebody who has
	// none, when the service says: an inviter may admit people and not be one
	// who gives out IDs.
	IssuesIDs *bool `json:"issues_ids,omitempty"`
}

// hostedInviteClaim is the part of the service's claim the CLI checks and
// shows; the service never returns the address.
type hostedInviteClaim struct {
	InviteID      string  `json:"invite_id"`
	TeamID        string  `json:"team_id"`
	SubjectKind   string  `json:"subject_kind"`
	IdentityScope string  `json:"identity_scope"`
	AliasHint     *string `json:"alias_hint"`
	ExpiresAt     string  `json:"expires_at"`
	Token         string  `json:"token"`
	IssuesIDs     *bool   `json:"issues_ids"`
}

// executeHostedInvite mints req's invitation at the team's hosted service as
// the selected person p. It signs through p's custody, with p's
// membership of the admission team (its certificate and p's chain), after
// finding the service the membership's team server record names. An
// invitation already outstanding is replaced, once: the service keeps only
// its token's digest, so nobody can be given it again. show is where the
// inviter reads that the organisation gives an ID, before they sign.
func executeHostedInvite(ctx context.Context, p *personSelection, req hostedInviteRequest, resolver awid.TXTResolver, show io.Writer) (hostedInviteOutput, error) {
	var none hostedInviteOutput
	personDomain := awconfig.NormalizeDomain(p.Domain)
	if !strings.Contains(req.Team, ":") {
		person, err := loadHumanParent(personDomain, strings.TrimSpace(p.ID))
		if err != nil {
			return none, err
		}
		if req.Team, err = invitedTeam(person, strings.TrimSpace(req.Team), strings.TrimSpace(req.AdmissionTeam)); err != nil {
			return none, err
		}
	}
	told, err := agentinvitation.TellIDIssue(show, req.Team)
	if err != nil {
		return none, usage("%v", err)
	}
	mint, err := agentinvitation.BuildMemberInvitation(req.Team, req.Address, req.Name, nil, false, told)
	if err != nil {
		return none, usage("%v", err)
	}
	teamDomain, _, _ := awid.ParseTeamID(strings.TrimSpace(req.Team))
	teamID := strings.TrimSpace(req.Team)
	admission := strings.TrimSpace(req.AdmissionTeam)
	if admission == "" {
		admission = awid.BuildTeamID(teamDomain, "admin")
	}
	if domain, _, err := awid.ParseTeamID(admission); err != nil || domain != teamDomain {
		return none, usage("--admission-team must be a team of %s, the invited team's organisation", teamDomain)
	}
	custody, err := openPersonCustody(ctx, p)
	if err != nil {
		return none, err
	}
	defer custody.close()
	selected, err := loadHumanParent(personDomain, strings.TrimSpace(p.ID))
	if err != nil {
		return none, err
	}
	record := selected.record
	membership, err := readPersonMembership(selected, admission)
	if err != nil {
		return none, err
	}
	if err := checkGivenService(req.Service, record.StableID, membership); err != nil {
		return none, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, membership.domain, membership.pin); err != nil {
		return none, err
	}
	session, err := custody.session(p, selected)
	if err != nil {
		return none, err
	}
	session.operation = "invite " + strings.ToLower(strings.TrimSpace(req.Address)) + " to " + teamID + " as " + membership.cert.Alias + " of " + membership.teamID
	session.watchSignals()
	defer session.close()
	sign := personSigner(session, personDomain, selected)
	base, err := personTeamService(ctx, resolver, req.Service, record.StableID, membership, personTeamRead(membership, record.DIDKey, sign))
	if err != nil {
		return none, err
	}
	session.operation += " at " + base
	client, err := awid.NewWithInteractiveSigner(base, record.DIDKey, membership.cert, sign)
	if err != nil {
		return none, err
	}
	if err := client.SetIDChain(selected.chain); err != nil {
		return none, err
	}
	client.SetHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: awid.NewAPITransport()})
	post := func(mint agentinvitation.Request) (int, []byte, string, error) {
		answer, err := client.PostAgentInvitation(ctx, awid.MemberInvitationMint, mint.Body())
		if err != nil {
			return 0, nil, "", inviteUncertain(err)
		}
		var refused struct {
			Code string `json:"code"`
		}
		if answer.StatusCode() != http.StatusOK {
			_ = json.Unmarshal(answer.Body(), &refused)
		}
		if answer.StatusCode() >= http.StatusInternalServerError && refused.Code == "" {
			return 0, nil, "", inviteUncertain(fmt.Errorf("HTTP %d", answer.StatusCode()))
		}
		return answer.StatusCode(), answer.Body(), refused.Code, nil
	}
	status, body, code, err := post(mint)
	if err != nil {
		return none, err
	}
	replaced := code == "invitation_already_outstanding"
	if replaced {
		replacement, err := agentinvitation.BuildMemberInvitation(req.Team, req.Address, req.Name, nil, true, told)
		if err != nil {
			return none, err
		}
		if status, body, code, err = post(replacement); err != nil {
			return none, err
		}
	}
	if status != http.StatusOK {
		switch {
		case code == "invitation_already_accepted":
			return none, refuse(code, "they have already accepted an invitation to %s", teamID)
		case replaced && code == "invitation_already_outstanding":
			return none, refuse(code, "another admin already invited them to %s, and only that admin can send it again; ask them to, or wait until it expires", teamID)
		case status == http.StatusBadRequest && code == "malformed":
			// A service up to the release of 0.1.10 takes no request that says
			// that the inviter agreed to the ID. The request is not sent again
			// without it: the inviter was told that an ID is given.
			return none, refuse("service_older_than_client", "no invitation was made: the service is older than this aweb. Invite them in your browser, on the page of %s at %s", teamDomain, strings.TrimSuffix(base, "/api"))
		case status == http.StatusForbidden && foundedHere(teamDomain):
			return none, refuse("invite_by_id", "people are invited into %s, which is on your own domain, by their ID. Ask them to run these and send you what the second shows:\n\n  aweb auth login %s\n  aweb who\n\nThen run this, with what they sent and the name they will have in the team:\n\n  aweb team invite ID --human-domain DOMAIN --name NAME --team %s", teamID, strings.TrimSpace(req.Address), teamID)
		case code == "":
			code = "invitation_refused"
		}
		if text := serviceRefusalText(body); text != "" {
			return none, refuse(code, "%s", text)
		}
		return none, refuse(code, "the service refused the invitation (HTTP %d)", status)
	}
	var claim hostedInviteClaim
	if err := json.Unmarshal(body, &claim); err != nil {
		return none, fmt.Errorf("the service's invitation answer is unreadable: %w", err)
	}
	token, err := awid.ParseHostedInvitationToken(claim.Token)
	if err != nil || claim.TeamID != teamID || claim.SubjectKind != "person" || claim.IdentityScope != "global" || claim.InviteID == "" || !token.MatchesService(base) {
		return none, refuse("invitation_answer_invalid", "the service's answer is not an invitation of a person to %s at %s; nothing was given to anyone", teamID, base)
	}
	// The name the inviter proposes is part of the invitation: the answer must
	// carry it, as the global name it becomes (lowercased), and must not add
	// one the inviter did not propose.
	if !sameProposedName(strings.TrimSpace(req.Name), claim.AliasHint) {
		return none, refuse("invitation_answer_invalid", "the service's invitation to %s does not carry the name you gave; nothing was given to anyone", teamID)
	}
	out := hostedInviteOutput{Status: "invited", InviteID: claim.InviteID, TeamID: claim.TeamID, Address: strings.ToLower(strings.TrimSpace(req.Address)), ExpiresAt: claim.ExpiresAt, Invitation: token.Encoded(), Service: base, Replaced: replaced, IssuesIDs: claim.IssuesIDs}
	if claim.AliasHint != nil {
		out.AliasHint = *claim.AliasHint
	}
	return out, nil
}

// inviteUncertain is the error of an invitation the service may have made
// without its answer arriving, because of err.
func inviteUncertain(err error) error {
	return fmt.Errorf("the service's answer did not arrive, so the invitation may or may not have been made; run the same command again: %w", err)
}

// sameProposedName reports whether the service's alias hint is exactly the
// name the inviter proposes: both must be valid global member names
// (agentinvitation.GlobalName) and equal as the lowercase name they become;
// no requested name requires no hint at all.
func sameProposedName(requested string, hint *string) bool {
	if requested == "" {
		return hint == nil
	}
	if hint == nil {
		return false
	}
	want, ok := agentinvitation.GlobalName(requested)
	got, valid := agentinvitation.GlobalName(*hint)
	return ok && valid && got == want
}

func formatHostedInvite(v any) string {
	out := v.(hostedInviteOutput)
	var b strings.Builder
	// The first-run analysis, J29: the whole hand-off the invited person
	// needs, in the order they do it.
	until := out.ExpiresAt
	if at, err := time.Parse(time.RFC3339, out.ExpiresAt); err == nil {
		until = at.Local().Format("Mon 2 Jan 15:04 MST")
	}
	fmt.Fprintf(&b, "Invited %s to %s, until %s.\n", out.Address, out.TeamID, until)
	if out.AliasHint != "" {
		fmt.Fprintf(&b, "Their name will be %s, unless they choose another when they accept.\n", termtext.Line(out.AliasHint))
	}
	if out.Replaced {
		b.WriteString("The invitation they had before no longer works.\n")
	}
	if out.IssuesIDs != nil && !*out.IssuesIDs {
		domain, _, _ := awid.ParseTeamID(out.TeamID)
		fmt.Fprintf(&b, "You can invite people who already use aweb. To invite someone new, ask an admin of %s.\n", domain)
	}
	fmt.Fprintf(&b, "Send them this, privately; the invitation works only for %s:\n\n", out.Address)
	// Each command is shell-safe for the address (an address that starts
	// with a hyphen follows --), and they switch to the invited person, as
	// signing in alone can leave another in use and a bare join joins as
	// whoever is in use (aweb-expert-reviewer's return of PR 565, item 1).
	b.WriteString("  1. Install aweb.\n")
	fmt.Fprintf(&b, "  2. Run: %s\n", personlocal.AuthCommand("login", out.Address))
	fmt.Fprintf(&b, "  3. Run: %s\n", personlocal.AuthCommand("select", out.Address))
	b.WriteString("  4. Run: aweb team join\n     and paste this invitation when it asks:\n\n")
	fmt.Fprintf(&b, "%s\n", out.Invitation)
	return b.String()
}
