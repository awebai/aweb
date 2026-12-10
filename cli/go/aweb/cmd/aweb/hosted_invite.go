package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/registrysel"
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
}

// executeHostedInvite mints req's invitation at the team's hosted service as
// the selected person p. It signs once, through p's custody, with p's
// membership of the admission team (its certificate and p's chain), after
// finding the service the membership's team server record names. It never
// retries: the service does not mint a second invitation for an outstanding
// one, and keeps only the token's digest.
func executeHostedInvite(ctx context.Context, p *personSelection, req hostedInviteRequest, resolver awid.TXTResolver) (hostedInviteOutput, error) {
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
	mint, err := agentinvitation.BuildMemberInvitation(req.Team, req.Address, req.Name, nil)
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
	answer, err := client.PostAgentInvitation(ctx, awid.MemberInvitationMint, mint.Body())
	if err != nil {
		return none, fmt.Errorf("the invitation's mint has no confirmed result, and the service cannot give its token again. Before minting another, have an operator of %s check the organisation's member invitations (GET %s/v1/organisations/member-invitations lists them; DELETE %s/v1/organisations/member-invitations/{invite_id} revokes one; both as this same person): an outstanding one for this address must be revoked first: %w", base, base, base, err)
	}
	if answer.StatusCode() != http.StatusOK {
		var refused struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(answer.Body(), &refused)
		if refused.Code == "invitation_already_outstanding" {
			return none, refuse(refused.Code, "an invitation to %s for this address is outstanding and its token is not kept; revoke it through the organisation's member invitations at %s (DELETE %s/v1/organisations/member-invitations/{invite_id}, as this same person) or ask an operator of the service, then invite again", teamID, base, base)
		}
		if refused.Code == "" {
			refused.Code = "invitation_refused"
		}
		return none, refuse(refused.Code, "the service refused the invitation (HTTP %d)", answer.StatusCode())
	}
	var claim hostedInviteClaim
	if err := json.Unmarshal(answer.Body(), &claim); err != nil {
		return none, fmt.Errorf("the service's invitation answer is unreadable: %w", err)
	}
	token, err := awid.ParseHostedInvitationToken(claim.Token)
	if err != nil || claim.TeamID != teamID || claim.SubjectKind != "person" || claim.IdentityScope != "global" || claim.InviteID == "" || !token.MatchesService(base) {
		return none, refuse("invitation_answer_invalid", "the service's answer is not an invitation of a person to %s at %s; nothing was given to anyone", teamID, base)
	}
	// The name the inviter fixed is part of the invitation: the answer must
	// carry it, as the global name it becomes (lowercased), and must not add
	// one the inviter did not fix.
	if !sameFixedName(strings.TrimSpace(req.Name), claim.AliasHint) {
		return none, refuse("invitation_answer_invalid", "the service's invitation to %s does not carry the name you fixed; nothing was given to anyone", teamID)
	}
	out := hostedInviteOutput{Status: "invited", InviteID: claim.InviteID, TeamID: claim.TeamID, Address: strings.ToLower(strings.TrimSpace(req.Address)), ExpiresAt: claim.ExpiresAt, Invitation: token.Encoded(), Service: base}
	if claim.AliasHint != nil {
		out.AliasHint = *claim.AliasHint
	}
	return out, nil
}

// sameFixedName reports whether the service's alias hint is exactly the
// name the inviter fixed: both must be valid global member names
// (agentinvitation.GlobalName) and equal as the lowercase name they become;
// no requested name requires no hint at all, since the join takes any hint,
// even an empty one, as a fixed name.
func sameFixedName(requested string, hint *string) bool {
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
	fmt.Fprintf(&b, "Invited %s to %s at %s (until %s)\n", out.Address, out.TeamID, out.Service, out.ExpiresAt)
	if out.AliasHint != "" {
		fmt.Fprintf(&b, "  name in the team: %s\n", out.AliasHint)
	}
	fmt.Fprintf(&b, "Send this invitation to them privately; they join with `aweb team join`:\n%s\n", out.Invitation)
	return b.String()
}
