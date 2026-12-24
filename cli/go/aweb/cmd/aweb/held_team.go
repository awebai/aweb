package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// A person whose key their service holds has no record or key on this
// computer, so nothing here can sign as them. What `aweb spawn` reads and
// does as the person, a member of the team their agent joins, the service
// does for them in their signed-in session (founderauth, held_team.go):
// their own certificate of the team, the team's roster, and the invitation
// of an agent they issued. The team's server record needs nobody's
// signature. Each command below is the held person's branch of the command
// a person whose key is here runs with that key.

// heldSignIn opens the selected sign-in when it is the one of the person id
// and domain name, or of whoever is selected when they name none, and the
// service holds that person's key. It answers nil for anyone else: the
// command then goes on with the key on this computer.
func heldSignIn(ctx context.Context, id, domain string, resolver awid.TXTResolver) (*founderauth.Profile, personlocal.Selection, error) {
	selection, err := personlocal.Selected()
	if err != nil {
		return nil, selection, nil
	}
	id, domain = strings.TrimSpace(id), awconfig.NormalizeDomain(domain)
	if (id != "" && id != selection.ID) || (domain != "" && domain != selection.Domain) {
		return nil, selection, nil
	}
	// A sign-in another call holds is waited for, as a person's custody is.
	held, err := whileHeld(ctx, personCustodyHeld, func() (*founderauth.Profile, error) {
		return founderauth.OpenHeld(selection, resolver)
	})
	if founderauth.IsNotHeld(err) {
		return nil, selection, nil
	}
	return held, selection, err
}

// heldTeamRegistry is the registry of domain's teams for a held person, who
// has no installed membership to pin it: the one the domain's _awid record
// names, else the given one, else the person's own, as a person's first
// read of a certificate chooses it (fetchPersonCertificate).
func heldTeamRegistry(ctx context.Context, resolver awid.TXTResolver, selection personlocal.Selection, domain, given string) (string, error) {
	named := strings.TrimSpace(given)
	if named == "" {
		named = selection.Registry
	}
	pin, err := registrysel.DomainRegistry(ctx, resolver, domain, named)
	if err != nil {
		return "", err
	}
	if given = strings.TrimSpace(given); given != "" && !awid.SameRegistryOrigin(given, pin) {
		return "", fmt.Errorf("%s names the registry %s, not the given %s", awid.AWIDTXTName(domain), pin, given)
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
		return "", err
	}
	return pin, nil
}

// hostedTeam reports whether domain is an organisation selection's service
// made: one label under the domain it issues IDs under. The service holds
// the keys of such an organisation's teams.
func hostedTeam(selection personlocal.Selection, domain string) bool {
	label, under := strings.CutSuffix(awconfig.NormalizeDomain(domain), "."+awconfig.NormalizeDomain(selection.Domain))
	return selection.Kind == "hosted" && under && label != "" && !strings.Contains(label, ".")
}

// heldTeamExport is `fetch-cert --export` for the held person: their
// certificate of domain/team, given by the service and proved current at the
// team's registry (founderauth.CurrentMembership), written to path as the
// membership artifact. Nothing is installed.
func heldTeamExport(ctx context.Context, held *founderauth.Profile, selection personlocal.Selection, domain, team, certificateID, registry, path string, resolver awid.TXTResolver, write func(string, []byte) error) (teamExportCertOutput, error) {
	var none teamExportCertOutput
	team, domain = strings.ToLower(strings.TrimSpace(team)), awconfig.NormalizeDomain(domain)
	if team == "" {
		return none, usage("--team is required")
	}
	if domain == "" {
		return none, usage("--namespace is required")
	}
	path, err := checkExportPath(path)
	if err != nil {
		return none, err
	}
	pin, err := heldTeamRegistry(ctx, resolver, selection, domain, registry)
	if err != nil {
		return none, err
	}
	teamID := awid.BuildTeamID(domain, team)
	certificate, served, err := held.CurrentMembership(ctx, pin, teamID)
	if err != nil {
		return none, heldRefusal(err)
	}
	if certificateID = strings.TrimSpace(certificateID); certificateID != "" && certificateID != certificate.CertificateID {
		return none, refuse("member_mismatch", "your current certificate of %s is %s, not %s", teamID, certificate.CertificateID, certificateID)
	}
	request := membershipRequest{domain: domain, team: team, teamID: teamID, certificateID: certificate.CertificateID, registry: pin}
	return writePersonMembershipHandback(&personSelection{ID: selection.ID, Domain: selection.Domain, retained: &selection}, request,
		&personCertificate{registry: pin, cert: certificate, header: served}, path, write)
}

// heldRefusal carries the code of a refusal of the held person's sign-in or
// of their service to the command's answer.
func heldRefusal(err error) error {
	var refused *founderauth.Error
	if errors.As(err, &refused) && refused.Code != "" {
		return withErrorCode(refused.Code, err)
	}
	return err
}

// heldTeamMembers is `id team members` for the held person: the roster the
// service reads as them, a member of the team. A private team's roster is
// the service's word here, since only a member's key reads it; what it
// decides is the names taken in the team, which the team's service holds
// an agent to when it joins.
func heldTeamMembers(ctx context.Context, held *founderauth.Profile, selection personlocal.Selection, teamID, registry string, includeRevoked bool, resolver awid.TXTResolver) (teamMembersOutput, error) {
	var none teamMembersOutput
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil || awid.BuildTeamID(domain, name) != teamID {
		return none, usage("--team-id must be a canonical team ID, name:domain")
	}
	pin, err := heldTeamRegistry(ctx, resolver, selection, domain, registry)
	if err != nil {
		return none, err
	}
	rows, err := held.HeldMembers(ctx, teamID)
	if err != nil {
		return none, heldRefusal(err)
	}
	if !includeRevoked {
		current := rows[:0]
		for _, row := range rows {
			if row.RevokedAt == "" {
				current = append(current, row)
			}
		}
		rows = current
	}
	out := teamMembers(teamID, rows)
	nameKinds(ctx, out.Members, pin, resolver)
	return out, nil
}

// anonymousTeamRead reads the team with no member's signature: a public
// team answers, and a private one refuses, which readTeamServerWith takes
// as the sign to establish the team's key from its controller-signed key
// act instead.
func anonymousTeamRead(domain, team string) teamRead {
	return func(ctx context.Context, client *awid.RegistryClient, pin string) (*awid.RegistryTeam, error) {
		return client.GetTeam(ctx, pin, domain, team, ed25519.PrivateKey(nil))
	}
}

// heldTeamShowServer is show-server for the held person: the team's server
// record at the team's registry, verified under the team's current key. The
// record and the key act that proves the key are public, so nothing is
// asked of the service.
func heldTeamShowServer(ctx context.Context, selection personlocal.Selection, nameFlag, namespace string, resolver awid.TXTResolver) (teamServerOutput, error) {
	var none teamServerOutput
	name, err := teamName(nameFlag)
	if err != nil {
		return none, err
	}
	domain, err := normalizeNamespaceDomain(namespace)
	if err != nil {
		return none, err
	}
	teamID := awid.BuildTeamID(domain, name)
	pin, err := heldTeamRegistry(ctx, resolver, selection, domain, "")
	if err != nil {
		return none, err
	}
	verified, err := readTeamServerWith(ctx, resolver, pin, domain, name, teamID, anonymousTeamRead(domain, name))
	var missing *teamServerRecordMissing
	if errors.As(err, &missing) {
		return none, withErrorClassification("team_server_record_missing", err)
	}
	if err != nil {
		return none, err
	}
	return teamServerResult("verified", teamID, pin, verified), nil
}

// heldInvitePoll is how often a held person's invitation is read while the
// service makes it.
var heldInvitePoll = time.Second

// heldAgentInvite is `team invite-agent` for the held person: the service
// mints the invitation of the agent as them, a member of the team, where
// their own client would sign the mint. The team's server record must name
// exactly the service the invitation is for. The service answers the token
// once, when asked, and the invitation without it when it is made: the two
// together are the team server's answer to the mint, held to the same
// checks as a mint this client signs. The token is written to the new file
// at req.Out, mode 0600, and never printed.
func heldAgentInvite(ctx context.Context, held *founderauth.Profile, selection personlocal.Selection, req agentInviteRequest, resolver awid.TXTResolver) (agentInviteOutput, error) {
	var none agentInviteOutput
	teamID := strings.TrimSpace(req.Team)
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil || awid.BuildTeamID(domain, name) != teamID {
		return none, usage("--team must be a canonical team ID, name:domain")
	}
	out := strings.TrimSpace(req.Out)
	if out == "" {
		return none, usage("--out is required: the new file the invitation is written to")
	}
	// The service signs as the person only what the person's request names,
	// the agent's name in the team included: it signs no invitation whose
	// name the agent picks later.
	if strings.TrimSpace(req.Name) == "" {
		return none, usage("--name is required: aweb signs for you only an invitation that names the agent in %s", teamID)
	}
	base, err := checkServiceBase(req.Service)
	if err != nil {
		return none, err
	}
	file, err := prepareInvitationFile(out)
	if err != nil {
		return none, err
	}
	defer file.discard()
	prepared, err := preparedAgent(req.Request, req.Response)
	if err != nil {
		return none, err
	}
	mint, err := agentinvitation.BuildMint(prepared, agentinvitation.MintOptions{AliasHint: req.Name})
	if err != nil {
		return none, usage("%v", err)
	}
	pin, err := heldTeamRegistry(ctx, resolver, selection, domain, "")
	if err != nil {
		return none, err
	}
	if _, err := verifyTeamServerRead(ctx, resolver, pin, domain, name, teamID, base, anonymousTeamRead(domain, name)); err != nil {
		return none, err
	}
	subject := prepared.Subject()
	asked, err := held.AskAgentInvitation(ctx, teamID, mint.Body())
	if err != nil {
		var refused *founderauth.Error
		if errors.As(err, &refused) && refused.Code == "already_asking" {
			return none, refuse("already_asking", "an earlier invitation of agent %s to %s is still being made, and its token cannot be given again; run the same command again once it has settled", subject.ID, teamID)
		}
		return none, heldRefusal(err)
	}
	token := asked.Token
	for asked.State == "pending" {
		timer := time.NewTimer(heldInvitePoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return none, refuse("invitation_pending", "the invitation of agent %s to %s was not made in time; run the same command again", subject.ID, teamID)
		case <-timer.C:
		}
		if asked, err = held.AgentInvitationAsked(ctx, teamID, asked.ID); err != nil {
			return none, heldRefusal(err)
		}
	}
	if asked.State == "refused" {
		return none, refuse(asked.Code, "the invitation of agent %s to %s was refused (%s); nothing was written", subject.ID, teamID, asked.Code)
	}
	// The team server's answer to the mint, with the token this client was
	// given put back.
	parsed, err := awid.ParseHostedInvitationToken(token)
	invalid := refuse("invitation_answer_invalid", "the service's answer is not an agent invitation this client knows; nothing was written")
	if err != nil {
		return none, invalid
	}
	answer, err := awid.DecodeJSONObject(asked.Invitation)
	if err != nil {
		return none, invalid
	}
	if _, has := answer["token"]; has {
		return none, invalid
	}
	answer["token"], answer["token_prefix"] = parsed.Encoded(), parsed.DiagnosticPrefix()
	body, err := json.Marshal(answer)
	if err != nil {
		return none, invalid
	}
	reply, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationMint, 200, body)
	if err != nil {
		return none, invalid
	}
	return commitAgentInvitation(file, reply, req, prepared, teamID, base, out)
}
