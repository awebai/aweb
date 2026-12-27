package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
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
	held, err := openHeldSignIn(ctx, selection, resolver)
	return held, selection, err
}

// openHeldSignIn opens the sign-in selection, selected or not, or answers nil
// where the service does not hold that person's key.
func openHeldSignIn(ctx context.Context, selection personlocal.Selection, resolver awid.TXTResolver) (*founderauth.Profile, error) {
	// A sign-in another call holds is waited for, as a person's custody is.
	held, err := whileHeld(ctx, personCustodyHeld, func() (*founderauth.Profile, error) {
		return founderauth.OpenHeld(selection, resolver)
	})
	if founderauth.IsNotHeld(err) {
		return nil, nil
	}
	return held, err
}

// heldTeamExport is `fetch-cert --export` for the held person: their
// certificate of domain/team, given by the service and proved current at the
// team's registry (founderauth.CurrentMembership), written to path as the
// membership artifact. Nothing is installed.
func heldTeamExport(ctx context.Context, held *founderauth.Profile, selection personlocal.Selection, domain, team, certificateID, registry, path string, resolver awid.TXTResolver, write func(string, []byte) error) (teamExportCertOutput, error) {
	var none teamExportCertOutput
	request, err := membershipTarget(domain, team, registry)
	if err != nil {
		return none, err
	}
	if path, err = checkExportPath(path); err != nil {
		return none, err
	}
	pin, err := teamRegistryFor(ctx, resolver, request.domain, request.registry, selection.Registry)
	if err != nil {
		return none, err
	}
	certificate, served, err := held.CurrentMembership(ctx, pin, request.teamID)
	if err != nil {
		return none, heldRefusal(err)
	}
	if certificateID = strings.TrimSpace(certificateID); certificateID != "" && certificateID != certificate.CertificateID {
		return none, refuse("member_mismatch", "your current certificate of %s is %s, not %s", request.teamID, certificate.CertificateID, certificateID)
	}
	request.certificateID, request.registry = certificate.CertificateID, pin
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
	pin, err := teamRegistryFor(ctx, resolver, domain, registry, selection.Registry)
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

// heldInstalledApps is `plugin installed` for p when their service holds
// their key: the apps of a team they are in, read by the service as them.
func heldInstalledApps(ctx context.Context, p *personSelection, teamID string) (out pluginInstalledOutput, held bool, err error) {
	profile, _, err := heldSignIn(ctx, p.ID, p.Domain, teamServiceResolver)
	if err != nil || profile == nil {
		return out, false, err
	}
	defer profile.Close()
	if teamID = strings.TrimSpace(teamID); teamID == "" {
		if teamID, err = heldAppsTeam(ctx, profile); err != nil {
			return out, true, heldRefusal(err)
		}
	}
	apps, err := profile.HeldTeamApps(ctx, teamID)
	if err != nil {
		return out, true, heldRefusal(err)
	}
	return pluginInstalledOutput{TeamID: teamID, Apps: apps}, true, nil
}

// heldAppsTeam is the team whose apps are listed when none is named: the held
// person's one team. One in several gets the whole command for each.
func heldAppsTeam(ctx context.Context, held *founderauth.Profile) (string, error) {
	teams, err := heldTeams(ctx, held)
	var refused *founderauth.Error
	switch {
	case errors.As(err, &refused) && slices.Contains([]string{"signed_out", "session_gone", "expired", "consumed"}, refused.Code):
		return "", err // it says how to sign in again
	case err != nil:
		return "", withErrorCode("teams_unread", &plainRefusal{text: "We couldn't check which teams you belong to. Try again in a moment.", err: err})
	case len(teams) == 0:
		return "", refuse("no_team_membership", "You haven't joined a team yet. Ask an administrator of your organization to invite you to one.")
	case len(teams) == 1:
		return teams[0], nil
	}
	text := "You belong to several teams. Run the command for the team whose apps you want to see.\n"
	for _, team := range teams {
		text += "\n  aweb plugin installed --team-id " + shellQuoteIfNeeded(team)
	}
	return "", refuse("team_unnamed", "%s", text)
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
	pin, err := teamRegistryFor(ctx, resolver, domain, "", selection.Registry)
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
// service makes it, and heldInviteLimit how long in all: it leaves the
// command's reads their share of the 30 s a start gives it (the framework's
// NATIVE_TIMEOUT_MS). An invitation not made by then is refused as
// invitation_pending, and the command asks nothing more.
var (
	heldInvitePoll  = time.Second
	heldInviteLimit = 20 * time.Second
)

// heldAgentInvite is `team invite-agent` for the held person: the service
// mints the invitation of the agent as them, a member of the team, where
// their own client would sign the mint. The team's server record must name
// exactly the service the invitation is for. The service answers the token
// once, when asked, and the invitation without it when it is made: the two
// together are the team server's answer to the mint, held to the same
// checks as a mint this client signs. The token is written to the new file
// m names, mode 0600, and never printed.
func heldAgentInvite(ctx context.Context, held *founderauth.Profile, selection personlocal.Selection, m *agentMint, resolver awid.TXTResolver) (agentInviteOutput, error) {
	var none agentInviteOutput
	// The service signs as the person only what the person's request names,
	// the agent's name in the team included: it signs no invitation whose
	// name the agent picks later.
	if m.name == "" {
		return none, usage("--name is required: aweb signs for you only an invitation that names the agent in %s", m.teamID)
	}
	pin, err := teamRegistryFor(ctx, resolver, m.domain, "", selection.Registry)
	if err != nil {
		return none, err
	}
	if _, err := verifyTeamServerRead(ctx, resolver, pin, m.domain, m.team, m.teamID, m.base, anonymousTeamRead(m.domain, m.team)); err != nil {
		return none, err
	}
	subject := m.prepared.Subject()
	asked, err := held.AskAgentInvitation(ctx, m.teamID, m.request.Body())
	if err != nil {
		var refused *founderauth.Error
		if errors.As(err, &refused) && refused.Code == "already_asking" {
			return none, refuse("already_asking", "an earlier invitation of agent %s to %s is still being made, and its token cannot be given again; run the same command again once it has settled", subject.ID, m.teamID)
		}
		return none, heldRefusal(err)
	}
	token := asked.Token
	waiting, done := context.WithTimeout(ctx, heldInviteLimit)
	defer done()
	late := refuse("invitation_pending", "the invitation of agent %s to %s was not made in time; run the same command again", subject.ID, m.teamID)
	for asked.State == "pending" {
		timer := time.NewTimer(heldInvitePoll)
		select {
		case <-waiting.Done():
			timer.Stop()
			return none, late
		case <-timer.C:
		}
		if asked, err = held.AgentInvitationAsked(waiting, m.teamID, asked.ID); err != nil {
			if waiting.Err() != nil {
				return none, late
			}
			return none, heldRefusal(err)
		}
	}
	if asked.State == "refused" {
		return none, refuse(asked.Code, "the invitation of agent %s to %s was refused (%s); nothing was written", subject.ID, m.teamID, asked.Code)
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
	return m.commit(reply)
}
