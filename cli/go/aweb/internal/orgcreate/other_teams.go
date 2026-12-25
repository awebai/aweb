package orgcreate

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/personmembership"
)

// takeUpOtherTeams puts on this computer the founder's membership of every
// team of the organisation that was made after its founding. Taking an
// organisation up from a copy of its keys must leave no team of theirs that
// this computer does not know. The registry names the teams to the founder's
// own key, so a copy older than a team misses nothing. It admits the founder
// to no team. A team that cannot be taken up is returned with why, and stops
// no other.
func (op *operation) takeUpOtherTeams(ctx context.Context, c *awid.RegistryClient, founderKey ed25519.PrivateKey) ([]TeamNotTakenUp, error) {
	s := op.state
	teams, err := c.ListTeams(ctx, s.Registry, s.Domain, founderKey)
	if err != nil {
		return nil, fmt.Errorf("the organisation is taken up, but its other teams could not be read, so run the same command again: %w", err)
	}
	founded := map[string]bool{}
	for _, team := range op.teams() {
		founded[team.name] = true
	}
	var not []TeamNotTakenUp
	for _, team := range teams {
		if founded[team.Name] {
			continue
		}
		if err := op.takeUpTeam(ctx, c, team, founderKey); err != nil {
			not = append(not, TeamNotTakenUp{TeamID: awid.BuildTeamID(s.Domain, team.Name), Reason: err.Error()})
		}
	}
	return not, nil
}

// takeUpTeam installs the founder's current certificate of team. A public team
// is listed to everybody, so having none of it is no failure. A private one is
// listed because their key is a member's, so there it is.
func (op *operation) takeUpTeam(ctx context.Context, c *awid.RegistryClient, team awid.RegistryTeam, founderKey ed25519.PrivateKey) error {
	s := op.state
	roster, err := c.ListCertificates(ctx, s.Registry, s.Domain, team.Name, true, founderKey)
	if err != nil {
		return fmt.Errorf("%w. To try again, run the same command", err)
	}
	for _, member := range roster {
		if member.MemberDIDAW != s.FounderID || member.MemberDIDKey != s.FounderDID {
			continue
		}
		// The fetch checks the certificate's current status itself.
		certificate, err := c.FetchTeamCertificate(ctx, s.Registry, s.Domain, team.Name, member.CertificateID, founderKey)
		if err != nil {
			return err
		}
		teamKey, err := awid.ExtractPublicKey(team.TeamDIDKey)
		if err != nil {
			return err
		}
		if certificate.TeamDIDKey != team.TeamDIDKey {
			return fmt.Errorf("your certificate names another key than the team's")
		}
		if err := awid.VerifyTeamCertificate(certificate, teamKey); err != nil {
			return err
		}
		err = personlocal.InstallMembership(s.FounderID, s.Domain, s.FounderDID, s.Registry, s.Registry, awid.BuildTeamID(s.Domain, team.Name), s.Chain, certificate, false)
		var refused *personmembership.Refusal
		if errors.As(err, &refused) && refused.Code == "certificate_conflict" {
			return err
		}
		if err != nil {
			return fmt.Errorf("%w. To try again, run the same command", err)
		}
		return nil
	}
	if team.Visibility == "public" {
		return nil
	}
	return fmt.Errorf("your key is in it, under a certificate that does not name your ID; whoever holds the team's key can issue one that does")
}
