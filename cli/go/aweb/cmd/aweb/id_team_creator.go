package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/personmembership"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// Whoever creates a team is in it.

// admitFounder puts founder, whose controller created domain's team name, in
// it with the team's key, under the name they have in their organisation.
// Their ID's current key is read at its issuer before the team's key signs.
// A certificate of it they already hold is used again, and one revoked is
// not replaced: they were taken out of it since.
func admitFounder(ctx context.Context, resolver awid.TXTResolver, founder orgcreate.FounderController, registry *awid.RegistryClient, name string, teamKey ed25519.PrivateKey) error {
	domain, pin, teamID := founder.Domain, founder.Registry, awid.BuildTeamID(founder.Domain, name)
	roster, err := registry.ListCertificates(ctx, pin, domain, name, false, teamKey)
	if err != nil {
		return fmt.Errorf("read who is in %s: %w", teamID, err)
	}
	var certificateID string
	revoked := false
	for _, row := range roster {
		if row.MemberDIDAW != founder.FounderID || row.MemberDIDKey != founder.FounderDID || row.IdentityScope != awid.IdentityModeGlobal {
			continue
		}
		if row.RevokedAt != "" {
			revoked = true
		} else {
			certificateID = row.CertificateID
		}
	}
	if certificateID == "" {
		if revoked {
			return nil
		}
		person, err := resolveInvitedPerson(ctx, resolver, founder.FounderID, domain, "")
		if err != nil {
			return err
		}
		if person.didKey != founder.FounderDID {
			return refuse("founder_key_changed", "the founder's ID has another key now than the one this home retained; nobody was added to %s", teamID)
		}
		issuer := teamMembershipIssuer{TeamID: teamID, Key: teamKey, Registry: registry, RegistryURL: pin}
		issued, err := issuer.issue(ctx, awid.TeamCertificateFields{MemberDIDKey: person.didKey, MemberDIDAW: person.id, Alias: founder.MemberName, IdentityScope: awid.IdentityModeGlobal})
		if err != nil {
			return err
		}
		certificateID = issued.CertificateID
	}
	// The fetch checks that the certificate is current.
	certificate, err := registry.FetchTeamCertificate(ctx, pin, domain, name, certificateID, founder.FounderKey)
	if err != nil {
		return err
	}
	if err := checkTeamSigned(certificate, teamKey.Public().(ed25519.PublicKey)); err != nil {
		return err
	}
	return personMembershipRefusal(personlocal.InstallMembership(founder.FounderID, domain, founder.FounderDID, pin, pin, teamID, founder.Chain, certificate, false))
}

// installCreatedTeam installs the person's membership of the team name that
// their organisation's service created at their request, as their member of
// acting: the service admitted them to it, under the name they have in
// acting. teamDIDKey is the new team's confirmed key.
func installCreatedTeam(ctx context.Context, resolver awid.TXTResolver, selected *humanParent, acting personMembership, name, teamDIDKey string, sign awid.InteractiveSigner, unchanged func() error) error {
	domain, pin, record, teamID := acting.domain, acting.pin, selected.record, awid.BuildTeamID(acting.domain, name)
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		return err
	}
	member, err := registry.ResolveTeamMemberWithSigner(ctx, pin, domain, name, acting.cert.Alias, record.DIDKey, sign)
	if err != nil {
		if code, ok := awid.HTTPStatusCode(err); ok && (code == http.StatusNotFound || code == http.StatusForbidden) {
			return withErrorClassification("team_create_unconfirmed", fmt.Errorf("team %s is made, but you are not in it yet; run the same command again", teamID))
		}
		return fmt.Errorf("read your membership of %s: %w", teamID, err)
	}
	if member.TeamID != teamID || member.MemberDIDAW != record.StableID || member.MemberDIDKey != record.DIDKey || member.IdentityScope != awid.IdentityModeGlobal {
		return teamCreateContradicted(teamID, fmt.Errorf("its member %s is not you", termtext.Line(acting.cert.Alias)))
	}
	certificate, err := registry.FetchTeamCertificateWithSigner(ctx, pin, domain, name, member.CertificateID, record.DIDKey, sign)
	if err != nil {
		return currentCertificateRefusal(fmt.Errorf("fetch your certificate of %s: %w", teamID, err))
	}
	key, err := awid.ExtractPublicKey(teamDIDKey)
	if err != nil {
		return err
	}
	if err := checkTeamSigned(certificate, key); err != nil {
		return teamCreateContradicted(teamID, err)
	}
	_, _, err = personmembership.Install(personmembership.Request{
		RecordDir: selected.dir, PersonID: record.StableID, PersonDIDKey: record.DIDKey,
		TeamID: teamID, RegistryURL: pin, Certificate: certificate, Unchanged: unchanged,
	})
	return personMembershipRefusal(err)
}

// checkTeamSigned checks that certificate is of the team whose key is key.
func checkTeamSigned(certificate *awid.TeamCertificate, key ed25519.PublicKey) error {
	if certificate.TeamDIDKey != awid.ComputeDIDKey(key) {
		return fmt.Errorf("the certificate of %s names another team key", certificate.Team)
	}
	return awid.VerifyTeamCertificate(certificate, key)
}
