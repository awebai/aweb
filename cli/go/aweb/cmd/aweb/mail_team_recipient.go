package main

import (
	"context"
	"fmt"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// The roster selects a recipient within the authenticated team. Only the
// separately established identity authority can establish their current key.
func mailTeamRecipientKey(ctx context.Context, c messaging, id string, resolver awid.TXTResolver) (string, error) {
	if !awid.RegisteredIDValid(id) {
		return "", usage("--to-did must name a valid registered did:aw")
	}
	roster, err := mailTeamRoster(ctx, c, resolver)
	if err != nil {
		return "", fmt.Errorf("read the active sending-team roster: %w", err)
	}
	member, err := mailTeamMember(roster, c.Service.Team, id)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, awid.APITimeout())
	defer cancel()
	var pin string
	if member.MemberAddress != "" {
		pin, err = mailRecipientAddressAuthority(ctx, resolver, c.Service.Registry, *member)
	} else {
		pin, err = mailRecipientPersonAuthority(ctx, c, resolver, *member)
	}
	if err != nil {
		return "", err
	}
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		return "", err
	}
	verified := registry.VerifyFreshStableIdentityAt(ctx, pin, id)
	// As for the agent's own chain: a registry that did not answer is that.
	if verified.Unread != nil {
		return "", fmt.Errorf("read the current identity and DID log of %s: %w", id, verified.Unread)
	}
	if verified.Outcome != awid.StableIdentityVerified || verified.VerifiedHead == nil {
		return "", refuse("recipient_identity_unverified", "current identity and DID log for %s could not be verified: %s", id, verified.Error)
	}
	if verified.CurrentDIDKey != member.MemberDIDKey {
		return "", refuse("recipient_key_changed", "the current key for %s differs from the team certificate; refresh their membership before sending", id)
	}
	return verified.CurrentDIDKey, nil
}

func mailTeamMember(roster teamMembersOutput, teamID, id string) (*teamMemberItem, error) {
	var member *teamMemberItem
	for i := range roster.Members {
		candidate := &roster.Members[i]
		if candidate.MemberDIDAW != id || candidate.RevokedAt != "" {
			continue
		}
		if member != nil {
			return nil, refuse("recipient_membership_ambiguous", "%s appears more than once in the sending team", id)
		}
		member = candidate
	}
	if member == nil {
		return nil, refuse("recipient_not_in_team", "%s is not a current member of the sending team; use a concrete address for first contact outside the team", id)
	}
	if roster.TeamID != teamID || member.TeamID != teamID || member.CertificateID == "" || member.IdentityScope != awid.IdentityModeGlobal {
		return nil, refuse("recipient_membership_mismatch", "the roster did not establish a global membership of the sending team for %s", id)
	}
	if _, err := awid.ExtractPublicKey(member.MemberDIDKey); err != nil {
		return nil, refuse("recipient_membership_mismatch", "the membership for %s has no valid signing key", id)
	}
	return member, nil
}

func mailTeamRoster(ctx context.Context, c messaging, resolver awid.TXTResolver) (teamMembersOutput, error) {
	if c.person == nil {
		return executeTeamMembers(ctx, c.Home, c.Service.Team, c.Service.Registry, false, resolver)
	}
	// The authenticated person's existing signing session is also the
	// roster reader. Opening another custody would select authority twice.
	domain, team, err := awid.ParseTeamID(c.Service.Team)
	if err != nil {
		return teamMembersOutput{}, err
	}
	pin := c.Service.Registry
	if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
		return teamMembersOutput{}, err
	}
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		return teamMembersOutput{}, err
	}
	certs, err := registry.ListCertificatesWithSigner(ctx, pin, domain, team, true, c.DID(), c.InteractiveSigner())
	if err != nil {
		return teamMembersOutput{}, err
	}
	return teamMembers(c.Service.Team, certs), nil
}

func mailRecipientAddressAuthority(ctx context.Context, resolver awid.TXTResolver, teamPin string, member teamMemberItem) (string, error) {
	domain, name, err := parseAddress(member.MemberAddress)
	if err != nil || domain+"/"+name != member.MemberAddress {
		return "", refuse("recipient_address_mismatch", "the team certificate names a noncanonical recipient address")
	}
	teamDomain, _, err := awid.ParseTeamID(member.TeamID)
	if err != nil {
		return "", err
	}
	// The team pin identifies only its own namespace. An outside address
	// needs a registry from its own DNS authority.
	if domain != teamDomain {
		teamPin = ""
	}
	pin, err := registrysel.DomainRegistry(ctx, resolver, domain, teamPin)
	if err != nil {
		return "", fmt.Errorf("establish the authority for %s: %w", member.MemberAddress, err)
	}
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		return "", err
	}
	address, _, err := registry.GetNamespaceAddressAt(ctx, pin, domain, name)
	if err != nil {
		return "", fmt.Errorf("read the current recipient address %s: %w", member.MemberAddress, err)
	}
	if address.Domain != domain || address.Name != name || address.DIDAW != member.MemberDIDAW || address.CurrentDIDKey != member.MemberDIDKey {
		return "", refuse("recipient_address_mismatch", "the current address %s disagrees with the team certificate", member.MemberAddress)
	}
	return pin, nil
}

func mailRecipientPersonAuthority(ctx context.Context, c messaging, resolver awid.TXTResolver, member teamMemberItem) (string, error) {
	id := member.MemberDIDAW
	if c.person != nil {
		return "", refuse("recipient_address_required", "an addressless recipient must be the sending agent's verified responsible person")
	}
	sender, err := selectStandingIdentity(c.Home, resolver)
	if err != nil {
		return "", err
	}
	if sender.record.DID != c.DID() || sender.record.StableID != c.StableID() {
		return "", refuse("sender_identity_changed", "the standing home changed after selecting the sender")
	}
	// Use executeWho's verifier on the same selected signer and its own
	// installed chain. It checks the identity pin against the issuer's DNS.
	read := &statusKept{}
	who, err := verifyOwnIdentityReading(ctx, sender.record, sender.chain, resolver, func(registry, domain string, authority awid.DomainAuthority) (idexchange.Status, error) {
		client, err := registrysel.Client(resolver, registry)
		if err != nil {
			return nil, err
		}
		read.reader = idexchange.StatusFor(client, domain, authority)
		return read, nil
	})
	if err != nil {
		return "", fmt.Errorf("verify the sending agent's responsible person: %w", err)
	}
	// A registry that did not answer is that, and the send can be made again:
	// the verifier reads missing evidence as "no person", which it is not.
	if read.failure != nil {
		return "", fmt.Errorf("verify the sending agent's responsible person: %w", read.failure)
	}
	if who.Outcome != string(awid.IDChainOutcomeNearestHuman) || who.HumanID == nil || *who.HumanID != id ||
		who.Kind == nil || *who.Kind != string(awid.IDCertificateKindAgent) || who.IdentityValid == nil || !*who.IdentityValid {
		return "", refuse("recipient_address_required", "the addressless team member is not the sending agent's verified responsible person")
	}
	// The person is in the agent's own chain, so the evidence of that one read
	// holds the person's current key and certificates too. The team's key for
	// the person is checked against it, with no second read.
	subject := awid.IDChainSubject{ID: id, DIDKey: member.MemberDIDKey}
	verdict := awid.VerifyIDChain(nil, subject, read.evidence, who.Domain)
	if verdict.Outcome != string(awid.IDChainOutcomeNearestHuman) || verdict.HumanID == nil || *verdict.HumanID != id ||
		verdict.Kind == nil || *verdict.Kind != string(awid.IDCertificateKindHuman) || verdict.IdentityValid == nil || !*verdict.IdentityValid {
		return "", refuse("recipient_identity_unverified", "the team's key does not verify for the responsible person: %s", verdict.Reason)
	}
	return sender.record.RegistryURL, nil
}

// statusKept is a status reader that keeps what its one read gave: the
// evidence, or the failure. The verifier takes a read that failed as evidence
// that is not there (idexchange.Status has no error), so its caller asks here
// whether the registry answered at all.
type statusKept struct {
	reader   parentEvidence
	evidence *awid.IDChainEvidence
	failure  error
}

func (s *statusKept) IDChainEvidence(ctx context.Context, bundle map[string]any, subject awid.IDChainSubject, domain string) *awid.IDChainEvidence {
	s.evidence, s.failure = s.reader.ReadIDChainEvidence(ctx, bundle, subject, domain)
	if s.failure != nil {
		// The status client's own evidence for a read that failed.
		return &awid.IDChainEvidence{Status: map[string]any{}, NamespaceAuthority: map[string]any{}}
	}
	return s.evidence
}
