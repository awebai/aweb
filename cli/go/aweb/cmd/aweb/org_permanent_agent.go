package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

type orgPermanentIdentity struct {
	agent, owner awid.IDChainSubject
}

type orgPermanentCheck struct {
	teamID      string
	declaration orgPermanentAgent
	identity    orgPermanentIdentity
}

// resolvePermanentAgent proves the public configuration against the exact
// address and the identity issuer. Team membership is checked separately.
func (p *orgPlan) resolvePermanentAgent(ctx context.Context, resolver awid.TXTResolver, domain string, agent orgPermanentAgent) (orgPermanentIdentity, error) {
	address, _, err := p.client.GetNamespaceAddressAt(ctx, p.registryURL, domain, agent.Name)
	if registryHasNo(err) {
		return orgPermanentIdentity{}, refuse("agent_unresolved", "No registered address for %s at %s.", agent.Address, p.registryURL)
	}
	if err != nil {
		return orgPermanentIdentity{}, fmt.Errorf("resolve %s: %w", agent.Address, err)
	}
	if address.Domain != domain || address.Name != agent.Name || !awid.RegisteredIDValid(address.DIDAW) {
		return orgPermanentIdentity{}, refuse("agent_identity_conflict", "The registry returned a different address or invalid identity for %s.", agent.Address)
	}
	key, err := p.client.ResolveKeyAtOnce(ctx, p.registryURL, address.DIDAW)
	if err != nil {
		return orgPermanentIdentity{}, fmt.Errorf("locate the issuer of %s: %w", agent.Address, err)
	}
	if key.DIDAW != address.DIDAW || key.CurrentDIDKey != address.CurrentDIDKey {
		return orgPermanentIdentity{}, refuse("agent_identity_conflict", "The address and current key of %s disagree.", agent.Address)
	}
	enrollment := key.IDTreeEnrollmentOf(address.DIDAW, address.CurrentDIDKey, time.Now())
	if enrollment.Domain == nil {
		return orgPermanentIdentity{}, refuse("agent_identity_unverified", "The address registry supplied no identity issuer candidate for %s.", agent.Address)
	}
	issuer := *enrollment.Domain
	authority, err := awid.DiscoverAuthoritativeRegistry(ctx, resolver, issuer)
	if err != nil {
		return orgPermanentIdentity{}, fmt.Errorf("find the identity issuer of %s: %w", agent.Address, err)
	}
	client, err := registrysel.Client(resolver, authority.RegistryURL)
	if err != nil {
		return orgPermanentIdentity{}, err
	}
	status := idexchange.StatusFor(client, issuer, authority)
	resolved := orgPermanentIdentity{agent: awid.IDChainSubject{ID: address.DIDAW, DIDKey: address.CurrentDIDKey}}
	evidence := status.IDChainEvidence(ctx, nil, resolved.agent, issuer)
	verdict := awid.CheckIDChain(nil, resolved.agent, evidence, issuer)
	if verdict.IdentityValid == nil {
		return orgPermanentIdentity{}, refuse("agent_identity_unverified", "Could not verify the current identity of %s (%s).", agent.Address, verdict.Refusal)
	}
	if !*verdict.IdentityValid || verdict.Kind == nil || *verdict.Kind != awid.IDCertificateKindAgent {
		return orgPermanentIdentity{}, refuse("agent_identity_ineligible", "%s does not name a current registered agent.", agent.Address)
	}
	if agent.Owner == nil {
		return resolved, nil
	}
	owner := *agent.Owner
	if !awid.RegisteredIDValid(owner) {
		return orgPermanentIdentity{}, refuse("owner_invalid", "The owner of %s must be a person's registered did:aw.", agent.Address)
	}
	bundle, err := awid.RegisteredIDChain(evidence.Status, resolved.agent.ID)
	if err != nil {
		return orgPermanentIdentity{}, fmt.Errorf("read the checked identity chain of %s: %w", agent.Address, err)
	}
	chain, err := awid.IDChainFromBundle(bundle)
	if err != nil {
		return orgPermanentIdentity{}, fmt.Errorf("read the checked identity chain of %s: %w", agent.Address, err)
	}
	parent := chain.Leaf().Parent()
	if parent.Kind() != awid.IDParentKindIdentity || parent.ID() != owner || verdict.HumanID == nil || *verdict.HumanID != owner {
		return orgPermanentIdentity{}, refuse("owner_conflict", "%s does not answer directly to the declared person %s.", agent.Address, owner)
	}
	// The parent link proves responsibility. Read the person's own current
	// identity for the key that their team membership must bind.
	person, err := resolveInvitedPerson(ctx, resolver, owner, issuer)
	if err != nil {
		return orgPermanentIdentity{}, fmt.Errorf("verify the declared owner of %s: %w", agent.Address, err)
	}
	resolved.owner = awid.IDChainSubject{ID: person.id, DIDKey: person.didKey}
	return resolved, nil
}

func (p *orgPlan) recheckPermanentAgent(ctx context.Context, resolver awid.TXTResolver, domain string, check orgPermanentCheck) error {
	current, err := p.resolvePermanentAgent(ctx, resolver, domain, check.declaration)
	if err != nil {
		return err
	}
	if current != check.identity {
		return refuse("agent_identity_conflict", "The current identity or owner of %s changed during apply. Nothing was applied.", check.declaration.Address)
	}
	return nil
}

func (p *orgPlan) checkPermanentAgents(ctx context.Context, resolver awid.TXTResolver, domain string, evidence orgMembershipEvidence) error {
	for _, check := range p.permanent {
		if err := p.recheckPermanentAgent(ctx, resolver, domain, check); err != nil {
			return err
		}
		if err := p.checkPermanentMembership(ctx, check.teamID, check.identity.agent, evidence, true); err != nil {
			return err
		}
		if check.identity.owner.ID != "" {
			if err := p.checkPermanentMembership(ctx, check.teamID, check.identity.owner, evidence, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *orgPlan) checkPermanentMembership(ctx context.Context, teamID string, subject awid.IDChainSubject, evidence orgMembershipEvidence, agent bool) error {
	handback, ok := evidence[orgMembershipKey{teamID, subject.ID}]
	if !ok {
		return refuse("membership_unverified", "No authorized handback supplied the signed team certificate for %s in %s. Nothing was applied.", subject.ID, teamID)
	}
	var err error
	if agent {
		_, err = p.client.CheckAgentMembershipHandback(ctx, handback, awid.ExpectedAgentMembership{
			RegistryURL: p.registryURL, TeamID: teamID, CertificateID: handback.CertificateID, AgentDIDAW: subject.ID, AgentDIDKey: subject.DIDKey,
		})
	} else {
		_, err = p.client.CheckMembershipHandback(ctx, handback, awid.ExpectedMembership{
			RegistryURL: p.registryURL, TeamID: teamID, PersonDIDAW: subject.ID, PersonDIDKey: subject.DIDKey,
		})
	}
	var invalid *awid.MembershipHandbackError
	if errors.As(err, &invalid) {
		return refuse("membership_conflict", "The signed team certificate does not match the current global identity of %s in %s.", subject.ID, teamID)
	}
	if err != nil {
		return withErrorClassification("membership_unverified", fmt.Errorf("verify current membership for %s in %s: %w", subject.ID, teamID, err))
	}
	return nil
}
