package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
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
		return orgPermanentIdentity{}, p.agentUnresolved(domain, agent)
	}
	if err != nil {
		return orgPermanentIdentity{}, fmt.Errorf("resolve %s: %w", agent.Address, err)
	}
	if address.Domain != domain || address.Name != agent.Name || !awid.RegisteredIDValid(address.DIDAW) {
		return orgPermanentIdentity{}, refuse("agent_identity_conflict", "The registry returned a different address or invalid identity for %s.", agent.Address)
	}
	checked, inTree, err := registeredIDChain(ctx, resolver, p.client, p.registryURL, address)
	if err != nil {
		return orgPermanentIdentity{}, err
	}
	if !inTree {
		return orgPermanentIdentity{}, agentUnsigned(agent, address.DIDAW)
	}
	issuer, evidence, verdict := checked.issuer, checked.evidence, checked.verdict
	resolved := orgPermanentIdentity{agent: checked.subject}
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
	person, err := resolveRegisteredPerson(ctx, resolver, owner, issuer, true)
	if err != nil {
		return orgPermanentIdentity{}, fmt.Errorf("verify the declared owner of %s: %w", agent.Address, err)
	}
	resolved.owner = awid.IDChainSubject{ID: person.id, DIDKey: person.didKey}
	return resolved, nil
}

// agentUnresolved refuses a declared permanent agent that has no address yet.
// On a domain whose key is held here it names the command that creates the
// agent, as plan names the one that creates a missing team.
func (p *orgPlan) agentUnresolved(domain string, agent orgPermanentAgent) error {
	const said = "No registered address for %s at %s."
	if p.hosted {
		return refuse("agent_unresolved", said, agent.Address, p.registryURL)
	}
	home, err := orgcreate.FounderHome(".", domain)
	if err != nil {
		return err
	}
	// The founding's home is named only where it is on this machine: an
	// admin who did not found the organisation has none.
	founder, which := "--founder-home "+shellQuote(home), ""
	if _, err := os.Stat(home); err != nil {
		founder, which = "--founder-home DIR", fmt.Sprintf(", where the last DIR is the founder home that holds %s's controller", domain)
	}
	return refuse("agent_unresolved", said+" Create the agent in a new directory DIR of its own with aweb --identity-home DIR id create --name %s --domain %s %s%s, or take it out of aweb-org.yaml.",
		agent.Address, p.registryURL, agent.Name, domain, founder, which)
}

// checkedIDChain is the current ID chain of a registered identity, checked at
// the issuer its key record enrols it under.
type checkedIDChain struct {
	subject  awid.IDChainSubject
	issuer   string
	evidence *awid.IDChainEvidence
	verdict  awid.IDChainVerdict
}

// registeredIDChain checks the ID chain of the identity address names, read at
// registryURL. inTree is false when its key record names no identity issuer:
// nobody has signed for it.
func registeredIDChain(ctx context.Context, resolver awid.TXTResolver, client *awid.RegistryClient, registryURL string, address *awid.RegistryAddress) (checked checkedIDChain, inTree bool, err error) {
	who := address.Domain + "/" + address.Name
	key, err := client.ResolveKeyAtOnce(ctx, registryURL, address.DIDAW)
	if err != nil {
		return checkedIDChain{}, false, fmt.Errorf("locate the issuer of %s: %w", who, err)
	}
	if key.DIDAW != address.DIDAW || key.CurrentDIDKey != address.CurrentDIDKey {
		return checkedIDChain{}, false, refuse("agent_identity_conflict", "The address and current key of %s disagree.", who)
	}
	enrollment := key.IDTreeEnrollmentOf(address.DIDAW, address.CurrentDIDKey, time.Now())
	if enrollment.Domain == nil {
		return checkedIDChain{}, false, nil
	}
	issuer := *enrollment.Domain
	authority, err := awid.DiscoverAuthoritativeRegistry(ctx, resolver, issuer)
	if err != nil {
		return checkedIDChain{}, false, fmt.Errorf("find the identity issuer of %s: %w", who, err)
	}
	// As registrysel.DomainRegistry reads it: an issuer with no _awid record
	// has no controller to bind its namespace to and is refused, and a
	// record that names no registry leaves the one the address was read from.
	if authority.ControllerDID == "" {
		return checkedIDChain{}, false, refuse("agent_identity_unverified", "Could not verify the current identity of %s: its identity issuer %s has no _awid record.", who, issuer)
	}
	if authority.RegistryURL == "" {
		authority.RegistryURL = registryURL
	}
	issuerClient, err := registrysel.Client(resolver, authority.RegistryURL)
	if err != nil {
		return checkedIDChain{}, false, err
	}
	subject := awid.IDChainSubject{ID: address.DIDAW, DIDKey: address.CurrentDIDKey}
	evidence := idexchange.StatusFor(issuerClient, issuer, authority).IDChainEvidence(ctx, nil, subject, issuer)
	return checkedIDChain{subject: subject, issuer: issuer, evidence: evidence, verdict: awid.CheckIDChain(nil, subject, evidence, issuer)}, true, nil
}

// agentUnsigned refuses a declared permanent agent that is in no identity
// tree: nobody has signed for it.
func agentUnsigned(agent orgPermanentAgent, id string) error {
	const said = "The address registry supplied no identity issuer candidate for %s."
	if agent.Owner == nil {
		return refuse("agent_identity_unverified", said, agent.Address)
	}
	return refuse("agent_identity_unverified", said+" Its owner has not signed for it yet. The owner starts with %s.",
		agent.Address, ownerInvite(*agent.Owner, id, agent.Name))
}

// ownerInvite is the command a person starts with to sign for the registered
// agent id, filled in for the person in use here when they are owner, or when
// no owner is named.
func ownerInvite(owner, id, name string) string {
	human, domain, which := owner, "OWNER-DOMAIN", ", where OWNER-DOMAIN is the domain of the owner's ID"
	selected, err := personlocal.Selected()
	switch {
	case err == nil && (owner == "" || selected.ID == owner):
		human, domain, which = selected.ID, selected.Domain, ""
	case owner == "":
		human, which = "OWNER-ID", ", where OWNER-ID and OWNER-DOMAIN are the did:aw and the domain of the person who answers for it"
	}
	return fmt.Sprintf("aweb id child invite --human %s --human-domain %s --kind agent --subject-id %s --recipient %s%s", human, domain, id, name, which)
}

type ownerIdentityStatusError struct {
	code              string
	message           string
	httpStatus        int
	retryAfterSeconds *uint64
	cause             error
}

func (err *ownerIdentityStatusError) Error() string { return err.message }
func (err *ownerIdentityStatusError) Unwrap() error { return err.cause }

func permanentOwnerStatusFailure(cause error) error {
	result := &ownerIdentityStatusError{
		code: "owner_identity_unavailable", message: "The owner's current identity status is unavailable.",
		cause: cause,
	}
	if errors.Is(cause, awid.ErrMalformedIDStatus) {
		result.code = "owner_identity_invalid_status"
		result.message = "The registry returned invalid identity status for the owner."
		return result
	}
	var response *awid.RegistryError
	if !errors.As(cause, &response) {
		return result
	}
	result.httpStatus = response.StatusCode
	if response.StatusCode == http.StatusTooManyRequests {
		result.code = "owner_identity_throttled"
		result.message = "The registry rate-limited the owner's current identity status read."
	}
	// AWID's status endpoints express Retry-After as whole seconds. Report
	// the validated hint without sleeping or printing the registry's body.
	if seconds, err := strconv.ParseUint(strings.TrimSpace(response.RetryAfter), 10, 64); err == nil {
		result.retryAfterSeconds = &seconds
		result.message += fmt.Sprintf(" Retry after %d seconds.", seconds)
	}
	return result
}

func permanentOwnerChainRefusal(verdict awid.IDChainVerdict, evidence *awid.IDChainEvidence, domain, id string) error {
	reason := fmt.Errorf("The owner's current identity could not be verified (%s).", verdict.Refusal)
	switch {
	case verdict.Diagnostic() != "":
		return permanentOwnerStatusFailure(awid.ErrMalformedIDStatus)
	case verdict.Outcome == awid.IDChainOutcomeUnavailable || verdict.Refusal == "":
		return permanentOwnerStatusFailure(reason)
	case verdict.Refusal == awid.IDRefusalUnregisteredIdentity:
		// A chain verdict can report a missing ancestor. Require the checked
		// missing assertion for the selected owner before naming them absent.
		_, err := awid.RegisteredIDHead(evidence, domain, id)
		if awid.IDRefusalCode(err) != awid.IDRefusalUnregisteredIdentity {
			return permanentOwnerStatusFailure(reason)
		}
		return withErrorCode(string(verdict.Refusal), errors.New("The owner is unregistered at the verified issuer."))
	case verdict.Refusal == awid.IDRefusalSubjectMismatch:
		return withErrorCode("owner_identity_mismatch", reason)
	default:
		return reason
	}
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
