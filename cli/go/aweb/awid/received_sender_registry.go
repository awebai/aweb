package awid

import (
	"context"
	"strings"
	"time"
)

// scopedReceivedRegistry is the resolver whose key/log caches belong to
// registryURL alone, sharing the parent's transport policy: received
// verification never mixes one registry's answers with another's.
func (r *RegistryResolver) scopedReceivedRegistry(registryURL string) *RegistryResolver {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.receivedRegistries == nil {
		r.receivedRegistries = make(map[string]*RegistryResolver)
	}
	scoped := r.receivedRegistries[registryURL]
	if scoped == nil {
		scoped = NewRegistryResolver(r.HTTPClient, r.DNSResolver)
		scoped.Now = r.Now
		scoped.inheritRegistryPolicy(r)
		r.receivedRegistries[registryURL] = scoped
	}
	return scoped
}

// senderChainRegistry is the registry an addressless did:aw sender's key is
// read at (docs/identity-messaging-contract.md, "Received global senders
// without an address"), and whether a decision could be reached:
//
//   - The chain's domain is a lookup hint: the domain's own _awid record, read
//     independently of the team's pin, selects a registry. When that is the
//     team's registry, the team's decides.
//   - When it is another registry, it is used only if the status evidence read
//     there has this exact sender, with this key among theirs, under a chain
//     that verifies: the ID's current one, since the message's may be an old one.
//     An ID that has ended selects it too; what that leaves of the message,
//     senderAnswers says. Anything less decides nothing: the caller reports
//     verification_stale, and never tries the team's registry instead.
//   - Where nothing selects a registry (no chain, one that names no domain for
//     this sender, no record, or a record that names no registry), the team's
//     decides, which verifies only an ID it holds. A lookup that failed selects
//     none, and decides nothing.
//
// It is asked only for an ID that has no home yet (senderKey).
// teamURL and team are the delivery team's registry and its scoped resolver.
func (c *Client) senderChainRegistry(ctx context.Context, chain *ChainResolver, teamURL string, team *RegistryResolver, sender ReceivedSender) (string, *RegistryResolver, bool) {
	subject := IDChainSubject{ID: strings.TrimSpace(sender.StableID), DIDKey: strings.TrimSpace(sender.DID)}
	domain := chainDomain(sender.IDChain, subject)
	if domain == "" {
		return teamURL, team, true
	}
	parent := chain.DeliveryTeamRegistry
	authority, err := DiscoverAuthoritativeRegistry(ctx, parent.DNSResolver, domain)
	parent.noteLookup(canonicalizeDomain(domain), err)
	if err != nil {
		return "", nil, false // The first registry becomes the home: a failed lookup chooses none.
	}
	if strings.TrimSpace(authority.RegistryURL) == "" {
		return teamURL, team, true
	}
	if FrozenRegistry(authority.RegistryURL) {
		return "", nil, false
	}
	selected, err := CanonicalRegistryServerOrigin(authority.RegistryURL)
	if err != nil {
		return "", nil, false
	}
	if SameRegistryOrigin(selected, teamURL) {
		return teamURL, team, true
	}
	scoped := parent.scopedReceivedRegistry(selected)
	reader := &RegistryClient{Resolver: scoped, HTTPClient: scoped.HTTPClient}
	status := &IDStatusClient{
		Registry:  reader,
		Authority: func(context.Context, string) (DomainAuthority, error) { return authority, nil },
		Route:     func(context.Context, string) (string, error) { return selected, nil },
		Timeout:   5 * time.Second,
	}
	evidence, err := status.ReadIDChainEvidence(ctx, nil, subject, domain)
	if err != nil {
		return "", nil, false
	}
	verdict := CheckIDAsReceived(subject, evidence, domain, time.Now())
	if stands := verdict.IdentityValid != nil && *verdict.IdentityValid; !stands && !verdict.ended() {
		return "", nil, false
	}
	return selected, scoped, true
}
