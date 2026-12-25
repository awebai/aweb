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
//     there verifies the presented chain for this exact sender and signing key
//     (CheckIDChain), as the server's selected_id_registry requires. Anything
//     less decides nothing: the caller reports verification_stale, and never
//     tries the team's registry instead.
//   - Where nothing selects a registry (no chain, one that names no domain for
//     this sender, no record, a record that names no registry, or a lookup that
//     failed), the team's decides, which verifies only an ID it holds. But not
//     for an ID that this reader has verified only at other registries: the
//     team's may hold an old copy of its key history, so nobody is asked.
//
// teamURL and team are the delivery team's registry and its scoped resolver.
func (c *Client) senderChainRegistry(ctx context.Context, chain *ChainResolver, teamURL string, team *RegistryResolver, sender ReceivedSender) (string, *RegistryResolver, bool) {
	subject := IDChainSubject{ID: strings.TrimSpace(sender.StableID), DIDKey: strings.TrimSpace(sender.DID)}
	unselected := func() (string, *RegistryResolver, bool) {
		held, err := c.identityCheckpoint(teamURL, subject.ID)
		if err != nil {
			return "", nil, false
		}
		if elsewhere, err := c.identityCheckpointsElsewhere(teamURL, subject.ID); held == nil && (err != nil || len(elsewhere) > 0) {
			return "", nil, false
		}
		return teamURL, team, true
	}
	domain := chainDomain(sender.IDChain, subject)
	if domain == "" {
		return unselected()
	}
	parent := chain.DeliveryTeamRegistry
	authority, err := DiscoverAuthoritativeRegistry(ctx, parent.DNSResolver, domain)
	parent.noteLookup(canonicalizeDomain(domain), err)
	if err != nil || strings.TrimSpace(authority.RegistryURL) == "" {
		return unselected()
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
	evidence, err := status.ReadIDChainEvidence(ctx, sender.IDChain, subject, domain)
	if err != nil {
		return "", nil, false
	}
	verdict := CheckIDChain(sender.IDChain, subject, evidence, domain)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid {
		return "", nil, false
	}
	return selected, scoped, true
}
