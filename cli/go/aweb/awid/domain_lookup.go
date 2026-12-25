package awid

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// DomainLookupError is a lookup of a domain's _awid record that failed. No
// registry answers for the domain until the lookup does.
type DomainLookupError struct {
	Domain string
	// Failure is what DNS said.
	Failure string
	Err     error
}

func (e *DomainLookupError) Error() string {
	return fmt.Sprintf("the registry of %s could not be looked up in DNS (%s)", e.Domain, e.Failure)
}

func (e *DomainLookupError) Unwrap() error { return e.Err }

// noteLookup keeps a domain's failed lookup until one succeeds, so that a mail
// that waits can say for what.
func (r *RegistryResolver) noteLookup(domain string, err error) *DomainLookupError {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		delete(r.failedLookups, domain)
		return nil
	}
	if r.failedLookups == nil {
		r.failedLookups = map[string]*DomainLookupError{}
	}
	// One error for one run of failures: a caller says it once by its identity.
	if r.failedLookups[domain] == nil {
		r.failedLookups[domain] = &DomainLookupError{Domain: domain, Failure: err.Error(), Err: err}
	}
	return r.failedLookups[domain]
}

func (r *RegistryResolver) failedLookup(domain string) *DomainLookupError {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failedLookups[canonicalizeDomain(domain)]
}

// waitsForLookup is the failed lookup that a received message waits for: of the
// domain of its sender's address, or of the one that their ID chain names. It
// is nil when none failed.
func (c *Client) waitsForLookup(r *receivedMessage) *DomainLookupError {
	if r.status != VerificationStale {
		return nil
	}
	if domain, _, ok := splitRegistryAddress(r.fromAddress); ok {
		return c.addressRegistry().failedLookup(domain)
	}
	chain, ok := c.resolver.(*ChainResolver)
	if !ok || chain.DeliveryTeamRegistry == nil {
		return nil
	}
	return chain.DeliveryTeamRegistry.failedLookup(chainDomain(r.idChain, IDChainSubject{
		ID: strings.TrimSpace(r.fromStableID), DIDKey: strings.TrimSpace(r.fromDID)}))
}

// chainDomain is the domain that an ID chain names for its subject, or "".
func chainDomain(chain map[string]any, subject IDChainSubject) string {
	if chain == nil {
		return ""
	}
	plan, err := IDStatusRequest(chain, subject, "")
	if err != nil || plan == nil {
		return ""
	}
	domain, _ := plan["domain"].(string)
	return domain
}

// resolveSealedRecipient resolves whom an encrypted message is sealed to. A
// failed lookup is refused as a signed message's is: nothing was sent.
func (c *Client) resolveSealedRecipient(ctx context.Context, messageType, target string) (*ResolvedIdentity, error) {
	identity, err := c.ResolveIdentity(ctx, target)
	var lookup *DomainLookupError
	if errors.As(err, &lookup) {
		return nil, &RecipientResolutionError{Target: target, MessageType: messageType, Err: err}
	}
	return identity, err
}
