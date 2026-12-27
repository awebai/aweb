package awid

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// DomainLookupError is a domain whose _awid record gave no answer: its lookup
// failed, or the record cannot be used. No registry answers for the domain until
// that changes.
type DomainLookupError struct {
	Domain string
	// Unusable: DNS answered, with a record that cannot be used.
	Unusable bool
	// Failure is what DNS said, or what is wrong with the record.
	Failure string
	Err     error
}

func (e *DomainLookupError) Error() string {
	if e.Unusable {
		return fmt.Sprintf("the DNS record that names the registry of %s cannot be used (%s)", e.Domain, e.Failure)
	}
	return fmt.Sprintf("the registry of %s could not be looked up in DNS (%s)", e.Domain, e.Failure)
}

func (e *DomainLookupError) Unwrap() error { return e.Err }

// unusableRecordError is what is wrong with an _awid record that DNS gave.
type unusableRecordError struct{ error }

func (e unusableRecordError) Unwrap() error { return e.error }

// noteLookup is the error of a domain's lookup, nil when it answered. The
// resolver keeps the first of a run of failures, so that a mail that waits can
// say for what, and say it once. A lookup that its caller cancelled, or
// that there was no time to ask, says nothing
// of the domain, and is not kept.
func (r *RegistryResolver) noteLookup(domain string, err error) *DomainLookupError {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		delete(r.failedLookups, domain)
		return nil
	}
	if earlier := new(earlierFailure); errors.As(err, &earlier) {
		err = earlier.err // The person is told what DNS said.
	}
	failed := &DomainLookupError{Domain: domain, Unusable: errors.As(err, new(unusableRecordError)), Failure: err.Error(), Err: err}
	if errors.Is(err, context.Canceled) || errors.Is(err, errNotAsked) {
		return failed
	}
	if r.failedLookups == nil {
		r.failedLookups = map[string]*DomainLookupError{}
	}
	if r.failedLookups[domain] == nil {
		r.failedLookups[domain] = failed
	}
	return failed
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
	if err != nil {
		return nil, err
	}
	if err := c.checkRecipient(ctx, target, identity); err != nil {
		return nil, &RecipientResolutionError{Target: target, MessageType: messageType, Err: err}
	}
	return identity, nil
}
