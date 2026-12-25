package awid

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Who answers for the sender of a received message (docs/id-certificates.md):
// asked once their key is proved, by the ID's current chain in its own domain, as
// the channel runtimes do. They judge a message as it comes; this client reads
// old ones too, so what ended after the service received a message leaves it with
// its sender (CheckIDAsReceived).

// SenderAnswers is who answers for the sender of a message: the result that the
// channel runtimes give, and since when it is over.
type SenderAnswers struct {
	IDChainResult
	// EndedAt is the registry's time since when the ID no longer stands, for a
	// message that was received before it.
	EndedAt string `json:"ended_at,omitempty"`
}

// Ended reports whether the ID had ended when the message came.
func (a SenderAnswers) Ended() bool { return IDChainVerdict{Refusal: IDRefusal(a.Reason)}.ended() }

// keyProof is the registry whose answer proved a sender's key. The same answer
// says whether their ID is enrolled, and no other registry's word counts.
type keyProof struct {
	registry *RegistryResolver
	url      string
	// silent: it could not be read, and the key is that of its saved state.
	silent bool
}

// enrollment is whether stableID is enrolled, by an answer of at most a minute.
// One that is older is asked for again, there.
func (p keyProof) enrollment(ctx context.Context, stableID string) IDTreeEnrollmentResult {
	if key, ok := p.registry.loadKeyCache(p.url, stableID); ok {
		if age := p.registry.now().Sub(key.idTreeFetchedAt); age >= 0 && age <= idStatusFreshSeconds*time.Second {
			return key.IDTreeEnrollment(p.registry.now())
		}
	}
	key, err := p.registry.resolveKeyFresh(ctx, p.url, stableID, true)
	if err != nil || key.DIDAW != stableID {
		return IDTreeEnrollmentResult{State: "unknown"}
	}
	return key.IDTreeEnrollment(p.registry.now())
}

// statusReader reads the status of IDs in their own domain: at the registry where
// an address of that domain is asked about too, since the team's stands in for
// every domain, and under the controller that the domain's record names.
func (c *Client) statusReader() *IDStatusClient {
	c.idStatusMu.Lock()
	defer c.idStatusMu.Unlock()
	if c.idStatus == nil {
		registry := c.addressRegistry()
		dns := registry.DNSResolver
		if chain, ok := c.resolver.(*ChainResolver); ok && chain.DeliveryTeamRegistry != nil {
			dns = chain.DeliveryTeamRegistry.DNSResolver
		}
		c.idStatus = NewIDStatusClient(&RegistryClient{Resolver: registry, HTTPClient: registry.HTTPClient}, dns)
		c.idStatus.Route = registry.discoverRegistry
	}
	return c.idStatus
}

// isReader reports whether stableID is the reader's own, also when a seat reads
// for them: nobody is asked who answers for the reader.
func (c *Client) isReader(stableID string) bool {
	return c.stableID != "" && strings.TrimSpace(stableID) == c.stableID
}

// senderAnswers says who answers for r's sender, whose key proof proved, and
// what that leaves of status.
func (c *Client) senderAnswers(ctx context.Context, r *receivedMessage, status VerificationStatus) VerificationStatus {
	proof := r.marks.proof
	if !status.Trusted() || proof == nil || c.addressRegistry() == nil || !hasPermanentID(r.fromStableID) || c.isReader(r.fromStableID) {
		return status
	}
	subject := IDChainSubject{ID: strings.TrimSpace(r.fromStableID), DIDKey: strings.TrimSpace(r.fromDID)}
	verdict := idChainFailure(IDRefusalEvidenceUnavailable)
	// The saved key stands while its home is silent (docs/trust-model.md, "One ID,
	// one home registry"), and nobody is said to answer for them.
	nobodyToAsk, enrollment := proof.silent, IDTreeEnrollmentResult{State: "unknown"}
	if !nobodyToAsk {
		enrollment = proof.enrollment(ctx, subject.ID)
	}
	switch {
	case enrollment.State == "not_enrolled":
		verdict = idChainFailure(IDRefusalUnregisteredIdentity)
	case enrollment.State != "enrolled" || enrollment.Domain == nil:
	default:
		// A chain that came with the message has to be of that domain. Whether it is
		// still the current one says nothing: the message may be old.
		if _, err := planIDStatusRequest(r.idChain, subject, *enrollment.Domain); err != nil {
			verdict = idChainFailure(IDRefusalCode(err))
			break
		}
		evidence, err := c.statusReader().ReadIDChainEvidence(ctx, nil, subject, *enrollment.Domain)
		// Nor can anybody be asked in a domain without a record, now or later.
		nobodyToAsk = errors.Is(err, errNoNamespaceRecord)
		if err == nil {
			verdict = CheckIDAsReceived(subject, evidence, *enrollment.Domain, r.serviceReceivedAt())
		}
	}
	r.answers = &SenderAnswers{IDChainResult: verdict.Legacy()}
	if !verdict.EndedAt.IsZero() {
		r.answers.EndedAt = verdict.EndedAt.Format(time.RFC3339Nano)
		r.marks.keyRefused = true // Nothing new goes to an ID that ended.
	}
	if nobodyToAsk {
		return status
	}
	if DecideIDRequest(IDRequestInput{Verdict: verdict, Subject: subject, AuthenticationPassed: true}) == IDRequestContinue {
		return status
	}
	switch verdict.Refusal {
	case IDRefusalEvidenceUnavailable, IDRefusalStatusExpired, IDRefusalStaleIssuerKey:
		return VerificationStale
	}
	return Failed
}

// askSenderAnswers asks beforehand what senderAnswers will need (askSenders).
func (c *Client) askSenderAnswers(ctx context.Context, proof *keyProof, sender ReceivedSender) {
	if c.isReader(sender.StableID) {
		return
	}
	enrollment := proof.enrollment(ctx, sender.StableID)
	if enrollment.State == "enrolled" && enrollment.Domain != nil {
		c.statusReader().IDChainEvidence(ctx, nil, IDChainSubject{ID: sender.StableID, DIDKey: sender.DID}, *enrollment.Domain)
	}
}

// serviceReceivedAt is when the reader's service received the message, now for a
// row that does not say it. A time in whole seconds counts to the end of its
// second: the service rounds down, and what may have come after an end did.
func (r *receivedMessage) serviceReceivedAt() time.Time {
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(r.timestamp))
	switch {
	case err != nil:
		return time.Now()
	case at.Nanosecond() == 0:
		return at.Add(time.Second - time.Microsecond)
	}
	return at
}
