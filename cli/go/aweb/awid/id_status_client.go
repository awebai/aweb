package awid

// The cached identity-tree status client for aw (docs/id-certificates.md §4),
// one policy with the Python CachedRegistryClient. Its cache is in-process
// only: evidence is aged on this process's whole-second clock, an entry
// stamped ahead of that clock is never fresh, and ages are never clamped.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	idStatusPath         = "/v1/id-certificates/status"
	idStatusFreshSeconds = 60
)

// ErrMalformedIDStatus is a successful status answer that is not a JSON
// object within the response size bound.
var ErrMalformedIDStatus = errors.New("malformed identity-tree status answer")

// errNoNamespaceRecord: DNS answered that neither the domain nor one above it has
// an _awid record, so nobody can say under whom its status counts.
var errNoNamespaceRecord = fmt.Errorf("the domain has no _awid record: %w", idCertificateRefusal(IDRefusalEvidenceUnavailable))

// IDStatusClient reads identity-tree status for the chain verifier. Evidence
// aged 60 seconds or less is reused with no DNS or HTTP work. Older evidence
// waits for one refresh shared by every caller of the same request; when that
// attempt fails, the evidence is returned without an age, so it is
// unavailable.
type IDStatusClient struct {
	Registry *RegistryClient
	// Authority discovers the domain's exact or nearest ancestor _awid TXT.
	Authority func(ctx context.Context, domain string) (DomainAuthority, error)
	// Route finds the registry the domain routes to.
	Route func(ctx context.Context, domain string) (string, error)
	// Timeout bounds DNS, routing and HTTP of one attempt together.
	Timeout time.Duration
	// Now is this process's clock in whole seconds.
	Now func() int64

	mu       sync.Mutex
	entries  map[string]*idStatusEntry
	inflight map[string]*idStatusAttempt
}

type idStatusEntry struct {
	fetchedAt int64
	status    map[string]any
	authority map[string]any
}

type idStatusAttempt struct {
	done  chan struct{}
	entry *idStatusEntry
	age   int64
	err   error // why there is no entry
}

// NewIDStatusClient reads status through registry and DNS authority through resolver.
func NewIDStatusClient(registry *RegistryClient, resolver TXTResolver) *IDStatusClient {
	return &IDStatusClient{
		Registry: registry,
		Authority: func(ctx context.Context, domain string) (DomainAuthority, error) {
			return DiscoverAuthoritativeRegistry(ctx, resolver, domain)
		},
		Route:   registry.DiscoverRegistry,
		Timeout: 5 * time.Second,
	}
}

func (c *IDStatusClient) now() int64 {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now().Unix()
}

// FetchIDCertificateStatus POSTs a status request to the registry domain
// routes to. A refused answer is a *RegistryError; a successful answer that is
// not a JSON object is ErrMalformedIDStatus.
func (c *IDStatusClient) FetchIDCertificateStatus(ctx context.Context, domain string, request map[string]any) (map[string]any, error) {
	registryURL, err := c.Route(ctx, domain)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	req, err := c.Registry.newRequest(ctx, "POST", registryURL, idStatusPath, nil, raw)
	if err != nil {
		return nil, err
	}
	resp, err := DoNoRedirectWithTimeout(c.Registry.httpClientFor(registryURL), req, APITimeout())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseRegistryError(resp)
	}
	// A successful answer that cannot be read in full, within the bound, as
	// one JSON object is malformed, not an outage.
	body, err := ReadAllBounded(resp.Body, MaxResponseSize)
	if err != nil {
		return nil, ErrMalformedIDStatus
	}
	var status map[string]any
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if err := d.Decode(&status); err != nil || status == nil || d.More() {
		return nil, ErrMalformedIDStatus
	}
	return status, nil
}

// IDChainEvidence is trusted status evidence for verifying subject's chain in
// domain. Fetch failures never surface as errors.
func (c *IDStatusClient) IDChainEvidence(ctx context.Context, bundle map[string]any, subject IDChainSubject, domain string) *IDChainEvidence {
	evidence, err := c.ReadIDChainEvidence(ctx, bundle, subject, domain)
	if err != nil {
		return unavailableIDChainEvidence()
	}
	return evidence
}

// ReadIDChainEvidence uses the same checked request, cache and freshness rules
// as IDChainEvidence, with the read failure available to callers that require
// current evidence before taking an effect.
func (c *IDStatusClient) ReadIDChainEvidence(ctx context.Context, bundle map[string]any, subject IDChainSubject, domain string) (*IDChainEvidence, error) {
	request, err := IDStatusRequest(bundle, subject, domain)
	if err != nil {
		return nil, err
	}
	if request == nil {
		return nil, idCertificateRefusal(IDRefusalLegacyNoChain)
	}
	return c.evidence(ctx, request)
}

// NamespaceEvidence is trusted status evidence for domain's namespace alone:
// the request with an empty registered-ID list (docs/id-certificates.md
// §4), the namespace root's evidence when it issues a local agent, whose
// did:key is never submitted. Fetch failures never surface as errors.
func (c *IDStatusClient) NamespaceEvidence(ctx context.Context, domain string) *IDChainEvidence {
	if !IDCertificateDomain(domain) {
		return unavailableIDChainEvidence()
	}
	evidence, err := c.evidence(ctx, map[string]any{"v": 1, "domain": domain, "ids": []string{}})
	if err != nil {
		return unavailableIDChainEvidence()
	}
	return evidence
}

func unavailableIDChainEvidence() *IDChainEvidence {
	return &IDChainEvidence{Status: map[string]any{}, NamespaceAuthority: map[string]any{}}
}

// evidence is the cached, shared answer to one status request.
func (c *IDStatusClient) evidence(ctx context.Context, request map[string]any) (*IDChainEvidence, error) {
	key, err := idStatusCacheKey(request)
	if err != nil {
		return nil, err
	}
	for n := 0; ; n++ {
		readAt := c.now()
		cached := c.cachedEntry(key, readAt)
		if cached != nil {
			return idStatusEvidence(cached, readAt-cached.fetchedAt), nil
		}
		attempt := c.attempt(ctx, key, request)
		select {
		case <-attempt.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if attempt.entry != nil {
			return idStatusEvidence(attempt.entry, attempt.age), nil
		}
		// The attempt failed. Its wait is the reader's own, outside the shared
		// attempt and its timeout.
		if !waitOutRegistryThrottle(ctx, attempt.err, n) {
			return nil, attempt.err
		}
	}
}

// cachedEntry returns the stored entry while it is fresh. An entry stamped
// ahead of the clock has no known age, so it is never fresh.
func (c *IDStatusClient) cachedEntry(key string, now int64) *idStatusEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.entries[key]
	if entry == nil {
		return nil
	}
	if now < entry.fetchedAt || now-entry.fetchedAt > idStatusFreshSeconds {
		delete(c.entries, key)
		return nil
	}
	return entry
}

// attempt joins the in-flight refresh for key or starts one. The refresh runs
// detached from any caller, so a cancelled caller leaves it running for the
// others.
func (c *IDStatusClient) attempt(caller context.Context, key string, request map[string]any) *idStatusAttempt {
	domain := request["domain"].(string)
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := c.inflight[key]; a != nil {
		return a
	}
	a := &idStatusAttempt{done: make(chan struct{})}
	if c.inflight == nil {
		c.inflight = map[string]*idStatusAttempt{}
	}
	c.inflight[key] = a
	go c.refresh(senderReadingOf(caller), key, domain, request, a)
	return a
}

// refresh makes one attempt, with DNS authority, routing and HTTP under one
// timeout. The entry is stamped when the attempt began. A malformed
// successful answer is not an outage: it removes the entry, so no older tree
// outlives it.
func (c *IDStatusClient) refresh(reading *senderReading, key, domain string, request map[string]any, a *idStatusAttempt) {
	started := c.now()
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()
	if reading != nil {
		ctx = context.WithValue(ctx, senderReadingKey{}, reading)
	}
	authority, err := c.Authority(ctx, domain)
	var status map[string]any
	if err == nil && authority.DNSName == "" {
		err = errNoNamespaceRecord
	}
	if err == nil && authority.ControllerDID == "" {
		err = idCertificateRefusal(IDRefusalEvidenceUnavailable)
	}
	if err == nil {
		status, err = c.FetchIDCertificateStatus(ctx, domain, request)
	}
	c.mu.Lock()
	defer func() {
		delete(c.inflight, key)
		c.mu.Unlock()
		close(a.done)
	}()
	switch {
	case errors.Is(err, ErrMalformedIDStatus):
		delete(c.entries, key)
	case err == nil:
		entry := &idStatusEntry{
			fetchedAt: started,
			status:    status,
			authority: map[string]any{"domain": domain, "dns_name": authority.DNSName, "inherited": authority.Inherited, "controller_key": authority.ControllerDID},
		}
		if c.entries == nil {
			c.entries = map[string]*idStatusEntry{}
		}
		c.entries[key] = entry
		a.entry = entry
		a.age = c.now() - started
	}
	a.err = err
}

func idStatusCacheKey(request map[string]any) (string, error) {
	raw, err := CanonicalJSONValue(request)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(raw))
	return request["domain"].(string) + ":" + hex.EncodeToString(sum[:]), nil
}

// idStatusEvidence never clamps the age: a negative one is unavailable
// evidence to the verifier.
func idStatusEvidence(entry *idStatusEntry, age int64) *IDChainEvidence {
	seconds := float64(age)
	return &IDChainEvidence{Status: entry.status, NamespaceAuthority: entry.authority, AgeSeconds: &seconds}
}
