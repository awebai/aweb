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
	// Share, when set, has this client keep its cache with the other
	// clients of this process that name the same share. Without it the
	// cache is the client's own.
	Share *IDStatusShare

	own idStatusStore
}

// IDStatusShare names a cache several status clients of one process share:
// the registry origin they read and the namespace authority their caller
// checked for it. A client is given one only by a call site that opts in.
type IDStatusShare struct {
	Origin    string
	Authority DomainAuthority
	// Live is the read of a decision that creates authority
	// (docs/id-certificates.md §4): it reuses no stored entry and joins no
	// earlier refresh, and has no cached fallback. What it reads is kept
	// for the ordinary reads of the share.
	Live bool
	// Dir, when set, is a private directory of the machine's identity home
	// in which the share's entries are also kept, for the machine's other
	// processes that name it (id_status_file.go).
	Dir string
	// LeaveNothing is the share of a command that writes nothing: it is
	// served the directory's entries and leaves none.
	LeaveNothing bool
}

// idStatusStore is one cache: entries and the refreshes under way, by key.
type idStatusStore struct {
	mu       sync.Mutex
	entries  map[string]*idStatusEntry
	inflight map[string]*idStatusAttempt
	// ended is, by key, when the fetch began whose malformed answer ended
	// the key's entries: one a share's directory holds from before then is
	// not taken.
	ended map[string]int64
}

// idStatusShared is this process's shared cache, keyed by share and request.
var idStatusShared idStatusStore

// store is the cache this client keeps its entries in.
func (c *IDStatusClient) store() *idStatusStore {
	if c.Share != nil {
		return &idStatusShared
	}
	return &c.own
}

// key is request's key in this client's cache: within a share, under the
// share's origin and authority.
func (c *IDStatusClient) key(request map[string]any) (string, error) {
	key, err := idStatusCacheKey(request)
	if err != nil || c.Share == nil {
		return key, err
	}
	scope, err := CanonicalJSONValue(map[string]any{"origin": c.Share.Origin, "controller_key": c.Share.Authority.ControllerDID,
		"dns_name": c.Share.Authority.DNSName, "inherited": c.Share.Authority.Inherited})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(scope))
	return hex.EncodeToString(sum[:]) + ":" + key, nil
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
	key, err := c.key(request)
	if err != nil {
		return nil, err
	}
	live := c.Share != nil && c.Share.Live
	for n := 0; ; n++ {
		readAt := c.now()
		if !live {
			if cached := c.cachedEntry(key, readAt); cached != nil {
				return idStatusEvidence(cached, readAt-cached.fetchedAt), nil
			}
		}
		attempt := c.attempt(key, request, live)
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
	fresh := func(entry *idStatusEntry) bool {
		return entry != nil && now >= entry.fetchedAt && now-entry.fetchedAt <= idStatusFreshSeconds
	}
	store := c.store()
	store.mu.Lock()
	entry := store.entries[key]
	if entry != nil && !fresh(entry) {
		delete(store.entries, key)
		entry = nil
	}
	store.mu.Unlock()
	if entry != nil || c.Share == nil || c.Share.Dir == "" {
		return entry
	}
	// What another process of the machine read.
	if entry = c.Share.fileEntry(key); !fresh(entry) {
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if ended, ok := store.ended[key]; ok && entry.fetchedAt <= ended {
		return nil
	}
	if kept := store.entries[key]; kept != nil && kept.fetchedAt >= entry.fetchedAt {
		return kept
	}
	if store.entries == nil {
		store.entries = map[string]*idStatusEntry{}
	}
	store.entries[key] = entry
	return entry
}

// attempt joins the in-flight refresh for key or starts one. The refresh runs
// detached from any caller, so a cancelled caller leaves it running for the
// others. A live read joins none and is joined by none: its refresh is its
// own.
func (c *IDStatusClient) attempt(key string, request map[string]any, live bool) *idStatusAttempt {
	domain := request["domain"].(string)
	a := &idStatusAttempt{done: make(chan struct{})}
	if live {
		go c.refresh(key, domain, request, a, false)
		return a
	}
	store := c.store()
	store.mu.Lock()
	defer store.mu.Unlock()
	if joined := store.inflight[key]; joined != nil {
		return joined
	}
	if store.inflight == nil {
		store.inflight = map[string]*idStatusAttempt{}
	}
	store.inflight[key] = a
	go c.refresh(key, domain, request, a, true)
	return a
}

// refresh makes one attempt, with DNS authority, routing and HTTP under one
// timeout. The entry is stamped when the attempt began. A malformed
// successful answer is not an outage: it removes the entry, so no older tree
// outlives it. shared is whether a is the store's attempt for key, which
// other readers may have joined.
func (c *IDStatusClient) refresh(key, domain string, request map[string]any, a *idStatusAttempt, shared bool) {
	started := c.now()
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()
	authority, err := c.Authority(ctx, domain)
	var status map[string]any
	if err == nil && (authority.ControllerDID == "" || authority.DNSName == "") {
		err = idCertificateRefusal(IDRefusalEvidenceUnavailable)
	}
	if err == nil {
		status, err = c.FetchIDCertificateStatus(ctx, domain, request)
	}
	var entry *idStatusEntry
	if err == nil {
		entry = &idStatusEntry{
			fetchedAt: started,
			status:    status,
			authority: map[string]any{"domain": domain, "dns_name": authority.DNSName, "inherited": authority.Inherited, "controller_key": authority.ControllerDID},
		}
		if c.Share != nil && c.Share.Dir != "" && !c.Share.LeaveNothing {
			c.Share.keepFile(key, entry)
		}
	}
	// The older tree a malformed answer ends is also the one the share's
	// directory holds: the file is removed, by a client that writes there.
	// What was fetched after this fetch began is newer than its answer.
	endsFile := errors.Is(err, ErrMalformedIDStatus) && c.Share != nil && c.Share.Dir != ""
	if endsFile && !c.Share.LeaveNothing {
		if kept := c.Share.fileEntry(key); kept != nil && kept.fetchedAt <= started {
			c.Share.dropFile(key)
		}
	}
	store := c.store()
	store.mu.Lock()
	defer func() {
		if shared {
			delete(store.inflight, key)
		}
		store.mu.Unlock()
		close(a.done)
	}()
	switch {
	case errors.Is(err, ErrMalformedIDStatus):
		if kept := store.entries[key]; kept != nil && kept.fetchedAt <= started {
			delete(store.entries, key)
		}
		if endsFile {
			if store.ended == nil {
				store.ended = map[string]int64{}
			}
			store.ended[key] = started
		}
	case err == nil:
		if store.entries == nil {
			store.entries = map[string]*idStatusEntry{}
		}
		// A live read, which no reader joined, that began before the entry
		// kept here does not replace it with an older observation.
		if kept := store.entries[key]; shared || kept == nil || kept.fetchedAt <= started {
			store.entries[key] = entry
		}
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
