package awid

// Mirrors awid/tests/test_id_status_client.py at 062ad3a7 test by test. This
// client's cache is in-process only, so the shared-store clock rule reduces
// to: an entry stamped ahead of the clock is never fresh, and ages are never
// clamped.
import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const statusTestRegistry = "https://registry.test"

type statusVectors struct {
	Certificates map[string]struct {
		Signed map[string]any `json:"signed"`
	} `json:"certificates"`
	Statuses map[string]map[string]any `json:"status_fixtures"`
	Cases    []struct {
		Name    string         `json:"name"`
		Chain   []string       `json:"chain"`
		Status  string         `json:"status"`
		Subject map[string]any `json:"subject"`
		Cache   *struct {
			Age     float64 `json:"age_seconds"`
			Refresh string  `json:"refresh"`
		} `json:"cache"`
		Expected IDChainResult `json:"expected"`
	} `json:"verification_cases"`
}

func loadStatusVectors(t *testing.T) statusVectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "vectors", "id-certificates-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v statusVectors
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// statusEnv is an AWID status endpoint and DNS whose answers and failures a
// test sets, and the clock both the client and the endpoint read.
type statusEnv struct {
	t      *testing.T
	v      statusVectors
	clock  atomic.Int64
	mu     sync.Mutex
	status map[string]map[string]any
	ctrl   map[string]string

	httpStatus         int
	throttled          int    // how many requests are first answered 429
	retryAfter         string // a 429's Retry-After
	rawBody            []byte
	brokenBody         bool
	dnsFailure         bool
	dnsDelay           time.Duration
	httpDelay          time.Duration
	advanceDuringFetch int64
	gate               map[string]chan struct{}

	requests   []string
	bodies     []string
	dnsLookups []string
	client     *IDStatusClient
}

func newStatusEnv(t *testing.T) *statusEnv {
	t.Helper()
	v := loadStatusVectors(t)
	env := &statusEnv{t: t, v: v, httpStatus: 200, gate: map[string]chan struct{}{}}
	env.clock.Store(1_000_000)
	normal := v.Statuses["normal"]
	env.status = map[string]map[string]any{"example.com": normal}
	env.ctrl = map[string]string{"example.com": openEpochKey(normal)}
	env.client = env.makeClient(5 * time.Second)
	return env
}

func openEpochKey(status map[string]any) string {
	epochs := status["namespace"].(map[string]any)["epochs"].([]any)
	for i := len(epochs) - 1; i >= 0; i-- {
		e := epochs[i].(map[string]any)
		if e["retired_at"] == nil {
			return e["did_key"].(string)
		}
	}
	return ""
}

func (env *statusEnv) makeClient(timeout time.Duration) *IDStatusClient {
	httpClient := &http.Client{Transport: env}
	registry := &RegistryClient{DefaultRegistryURL: statusTestRegistry, HTTPClient: httpClient, Resolver: NewRegistryResolver(httpClient, nil)}
	routeUntrustedRegistriesToInjectedClient(registry)
	return &IDStatusClient{
		Registry:  registry,
		Authority: env.verifyDomain,
		Route:     func(context.Context, string) (string, error) { return statusTestRegistry, nil },
		Timeout:   timeout,
		Now:       env.clock.Load,
	}
}

func (env *statusEnv) set(f func()) {
	env.mu.Lock()
	defer env.mu.Unlock()
	f()
}

func (env *statusEnv) counts() (int, int) {
	env.mu.Lock()
	defer env.mu.Unlock()
	return len(env.requests), len(env.dnsLookups)
}

func (env *statusEnv) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost || r.URL.Path != idStatusPath {
		env.t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
	}
	body, _ := io.ReadAll(r.Body)
	var request struct {
		Domain string `json:"domain"`
	}
	_ = json.Unmarshal(body, &request)
	env.mu.Lock()
	env.requests = append(env.requests, request.Domain)
	env.bodies = append(env.bodies, string(body))
	gate := env.gate[request.Domain]
	delay, status, raw, advance, broken := env.httpDelay, env.httpStatus, env.rawBody, env.advanceDuringFetch, env.brokenBody
	answer := env.status[request.Domain]
	if env.throttled > 0 {
		env.throttled--
		status = 429
	}
	retryAfter := env.retryAfter
	env.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	env.clock.Add(advance)
	respond := func(code int, payload []byte) *http.Response {
		return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(payload)), Request: r}
	}
	if status != 200 {
		r := respond(status, []byte(`{"detail":"registry unavailable"}`))
		if retryAfter != "" {
			r.Header.Set("Retry-After", retryAfter)
		}
		return r, nil
	}
	if broken {
		r := respond(200, nil)
		r.Body = io.NopCloser(io.MultiReader(strings.NewReader(`{"v":1,`), errReader{}))
		return r, nil
	}
	if raw != nil {
		return respond(200, raw), nil
	}
	encoded, _ := json.Marshal(answer)
	return respond(200, encoded), nil
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("connection reset mid-body") }

func (env *statusEnv) verifyDomain(ctx context.Context, domain string) (DomainAuthority, error) {
	env.mu.Lock()
	env.dnsLookups = append(env.dnsLookups, domain)
	delay, failure, controller := env.dnsDelay, env.dnsFailure, env.ctrl[domain]
	env.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return DomainAuthority{}, ctx.Err()
		}
	}
	if failure {
		return DomainAuthority{}, fmt.Errorf("no TXT records found for _awid.%s", domain)
	}
	return DomainAuthority{ControllerDID: controller, RegistryURL: statusTestRegistry, DNSName: "_awid." + domain}, nil
}

func (env *statusEnv) bundle(names ...string) map[string]any {
	var certs []any
	for _, n := range names {
		certs = append(certs, env.v.Certificates[n].Signed)
	}
	return map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": certs}
}

var statusSubject = IDChainSubject{ID: "did:key:z6Mkon22vwz9JoNpGDxCrGZRgeNFTdRTwXYYN3fvAhA3K19x", DIDKey: "did:key:z6Mkon22vwz9JoNpGDxCrGZRgeNFTdRTwXYYN3fvAhA3K19x", TeamMemberDIDKey: "did:key:z6Mkon22vwz9JoNpGDxCrGZRgeNFTdRTwXYYN3fvAhA3K19x"}

func (env *statusEnv) evidence(c *IDStatusClient) *IDChainEvidence {
	if c == nil {
		c = env.client
	}
	return c.IDChainEvidence(context.Background(), env.bundle("alice", "coordinator"), statusSubject, "example.com")
}

func TestReadIDChainEvidencePreservesFetchFailure(t *testing.T) {
	env := newStatusEnv(t)
	env.set(func() {
		env.httpStatus = http.StatusTooManyRequests
		env.retryAfter = "13"
	})
	read := func() (*IDChainEvidence, error) {
		return env.client.ReadIDChainEvidence(t.Context(), env.bundle("alice", "coordinator"), statusSubject, "example.com")
	}
	evidence, err := read()
	var throttled *RegistryError
	if evidence != nil || !errors.As(err, &throttled) ||
		throttled.StatusCode != http.StatusTooManyRequests || throttled.RetryAfter != "13" {
		t.Fatalf("checked read lost the HTTP refusal or retry hint: %v", err)
	}
	legacy := env.evidence(nil)
	if legacy.AgeSeconds != nil || len(legacy.Status) != 0 || len(legacy.NamespaceAuthority) != 0 {
		t.Fatal("the original adapter did not return empty unavailable evidence")
	}
	env.set(func() {
		env.httpStatus = http.StatusServiceUnavailable
		env.retryAfter = "1"
	})
	evidence, err = read()
	var unavailable *RegistryError
	if evidence != nil || !errors.As(err, &unavailable) ||
		unavailable.StatusCode != http.StatusServiceUnavailable || unavailable.RetryAfter != "1" {
		t.Fatalf("checked read lost the unavailable response or retry hint: %v", err)
	}
	env.set(func() {
		env.httpStatus = http.StatusOK
		env.rawBody = []byte("null")
	})
	if evidence, err := read(); evidence != nil || !errors.Is(err, ErrMalformedIDStatus) {
		t.Fatalf("invalid successful reply did not retain its own error: %v", err)
	}
	env.set(func() { env.rawBody = nil })
	if evidence, err := read(); err != nil || evidence == nil || env.verdict(evidence).Reason != "verified" {
		t.Fatalf("a subsequent valid read did not recover: %v", err)
	}
	if requests, _ := env.counts(); requests != 5 {
		t.Fatalf("got %d HTTP requests, want five without any implicit wait or failure cache", requests)
	}
}

func (env *statusEnv) verdict(e *IDChainEvidence) IDChainResult {
	return VerifyIDChain(env.bundle("alice", "coordinator"), statusSubject, e, "example.com")
}

func ageOf(e *IDChainEvidence) any {
	if e.AgeSeconds == nil {
		return nil
	}
	return *e.AgeSeconds
}

func TestStatusClientAFirstReadObservesStatusAndAuthorityTogether(t *testing.T) {
	env := newStatusEnv(t)
	e := env.evidence(nil)
	want := map[string]any{"domain": "example.com", "dns_name": "_awid.example.com", "inherited": false, "controller_key": env.ctrl["example.com"]}
	if !reflect.DeepEqual(e.NamespaceAuthority, want) || ageOf(e) != 0.0 {
		t.Fatalf("evidence %+v", e)
	}
	if got := env.verdict(e); got.Reason != "verified" {
		t.Fatalf("verdict %+v", got)
	}
	if r, d := env.counts(); r != 1 || d != 1 {
		t.Fatalf("requests=%d dns=%d", r, d)
	}
}

// The namespace root's evidence for a local agent is the namespace's alone:
// the request names no registered ID and no did:key, and the answer comes
// with its DNS authority, as a chain's evidence does. A malformed domain asks
// nothing.
func TestStatusClientNamespaceEvidenceAsksForNoRegisteredID(t *testing.T) {
	env := newStatusEnv(t)
	e := env.client.NamespaceEvidence(context.Background(), "example.com")
	if len(env.bodies) != 1 || env.bodies[0] != `{"domain":"example.com","ids":[],"v":1}` {
		t.Fatalf("status requests %q, want the namespace alone", env.bodies)
	}
	want := map[string]any{"domain": "example.com", "dns_name": "_awid.example.com", "inherited": false, "controller_key": env.ctrl["example.com"]}
	if !reflect.DeepEqual(e.NamespaceAuthority, want) || ageOf(e) != 0.0 || e.Status["domain"] != "example.com" {
		t.Fatalf("evidence %+v", e)
	}
	none := env.client.NamespaceEvidence(context.Background(), "not a domain")
	if r, d := env.counts(); r != 1 || d != 1 || none.AgeSeconds != nil || len(none.Status) != 0 {
		t.Fatalf("a malformed domain: requests=%d dns=%d evidence %+v", r, d, none)
	}
}

func TestStatusClientEvidenceIsReusedThrough60SecondsWithoutDNSOrHTTP(t *testing.T) {
	env := newStatusEnv(t)
	env.evidence(nil)
	env.clock.Add(60)
	e := env.evidence(nil)
	if ageOf(e) != 60.0 {
		t.Fatalf("evidence age=%v", ageOf(e))
	}
	if r, d := env.counts(); r != 1 || d != 1 {
		t.Fatalf("a fresh hit did network work: requests=%d dns=%d", r, d)
	}
}

func TestStatusClientAfter60SecondsTheCallerAwaitsARefresh(t *testing.T) {
	env := newStatusEnv(t)
	env.evidence(nil)
	env.clock.Add(61)
	env.set(func() { env.status["example.com"] = env.v.Statuses["alice-revoked-now"] })
	e := env.evidence(nil)
	if !reflect.DeepEqual(e.Status, env.v.Statuses["alice-revoked-now"]) || ageOf(e) != 0.0 {
		t.Fatalf("evidence age=%v", ageOf(e))
	}
	if r, d := env.counts(); r != 2 || d != 2 {
		t.Fatalf("requests=%d dns=%d", r, d)
	}
}

func TestStatusClientEvidencePast60SecondsIsNeverPresented(t *testing.T) {
	env := newStatusEnv(t)
	var age float64
	var expected IDChainResult
	for _, c := range env.v.Cases {
		if c.Name == "cached-status-age-61" {
			age, expected = c.Cache.Age, c.Expected
		}
	}
	stale := &IDChainEvidence{Status: env.status["example.com"], NamespaceAuthority: map[string]any{"domain": "example.com", "dns_name": "_awid.example.com", "inherited": false, "controller_key": env.ctrl["example.com"]}, AgeSeconds: &age}
	if got := env.verdict(stale); !reflect.DeepEqual(got, expected) {
		t.Fatalf("frozen verdict %+v want %+v", got, expected)
	}
	env.evidence(nil)
	env.clock.Add(int64(age))
	refreshed := env.evidence(nil)
	if ageOf(refreshed) != 0.0 || env.verdict(refreshed).Reason != "verified" {
		t.Fatalf("refreshed age=%v verdict=%s", ageOf(refreshed), env.verdict(refreshed).Reason)
	}
}

func TestStatusClientAFailedRefreshOfStaleEvidenceLeavesNone(t *testing.T) {
	for _, failure := range []string{"http-500", "http-429", "dns", "timeout"} {
		t.Run(failure, func(t *testing.T) {
			env := newStatusEnv(t)
			env.evidence(nil)
			env.clock.Add(61)
			client := env.client
			switch failure {
			case "http-500":
				env.set(func() { env.httpStatus = 500 })
			case "http-429":
				env.set(func() { env.httpStatus = 429 })
			case "dns":
				env.set(func() { env.dnsFailure = true })
			case "timeout":
				client = env.makeClient(50 * time.Millisecond)
				env.set(func() { env.httpDelay = time.Second })
			}
			e := env.evidence(client)
			if e.AgeSeconds != nil || env.verdict(e).Reason != "evidence_unavailable" {
				t.Fatalf("age=%v verdict=%s", ageOf(e), env.verdict(e).Reason)
			}
		})
	}
}

func TestStatusClientAFailedFirstReadHasNoEvidence(t *testing.T) {
	env := newStatusEnv(t)
	env.set(func() { env.httpStatus = 429 })
	e := env.evidence(nil)
	if e.AgeSeconds != nil || env.verdict(e).Reason != "evidence_unavailable" {
		t.Fatalf("evidence age=%v", ageOf(e))
	}
}

// Only a context that waits for the registry reads again after a 429: for
// every other reader it is a failed refresh (docs/id-certificates.md), so a
// registry a sender chose cannot stall it.
func TestStatusClientAThrottledReadIsMadeAgainForAContextThatWaits(t *testing.T) {
	read := func(env *statusEnv, ctx context.Context) *IDChainEvidence {
		return env.client.IDChainEvidence(ctx, env.bundle("alice", "coordinator"), statusSubject, "example.com")
	}
	for name, c := range map[string]struct {
		ctx      func(*testing.T) context.Context
		hint     string
		requests int
		answered bool
	}{
		"it waits": {func(*testing.T) context.Context {
			return WithRegistryReadWait(context.Background(), time.Now().Add(time.Hour))
		}, "0", 2, true},
		"it does not wait": {func(*testing.T) context.Context { return context.Background() }, "0", 1, false},
		"the wait is past its deadline": {func(t *testing.T) context.Context {
			ctx, cancel := context.WithTimeout(WithRegistryReadWait(context.Background(), time.Now().Add(time.Hour)), 30*time.Second)
			t.Cleanup(cancel)
			return ctx
		}, "45", 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			env := newStatusEnv(t)
			env.set(func() { env.throttled = 1; env.retryAfter = c.hint })
			e := read(env, c.ctx(t))
			if (e.AgeSeconds != nil) != c.answered {
				t.Fatalf("age=%v", ageOf(e))
			}
			if r, _ := env.counts(); r != c.requests {
				t.Fatalf("requests=%d, want %d", r, c.requests)
			}
		})
	}
}

func TestStatusClientAFailedAttemptDoesNotHoldBackTheNextOne(t *testing.T) {
	env := newStatusEnv(t)
	env.set(func() { env.httpStatus = 503 })
	if e := env.evidence(nil); e.AgeSeconds != nil {
		t.Fatalf("age=%v", ageOf(e))
	}
	env.set(func() { env.httpStatus = 200 })
	if e := env.evidence(nil); ageOf(e) != 0.0 {
		t.Fatalf("age=%v", ageOf(e))
	}
	if r, d := env.counts(); r != 2 || d != 2 {
		t.Fatalf("requests=%d dns=%d", r, d)
	}
}

var statusGlobalSubject = IDChainSubject{ID: "did:aw:44aKNQyvo1xh8rv6TfdfzjTn6nRp", DIDKey: "did:key:z6MkwVDfCg9LbbY6xjH3EZk8YSFQZujV5Y4y1ZWeER9tDiN3"}

func TestStatusClientConcurrentStaleReadersShareOneRefresh(t *testing.T) {
	env := newStatusEnv(t)
	env.evidence(nil)
	env.clock.Add(61)
	gate := make(chan struct{})
	env.set(func() { env.gate["example.com"] = gate })
	results := readStatusConcurrently(t, 10, func(ctx context.Context) *IDChainEvidence {
		return env.client.IDChainEvidence(ctx, env.bundle("alice", "coordinator"), statusSubject, "example.com")
	}, gate)
	for _, e := range results {
		if ageOf(e) != 0.0 {
			t.Fatalf("age=%v", ageOf(e))
		}
	}
	if r, d := env.counts(); r != 2 || d != 2 {
		t.Fatalf("requests=%d dns=%d", r, d)
	}
}

func TestStatusClientConcurrentReadersShareOneFailedAttempt(t *testing.T) {
	env := newStatusEnv(t)
	gate := make(chan struct{})
	env.set(func() { env.gate["example.com"] = gate; env.httpStatus = 503 })
	results := readStatusConcurrently(t, 10, func(ctx context.Context) *IDChainEvidence {
		return env.client.IDChainEvidence(ctx, env.bundle("alice", "coordinator"), statusSubject, "example.com")
	}, gate)
	for _, e := range results {
		if e.AgeSeconds != nil {
			t.Fatalf("age=%v", ageOf(e))
		}
	}
	if r, _ := env.counts(); r != 1 {
		t.Fatalf("requests=%d", r)
	}
}

// IDChainEvidence consults Done after joining its in-flight attempt. Observe
// that boundary so every reader joins before the test releases the response.
type statusAttemptWaitContext struct {
	context.Context
	waiting chan<- struct{}
	once    sync.Once
}

func (ctx *statusAttemptWaitContext) Done() <-chan struct{} {
	ctx.once.Do(func() { ctx.waiting <- struct{}{} })
	return ctx.Context.Done()
}

func readStatusConcurrently(t *testing.T, n int, read func(context.Context) *IDChainEvidence, gate chan struct{}) []*IDChainEvidence {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var release sync.Once
	unblock := func() { release.Do(func() { close(gate) }) }
	defer unblock()
	waiting := make(chan struct{}, n)
	results := make([]*IDChainEvidence, n)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		readerContext := &statusAttemptWaitContext{Context: ctx, waiting: waiting}
		go func(i int, readerContext context.Context) {
			defer wg.Done()
			results[i] = read(readerContext)
		}(i, readerContext)
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for joined := 0; joined < n; joined++ {
		select {
		case <-waiting:
		case <-deadline.C:
			t.Fatalf("only %d of %d readers joined the shared attempt", joined, n)
		}
	}
	unblock()
	select {
	case <-finished:
	case <-deadline.C:
		t.Fatal("status readers did not finish after the shared attempt was released")
	}
	return results
}

func TestStatusClientACancelledReaderDoesNotCancelTheSharedRefresh(t *testing.T) {
	env := newStatusEnv(t)
	gate := make(chan struct{})
	env.set(func() { env.gate["example.com"] = gate })
	ctx, cancel := context.WithCancel(context.Background())
	cancelled := make(chan *IDChainEvidence)
	go func() {
		cancelled <- env.client.IDChainEvidence(ctx, env.bundle("alice", "coordinator"), statusSubject, "example.com")
	}()
	for r, _ := env.counts(); r == 0; r, _ = env.counts() {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if e := <-cancelled; e.AgeSeconds != nil {
		t.Fatalf("a cancelled reader got evidence age=%v", ageOf(e))
	}
	done := make(chan *IDChainEvidence)
	go func() { done <- env.evidence(nil) }()
	time.Sleep(20 * time.Millisecond)
	close(gate)
	e := <-done
	if ageOf(e) != 0.0 {
		t.Fatalf("age=%v", ageOf(e))
	}
	if r, _ := env.counts(); r != 1 {
		t.Fatalf("the shared refresh was restarted: requests=%d", r)
	}
}

func TestStatusClientOneTimeoutBoundsDNSAndHTTPTogether(t *testing.T) {
	env := newStatusEnv(t)
	client := env.makeClient(150 * time.Millisecond)
	env.set(func() { env.dnsDelay = 100 * time.Millisecond; env.httpDelay = 100 * time.Millisecond })
	started := time.Now()
	e := env.evidence(client)
	if e.AgeSeconds != nil {
		t.Fatalf("age=%v", ageOf(e))
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("the attempt took %v", elapsed)
	}
}

func TestStatusClientAStalledDomainDoesNotDelayAnotherDomain(t *testing.T) {
	env := newStatusEnv(t)
	other := map[string]any{}
	for k, v := range env.status["example.com"] {
		other[k] = v
	}
	other["domain"] = "other.example"
	gate := make(chan struct{})
	defer close(gate)
	env.set(func() {
		env.status["other.example"] = other
		env.ctrl["other.example"] = env.ctrl["example.com"]
		env.gate["other.example"] = gate
	})
	go env.client.IDChainEvidence(context.Background(), nil, statusGlobalSubject, "other.example")
	for r, _ := env.counts(); r == 0; r, _ = env.counts() {
		time.Sleep(time.Millisecond)
	}
	done := make(chan *IDChainEvidence)
	go func() { done <- env.evidence(nil) }()
	select {
	case e := <-done:
		if ageOf(e) != 0.0 {
			t.Fatalf("age=%v", ageOf(e))
		}
	case <-time.After(time.Second):
		t.Fatal("a stalled domain delayed another domain")
	}
}

func TestStatusClientAStalledDomainDoesNotAgeAnotherDomainsEntry(t *testing.T) {
	env := newStatusEnv(t)
	other := map[string]any{}
	for k, v := range env.status["example.com"] {
		other[k] = v
	}
	other["domain"] = "other.example"
	env.set(func() {
		env.status["other.example"] = other
		env.ctrl["other.example"] = env.ctrl["example.com"]
	})
	env.evidence(nil)
	env.clock.Add(30)
	env.client.IDChainEvidence(context.Background(), nil, statusGlobalSubject, "other.example")
	env.clock.Add(31)
	env.set(func() { env.httpStatus = 503 })
	if e := env.evidence(nil); e.AgeSeconds != nil {
		t.Fatalf("age=%v", ageOf(e))
	}
	if e := env.client.IDChainEvidence(context.Background(), nil, statusGlobalSubject, "other.example"); ageOf(e) != 31.0 {
		t.Fatalf("other domain age=%v", ageOf(e))
	}
}

func TestStatusClientTheObservationTimeIsWhenTheRefreshBegan(t *testing.T) {
	env := newStatusEnv(t)
	env.set(func() { env.advanceDuringFetch = 7 })
	first := env.evidence(nil)
	if ageOf(first) != 7.0 {
		t.Fatalf("returned age=%v", ageOf(first))
	}
	env.set(func() { env.advanceDuringFetch = 0 })
	env.clock.Add(53)
	if e := env.evidence(nil); ageOf(e) != 60.0 {
		t.Fatalf("stored age=%v", ageOf(e))
	}
}

func TestStatusClientAnEntryStampedAheadOfTheClockIsRefreshed(t *testing.T) {
	env := newStatusEnv(t)
	env.evidence(nil)
	env.clock.Add(-10)
	e := env.evidence(nil)
	if ageOf(e) != 0.0 {
		t.Fatalf("age=%v", ageOf(e))
	}
	if r, _ := env.counts(); r != 2 {
		t.Fatalf("requests=%d", r)
	}
}

func TestStatusClientAClockSteppingBackDuringARefreshLeavesItsEvidenceUnavailable(t *testing.T) {
	env := newStatusEnv(t)
	env.set(func() { env.advanceDuringFetch = -3 })
	e := env.evidence(nil)
	if ageOf(e) != -3.0 || env.verdict(e).Reason != "evidence_unavailable" {
		t.Fatalf("age=%v verdict=%s", ageOf(e), env.verdict(e).Reason)
	}
}

func TestStatusClientAnUnreadableRefusalIsAFailedRefresh(t *testing.T) {
	env := newStatusEnv(t)
	env.evidence(nil)
	env.clock.Add(61)
	env.set(func() { env.httpStatus = 502; env.rawBody = []byte("\xff not json") })
	e := env.evidence(nil)
	if e.AgeSeconds != nil || env.verdict(e).Reason != "evidence_unavailable" {
		t.Fatalf("age=%v verdict=%s", ageOf(e), env.verdict(e).Reason)
	}
}

func TestStatusClientASuccessfulAnswerReplacesPriorEvidence(t *testing.T) {
	for _, fixture := range []string{"human-not-registered", "alice-revoked-now", "root-replaced"} {
		t.Run(fixture, func(t *testing.T) {
			env := newStatusEnv(t)
			env.evidence(nil)
			env.clock.Add(61)
			env.set(func() {
				env.status["example.com"] = env.v.Statuses[fixture]
				env.ctrl["example.com"] = openEpochKey(env.v.Statuses[fixture])
			})
			if e := env.evidence(nil); !reflect.DeepEqual(e.Status, env.v.Statuses[fixture]) {
				t.Fatal("the answer did not replace the prior evidence")
			}
			env.clock.Add(60)
			if e := env.evidence(nil); !reflect.DeepEqual(e.Status, env.v.Statuses[fixture]) {
				t.Fatal("the replaced evidence was not reused")
			}
			if r, _ := env.counts(); r != 2 {
				t.Fatalf("requests=%d", r)
			}
		})
	}
}

func TestStatusClientContradictoryAuthorityIsKeptAsCurrentAndNeverVerifies(t *testing.T) {
	env := newStatusEnv(t)
	env.evidence(nil)
	env.clock.Add(61)
	env.set(func() { env.ctrl["example.com"] = "did:key:z6MkmtWtY63GQVBrpMyRJWEzsnxfsGkemu6CtMDwGTv4RYj2" })
	e := env.evidence(nil)
	if e.NamespaceAuthority["controller_key"] != "did:key:z6MkmtWtY63GQVBrpMyRJWEzsnxfsGkemu6CtMDwGTv4RYj2" || ageOf(e) != 0.0 || env.verdict(e).Reason != "evidence_unavailable" {
		t.Fatalf("authority=%v verdict=%s", e.NamespaceAuthority, env.verdict(e).Reason)
	}
	env.clock.Add(61)
	env.set(func() { env.httpStatus = 503 })
	if e := env.evidence(nil); env.verdict(e).Reason != "evidence_unavailable" {
		t.Fatalf("an outage restored the older tree: %s", env.verdict(e).Reason)
	}
}

func TestStatusClientAMalformedSuccessfulAnswerIsUnavailableAndEndsTheOldTree(t *testing.T) {
	oversized := `{"x":"` + strings.Repeat("a", MaxResponseSize) + `"}`
	for name, body := range map[string]string{"array": "[]", "not json": "not json", "string": `"text"`, "null": "null", "trailing value": `{"v":1} []`, "oversized": oversized, "read error": ""} {
		t.Run(name, func(t *testing.T) {
			env := newStatusEnv(t)
			env.evidence(nil)
			env.clock.Add(61)
			env.set(func() {
				env.rawBody = []byte(body)
				env.brokenBody = name == "read error"
			})
			e := env.evidence(nil)
			if e.AgeSeconds != nil || env.verdict(e).Reason != "evidence_unavailable" {
				t.Fatalf("age=%v verdict=%s", ageOf(e), env.verdict(e).Reason)
			}
			env.set(func() { env.rawBody = nil; env.brokenBody = false })
			env.clock.Add(1)
			if e := env.evidence(nil); ageOf(e) != 0.0 {
				t.Fatalf("age=%v", ageOf(e))
			}
			if r, _ := env.counts(); r != 3 {
				t.Fatalf("the old tree was reused: requests=%d", r)
			}
		})
	}
}

func TestStatusClientAChainlessLocalSubjectCreatesNoRegistryDependency(t *testing.T) {
	env := newStatusEnv(t)
	e := env.client.IDChainEvidence(context.Background(), nil, statusSubject, "example.com")
	if e.AgeSeconds != nil {
		t.Fatalf("age=%v", ageOf(e))
	}
	if r, d := env.counts(); r != 0 || d != 0 {
		t.Fatalf("requests=%d dns=%d", r, d)
	}
}

func TestStatusClientABundleForAnotherDomainCreatesNoRegistryDependency(t *testing.T) {
	env := newStatusEnv(t)
	env.client.IDChainEvidence(context.Background(), env.bundle("alice", "coordinator"), statusSubject, "other.example")
	if r, d := env.counts(); r != 0 || d != 0 {
		t.Fatalf("requests=%d dns=%d", r, d)
	}
}

func TestStatusClientTheRawStatusFetchErrorsOnARateLimitedAnswer(t *testing.T) {
	env := newStatusEnv(t)
	env.set(func() { env.httpStatus = 429 })
	request, err := IDStatusRequest(env.bundle("alice", "coordinator"), statusSubject, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	status, err := env.client.FetchIDCertificateStatus(context.Background(), "example.com", request)
	var registryErr *RegistryError
	if status != nil || !errors.As(err, &registryErr) || registryErr.StatusCode != 429 {
		t.Fatalf("status=%v err=%v", status, err)
	}
	if strings.TrimSpace(err.Error()) == "" {
		t.Fatal("empty error")
	}
}

// shared is a new client of env that shares its cache as share says.
func (env *statusEnv) shared(share IDStatusShare) *IDStatusClient {
	c := env.makeClient(5 * time.Second)
	c.Share = &share
	return c
}

// TestStatusClientsOfOneProcessShareOneRead: clients that name the same
// registry origin and the same checked namespace authority share one cache,
// so the second client's read of the same request is no DNS or HTTP work.
// Another origin, another authority and another request are read for
// themselves, and a client that shares nothing never sees a shared entry.
func TestStatusClientsOfOneProcessShareOneRead(t *testing.T) {
	env := newStatusEnv(t)
	t.Cleanup(forgetSharedIDStatus)
	forgetSharedIDStatus()
	here := IDStatusShare{Origin: statusTestRegistry, Authority: DomainAuthority{ControllerDID: env.ctrl["example.com"], DNSName: "_awid.example.com"}}
	first := env.evidence(env.shared(here))
	env.clock.Add(60)
	second := env.evidence(env.shared(here))
	if r, d := env.counts(); r != 1 || d != 1 || ageOf(first) != 0.0 || ageOf(second) != 60.0 {
		t.Fatalf("a second client of the same share: requests=%d dns=%d ages %v %v", r, d, ageOf(first), ageOf(second))
	}
	// Past 60 seconds the shared entry is no evidence, as a client's own.
	env.clock.Add(1)
	if e := env.evidence(env.shared(here)); ageOf(e) != 0.0 {
		t.Fatalf("a shared entry 61 seconds old was presented: age %v", ageOf(e))
	}
	if r, _ := env.counts(); r != 2 {
		t.Fatalf("requests=%d, want a refresh", r)
	}
	want := 2
	for what, other := range map[string]IDStatusShare{
		"another origin":         {Origin: "https://other.registry.test", Authority: here.Authority},
		"another controller":     {Origin: here.Origin, Authority: DomainAuthority{ControllerDID: "did:key:z6MkOther", DNSName: here.Authority.DNSName}},
		"another record":         {Origin: here.Origin, Authority: DomainAuthority{ControllerDID: here.Authority.ControllerDID, DNSName: "_awid.com"}},
		"an inherited authority": {Origin: here.Origin, Authority: DomainAuthority{ControllerDID: here.Authority.ControllerDID, DNSName: here.Authority.DNSName, Inherited: true}},
	} {
		env.evidence(env.shared(other))
		if want++; len(env.requests) != want {
			t.Fatalf("a client sharing under %s made %d requests in all, want %d", what, len(env.requests), want)
		}
	}
	// Another request under the same share.
	env.shared(here).NamespaceEvidence(context.Background(), "example.com")
	if want++; len(env.requests) != want {
		t.Fatalf("another request: %d requests, want %d", len(env.requests), want)
	}
	// A client that shares nothing reads for itself, and leaves nothing for
	// those that share.
	env.evidence(env.makeClient(5 * time.Second))
	if want++; len(env.requests) != want {
		t.Fatalf("a client that shares nothing: %d requests, want %d", len(env.requests), want)
	}
}

// TestStatusClientALiveReadReusesNothingAndIsKeptForOthers: a decision that
// creates authority reads live (docs/id-certificates.md §4): it reuses no
// stored entry, its own or a shared one. What it read is kept for the
// ordinary reads that share its cache.
func TestStatusClientALiveReadReusesNothingAndIsKeptForOthers(t *testing.T) {
	env := newStatusEnv(t)
	t.Cleanup(forgetSharedIDStatus)
	forgetSharedIDStatus()
	here := IDStatusShare{Origin: statusTestRegistry, Authority: DomainAuthority{ControllerDID: env.ctrl["example.com"], DNSName: "_awid.example.com"}}
	live := here
	live.Live = true
	env.evidence(env.shared(here))
	env.clock.Add(5)
	env.set(func() { env.status["example.com"] = env.v.Statuses["alice-revoked-now"] })
	decided := env.shared(live)
	if e := env.evidence(decided); ageOf(e) != 0.0 || !reflect.DeepEqual(e.Status, env.v.Statuses["alice-revoked-now"]) {
		t.Fatalf("a live read with a fresh shared entry present: age %v", ageOf(e))
	}
	// The same live client again, a second later: live again.
	env.clock.Add(1)
	if e := env.evidence(decided); ageOf(e) != 0.0 {
		t.Fatalf("a live client reused its own entry: age %v", ageOf(e))
	}
	if r, _ := env.counts(); r != 3 {
		t.Fatalf("requests=%d, want one for the ordinary read and one for each live read", r)
	}
	// An ordinary read after it is served what the live read saw.
	env.clock.Add(10)
	if e := env.evidence(env.shared(here)); ageOf(e) != 10.0 || !reflect.DeepEqual(e.Status, env.v.Statuses["alice-revoked-now"]) {
		t.Fatalf("an ordinary read after a live one: age %v", ageOf(e))
	}
	if r, _ := env.counts(); r != 3 {
		t.Fatalf("requests=%d: the ordinary read was not served by the live read's answer", r)
	}
	// A live read that fails has no evidence: there is no cached fallback.
	env.set(func() { env.httpStatus = http.StatusServiceUnavailable })
	if e := env.evidence(env.shared(live)); e.AgeSeconds != nil {
		t.Fatalf("a failed live read presented evidence aged %v", ageOf(e))
	}
}
