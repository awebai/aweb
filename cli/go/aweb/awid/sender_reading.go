package awid

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// What a reader asks about its messages' senders goes to registries that the
// senders chose. A reading bounds that: the rows of one answer of the service
// share one deadline for all of them together, a registry that failed is not
// asked again, and what each answered serves every row. The reader's own
// registries and service are asked as ever, so the mail of its own team never
// waits for anybody else's. What is asked about a sender that has a home already
// (knownSender) has places, a clock and a memory of its own: nothing that others
// send uses them up.
const (
	senderReadingTime = 5 * time.Second
	// senderReadingAsks is how many questions are out at once, of those about
	// known senders and of the rest.
	senderReadingAsks = 32
	// outsideAnswerMax is the most that is read of an outside registry's answer.
	outsideAnswerMax = 2 << 20
	// senderFailureTime is how long a command remembers what failed, and in how
	// long it waits senderReadingTime at most for registries that do not answer.
	senderFailureTime = 30 * time.Second
)

// errNotAsked is a question that a reading had no time left for. It says nothing
// about the registry: one that was not asked is not one that is silent, whose
// saved state would vouch for a key.
var errNotAsked = errors.New("not asked: this reading had no time left for it")

// earlierFailure is the answer for a registry that failed before in the reading.
type earlierFailure struct{ err error }

func (e *earlierFailure) Error() string { return "not asked again: " + e.err.Error() }
func (e *earlierFailure) Unwrap() error { return e.err }

// senderFailures is what a command remembers from one reading to the next.
type senderFailures struct {
	limit  time.Duration
	mu     sync.Mutex
	since  time.Time
	left   time.Duration
	failed map[string]error
}

func newSenderFailures() *senderFailures { return &senderFailures{limit: senderReadingTime} }

// begin gives the time that a reading may take from now.
func (f *senderFailures) begin(now time.Time) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed == nil || now.Sub(f.since) > senderFailureTime {
		f.since, f.left, f.failed = now, f.limit, map[string]error{}
	}
	return f.left
}

func (f *senderFailures) of(whom string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failed[whom]
}

// add remembers that whom failed, when the reading that asked had left to go.
func (f *senderFailures) add(whom string, err error, left time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed[whom] == nil {
		f.failed[whom] = err
	}
	f.left = min(f.left, max(left, 0))
}

type senderReading struct {
	failures *senderFailures
	own      func(origin string) bool
	// No question is begun after last, so that each has at least half the time.
	last, ends time.Time
	slots      chan struct{}
	knownSlots chan struct{}
	mu         sync.Mutex
	answers    map[string]*senderAnswer
	ownFailed  map[string]error
}

// senderAnswer is what one question was answered, for whoever asks it again.
type senderAnswer struct {
	done    chan struct{}
	status  int
	header  http.Header
	body    []byte
	records []string
	err     error
}

type senderReadingKey struct{}

func senderReadingOf(ctx context.Context) *senderReading {
	reading, _ := ctx.Value(senderReadingKey{}).(*senderReading)
	return reading
}

// withSenderReading is ctx for the rows of one answer: the reading it has, or a
// new one. whole gives it the full time, whatever failed before.
func (c *Client) withSenderReading(ctx context.Context, whole bool) context.Context {
	if senderReadingOf(ctx) != nil {
		return ctx
	}
	ctx = WithSenderRosterRead(ctx)
	failures, _ := ctx.Value(senderFailuresKey{}).(*senderFailures)
	if failures == nil {
		failures = newSenderFailures()
	}
	now := time.Now()
	limit := failures.begin(now)
	if whole {
		limit = failures.limit
	}
	return context.WithValue(ctx, senderReadingKey{}, &senderReading{
		failures: failures, own: c.ownOrigin, last: now.Add(limit / 2), ends: now.Add(limit),
		slots: make(chan struct{}, senderReadingAsks), knownSlots: make(chan struct{}, senderReadingAsks), answers: map[string]*senderAnswer{}, ownFailed: map[string]error{},
	})
}

// ownOrigin says whether origin is this reader's own service or registry.
func (c *Client) ownOrigin(origin string) bool {
	if SameRegistryOrigin(origin, c.baseURL) {
		return true
	}
	if registry := c.addressRegistry(); registry != nil && registry.ownOrigin(origin) {
		return true
	}
	chain, ok := c.resolver.(*ChainResolver)
	return ok && chain.DeliveryTeamRegistry != nil && chain.DeliveryTeamRegistry.ownOrigin(origin)
}

func (r *RegistryResolver) ownOrigin(origin string) bool {
	r.mu.Lock()
	fallback, own := r.fallbackRegistryURL, r.ownRegistryURL
	r.mu.Unlock()
	return SameRegistryOrigin(origin, fallback) || SameRegistryOrigin(origin, own) || r.originTrusted(origin)
}

// answerMax is the most that is read of an answer from registryURL.
func (r *RegistryResolver) answerMax(registryURL string) int64 {
	if r.ownOrigin(registryURL) {
		return MaxResponseSize
	}
	return outsideAnswerMax
}

type knownSenderKey struct{}

// knownSender marks what is asked in ctx as asked about an identity that has a
// home: of the home itself, or of the address that its entry holds. An address
// that only the message names is not one of these.
func knownSender(ctx context.Context) context.Context {
	return context.WithValue(ctx, knownSenderKey{}, true)
}

func (c *Client) knownSenderContext(ctx context.Context, stableID, address string) context.Context {
	if c.pinStore == nil || senderReadingOf(ctx) == nil {
		return ctx
	}
	if known, err := c.knownIdentity(stableID); err != nil || known.home == "" {
		return ctx
	}
	c.pinStore.mu.Lock()
	defer c.pinStore.mu.Unlock()
	if pin := c.pinStore.Pins[stableID]; strings.TrimSpace(address) != "" && (pin == nil || pin.Address != c.canonicalTrustAddress(address)) {
		return ctx
	}
	return knownSender(ctx)
}

// ask sends one request of the reading.
func (s *senderReading) ask(req *http.Request, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	origin := registryOriginKey(req.URL.Scheme + "://" + req.URL.Host)
	if s.own(origin) {
		s.mu.Lock()
		failed := s.ownFailed[origin]
		s.mu.Unlock()
		if failed != nil {
			return nil, &earlierFailure{failed}
		}
		resp, err := send(req)
		if err != nil && req.Context().Err() == nil {
			s.mu.Lock()
			s.ownFailed[origin] = err
			s.mu.Unlock()
		}
		return resp, err
	}
	question := req.Method + " " + req.URL.String()
	if req.Body != nil {
		if req.GetBody == nil {
			return nil, fmt.Errorf("%s: a request about a sender must be repeatable", question)
		}
		copied, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(copied)
		if err != nil {
			return nil, err
		}
		question += "\n" + string(body)
	}
	answer := s.once(req.Context(), question, origin, func(ctx context.Context, answer *senderAnswer) error {
		resp, err := send(req.WithContext(ctx))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		answer.status, answer.header = resp.StatusCode, resp.Header
		if answer.body, err = ReadAllBounded(resp.Body, outsideAnswerMax); err != nil {
			if !errors.Is(err, ErrResponseTooLarge) {
				err = &url.Error{Op: "Get", URL: origin, Err: err}
			}
			return err
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
			s.fail(ctx, origin, fmt.Errorf("%s answered %d", origin, resp.StatusCode))
		}
		return nil
	})
	if answer.err != nil {
		return nil, answer.err
	}
	return &http.Response{
		Status: fmt.Sprintf("%d %s", answer.status, http.StatusText(answer.status)), StatusCode: answer.status, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: answer.header.Clone(), Body: io.NopCloser(bytes.NewReader(answer.body)), ContentLength: int64(len(answer.body)), Request: req,
	}, nil
}

// fail remembers that whom failed. What a known sender's registry did not answer
// in its own time is remembered apart, and takes nothing of the others'.
func (s *senderReading) fail(ctx context.Context, whom string, err error) {
	if ctx.Value(knownSenderKey{}) != nil {
		s.failures.add(knownFailure+whom, err, s.failures.limit)
		return
	}
	s.failures.add(whom, err, time.Until(s.ends))
}

const knownFailure = "known "

// once asks a question of whom, once in the reading.
func (s *senderReading) once(ctx context.Context, question, whom string, ask func(context.Context, *senderAnswer) error) *senderAnswer {
	known := ctx.Value(knownSenderKey{}) != nil
	if known {
		question = knownFailure + question
	}
	s.mu.Lock()
	answer, asked := s.answers[question]
	if !asked {
		answer = &senderAnswer{done: make(chan struct{})}
		s.answers[question] = answer
	}
	s.mu.Unlock()
	if asked {
		select {
		case <-answer.done:
			return answer
		case <-ctx.Done():
			return &senderAnswer{err: errors.Join(errNotAsked, ctx.Err())}
		}
	}
	defer close(answer.done)
	slots, ends := s.slots, s.ends
	if known {
		slots = s.knownSlots
		answer.err = s.knownSlot(ctx, whom)
		ends = time.Now().Add(s.failures.limit)
	} else {
		answer.err = s.slot(ctx, whom)
	}
	if answer.err != nil {
		return answer
	}
	defer func() { <-slots }()
	bounded, cancel := context.WithDeadline(ctx, ends)
	defer cancel()
	answer.err = ask(bounded, answer)
	switch {
	case answer.err == nil, errors.Is(answer.err, ErrResponseTooLarge), isTXTNotFound(answer.err):
	case ctx.Err() != nil:
		answer.err = errors.Join(errNotAsked, answer.err) // The caller's end, not whom's.
	default:
		s.fail(ctx, whom, answer.err)
	}
	return answer
}

// knownSlot waits for its turn as long as that takes: each before it ends.
func (s *senderReading) knownSlot(ctx context.Context, whom string) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(errNotAsked, err)
	}
	select {
	case s.knownSlots <- struct{}{}:
	case <-ctx.Done():
		return errors.Join(errNotAsked, ctx.Err())
	}
	if failed := s.failures.of(knownFailure + whom); failed != nil {
		<-s.knownSlots
		return &earlierFailure{failed}
	}
	return nil
}

// slot waits for its turn to ask whom, and refuses what need not or can no
// longer be asked.
func (s *senderReading) slot(ctx context.Context, whom string) error {
	if failed := s.failures.of(whom); failed != nil {
		return &earlierFailure{failed}
	}
	wait := time.NewTimer(time.Until(s.last))
	defer wait.Stop()
	if !time.Now().Before(s.last) {
		return errNotAsked
	}
	select {
	case s.slots <- struct{}{}:
	case <-wait.C:
		return errNotAsked
	case <-ctx.Done():
		return errors.Join(errNotAsked, ctx.Err())
	}
	if failed := s.failures.of(whom); failed != nil {
		<-s.slots
		return &earlierFailure{failed}
	}
	return nil
}

// lookupTXT is resolver's lookup of name, within the reading that ctx has.
func lookupTXT(ctx context.Context, resolver TXTResolver, name string) ([]string, error) {
	reading := senderReadingOf(ctx)
	if reading == nil {
		return resolver.LookupTXT(ctx, name)
	}
	answer := reading.once(ctx, "TXT "+name, "TXT "+name, func(ctx context.Context, answer *senderAnswer) (err error) {
		answer.records, err = resolver.LookupTXT(ctx, name)
		return err
	})
	return answer.records, answer.err
}

// MailSender is what the sender of a mail is asked about by.
func MailSender(m InboxMessage) ReceivedSender {
	return ReceivedSender{Address: m.FromAddress, DID: m.FromDID, StableID: m.FromStableID, IDChain: m.IDChain}
}

// AskSenders is a context for reading mails that are held already, one by one:
// what their senders' registries have to be asked is asked now, side by side.
func (c *Client) AskSenders(ctx context.Context, senders []ReceivedSender) context.Context {
	ctx = c.withSenderReading(ctx, true)
	c.askSenders(ctx, senders)
	return ctx
}

func (c *Client) askMailSenders(ctx context.Context, lists ...[]InboxMessage) {
	var senders []ReceivedSender
	for _, mails := range lists {
		for _, m := range mails {
			senders = append(senders, MailSender(m))
		}
	}
	c.askSenders(ctx, senders)
}

// askSenders asks at once what the rows are judged by, which is then done one
// after the other. It decides and saves nothing, and what it does not foresee is
// asked as a row is judged.
func (c *Client) askSenders(ctx context.Context, senders []ReceivedSender) {
	registry := c.addressRegistry()
	if registry == nil || senderReadingOf(ctx) == nil {
		return
	}
	type who struct{ address, stableID, did string }
	first := map[who]ReceivedSender{}
	for _, sender := range senders {
		if hasPermanentID(sender.StableID) {
			first[who{sender.Address, sender.StableID, sender.DID}] = sender
		}
	}
	if len(first) < 2 {
		return
	}
	var all sync.WaitGroup
	for _, sender := range first {
		all.Go(func() { c.askSender(ctx, registry, sender) })
	}
	all.Wait()
}

func (c *Client) askSender(ctx context.Context, registry *RegistryResolver, sender ReceivedSender) {
	known, err := c.knownIdentity(sender.StableID)
	if err != nil {
		return
	}
	var all sync.WaitGroup
	defer all.Wait()
	home := knownSender(ctx)
	ctx = c.knownSenderContext(ctx, sender.StableID, sender.Address)
	askKey := func(ctx context.Context, at string, registry *RegistryResolver) {
		if at == "" || c.ownOrigin(at) {
			return
		}
		var key didKeyResolutionWire
		kept, ok := registry.loadKeyCache(at, sender.StableID)
		if !ok || kept.CurrentDIDKey != sender.DID {
			if registry.getJSONWithHeaders(ctx, at, "/v1/did/"+urlPathEscape(sender.StableID)+"/key", noCache, &key) != nil {
				return
			}
			if known.state == nil || known.state.CurrentDIDKey != key.CurrentDIDKey || key.CurrentDIDKey != sender.DID {
				_, _ = registry.fetchDIDLog(ctx, at, sender.StableID)
			}
		}
	}
	if known.home != "" {
		all.Go(func() { askKey(home, known.home, registry) })
	}
	if domain, name, addressed := splitRegistryAddress(sender.Address); addressed {
		authority, err := registry.discoverAuthority(ctx, domain)
		if err != nil || c.ownOrigin(authority.RegistryURL) {
			return
		}
		all.Go(func() {
			var address registryAddressResponse
			_ = registry.getAddressJSON(ctx, authority.RegistryURL, domain, name, true, &address)
		})
		if known.home == "" {
			askKey(ctx, authority.RegistryURL, registry)
		}
		return
	}
	chain, ok := c.resolver.(*ChainResolver)
	if known.home != "" || !ok || chain.DeliveryTeamRegistry == nil || sender.IDChain == nil {
		return
	}
	if at, scoped, ok := c.senderChainRegistry(ctx, chain, "", nil, sender); ok && scoped != nil {
		askKey(ctx, at, scoped)
	}
}
