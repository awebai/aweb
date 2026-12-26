package awid

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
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
	// outsideAnswerMax is the most that is read of an outside registry's history of
	// an identity, and outsideSmallMax of any other answer.
	outsideAnswerMax = 2 << 20
	outsideSmallMax  = 64 << 10
	// senderReadingKeeps is the most that a reading keeps of outside answers
	// together, of those about known senders and of the rest.
	senderReadingKeeps = 32 << 20
	// senderFailureTime is how long a command remembers what failed, and in how
	// long it waits senderReadingTime at most for registries that do not answer.
	senderFailureTime = 30 * time.Second
	// senderFailuresKept is how many failures are remembered in that time. One
	// more is not: whoever it was is asked again, and the time that takes counts.
	senderFailuresKept = 1000
	// quickSenderTime is what a reader that must not stand still gives outside
	// registries in that time (WithQuickSenders).
	quickSenderTime = time.Second
)

// errNotAsked is a question that a reading had no time left for. It says nothing
// about the registry: one that was not asked is not one that is silent, whose
// saved state would vouch for a key.
var errNotAsked = errors.New("not asked: this reading had no time left for it")

// readerLateness is how much later than its time a question may end and still say
// something about whom it was asked of. A home is silent only when the reader can
// show that it was listening (docs/trust-model.md).
const readerLateness = time.Second

// listening measures one question. The monotonic clock stands still on some
// systems while the machine sleeps, so the wall clock is looked at too.
type listening struct {
	wall  func() time.Time
	since time.Time
	at    time.Time
}

func (f *senderFailures) listen() listening {
	wall := f.wall
	if wall == nil {
		wall = time.Now
	}
	return listening{wall: wall, since: time.Now(), at: wall().Round(0)}
}

// heldUp says whether more time passed than given and readerLateness: the reader
// was held up, by its own work, a busy machine or one that slept.
func (l listening) heldUp(given time.Duration) bool {
	return l.passed() > given+readerLateness
}

func (l listening) passed() time.Duration {
	return max(time.Since(l.since), l.wall().Round(0).Sub(l.at))
}

// earlierFailure is the answer for a registry that failed before in the reading.
type earlierFailure struct{ err error }

func (e *earlierFailure) Error() string { return "not asked again: " + e.err.Error() }
func (e *earlierFailure) Unwrap() error { return e.err }

// senderFailures is what a command remembers from one reading to the next.
type senderFailures struct {
	wall  func() time.Time // The wall clock: time.Now, but for tests.
	limit time.Duration
	mu    sync.Mutex
	since time.Time
	left  time.Duration
	// knownLeft is what is left for the known senders' registries, together.
	knownLeft time.Duration
	// quickLeft is what is left for readings that must not stand still.
	quickLeft time.Duration
	failed    map[string]error
}

// WithSenderFailures shares, among the readings of ctx, which outside registries
// failed lately and the time that they have taken, and nothing else of what is
// read: for a reader that runs for long, outside the scope of one command
// (WithSenderRosterRead has it too).
func WithSenderFailures(ctx context.Context) context.Context {
	if ctx.Value(senderFailuresKey{}) != nil {
		return ctx
	}
	return context.WithValue(ctx, senderFailuresKey{}, newSenderFailures())
}

func newSenderFailures() *senderFailures { return &senderFailures{limit: senderReadingTime} }

// begin gives the time that a reading may take from now, and for known senders.
func (f *senderFailures) begin(now time.Time) (left, known, quick time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed == nil || now.Sub(f.since) > senderFailureTime {
		f.since, f.left, f.knownLeft, f.quickLeft, f.failed = now, f.limit, 2*f.limit, min(quickSenderTime, f.limit), map[string]error{}
	}
	return f.left, f.knownLeft, f.quickLeft
}

func (f *senderFailures) of(whom string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failed[whom]
}

// add remembers that whom failed.
func (f *senderFailures) add(whom string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed[whom] == nil && len(f.failed) < senderFailuresKept {
		f.failed[whom] = err
	}
}

func (f *senderFailures) spendQuick(took time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.quickLeft = max(f.quickLeft-took, 0)
}

// spend takes from the time that is left what a check of a history took.
func (f *senderFailures) spend(took time.Duration, known bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if known {
		f.knownLeft = max(f.knownLeft-took, 0)
	} else {
		f.left = max(f.left-took, 0)
	}
}

type senderReading struct {
	failures *senderFailures
	own      func(origin string) bool
	// times and knownTimes are the time for whoever has no home yet and for known
	// senders (until).
	times, knownTimes askTimes
	slots             chan struct{}
	knownSlots        chan struct{}
	mu                sync.Mutex
	answers           map[string]*senderAnswer
	ownFailed         map[string]error
	ownUsed           time.Duration // What failures of the own ones took.
	// leftOut is set when a question was not asked for want of time. The rows are
	// judged one after another, and each looks at it (judged).
	leftOut atomic.Bool
	judging atomic.Bool // A row is judged now.
	// kept and knownKept are the bytes of the answers kept, and rows how many rows
	// of each identity are still to be judged.
	kept, knownKept atomic.Int64
	rows            map[string]int
	// How long the checks of histories took.
	checked, knownChecked, ownChecked atomic.Int64
	counted                           bool
	// quick is a reading of a reader that must not stand still.
	quick atomic.Bool
	// heads are the histories whose signatures were checked, for the rows that
	// follow.
	heads map[string]checkedLog
	// beforehand: the questions were asked before the rows are judged, and
	// knownThen is what was known then of each identity (AskSenders).
	beforehand bool
	knownThen  map[string]knownIdentity
	// The time of the questions that are out: about known senders, about the rest,
	// and all.
	knownSpent, spent, allSpent spentTime
}

// spentTime is the time in which questions of one kind were out. Those that are out
// together count once.
type spentTime struct {
	out    int
	since  time.Time
	failed bool
	heldUp bool
}

// begun counts the time of a question until done says how it ended. For a reader
// that must not stand still all of it counts, and so it does for whoever has no home
// yet. Of the questions about known senders only what hangs or breaks off does: a
// home that answers takes nothing from the next one. Nor does the time count in
// which the reader itself was held up.
func (s *senderReading) begun(known bool) (done func(failed, heldUp bool)) {
	spent := &s.spent
	if known {
		spent = &s.knownSpent
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, one := range []*spentTime{spent, &s.allSpent} {
		if one.out++; one.out == 1 {
			one.since, one.failed, one.heldUp = time.Now(), false, false
		}
	}
	return func(failed, heldUp bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, one := range []*spentTime{spent, &s.allSpent} {
			one.failed, one.heldUp = one.failed || failed, one.heldUp || heldUp
			if one.out--; one.out > 0 || one.heldUp {
				continue
			}
			took := time.Since(one.since)
			switch {
			case one == &s.allSpent:
				if s.quick.Load() {
					s.failures.spendQuick(took)
				}
			case !known || one.failed:
				s.failures.spend(took, known)
			}
		}
	}
}

// checkedLog is what the check of a history's own entries and signatures found. It
// is kept with these entries, and stands for no others: a registry may tell
// another history of the same identity at the next question.
type checkedLog struct {
	entries []DidKeyEvidence
	head    *VerifiedLogHead
	err     error
}

// verifyLog is VerifyDidLogEntries, done once for each history of the reading. It
// says nothing of what this reader knew before, which every judgement compares.
func (s *senderReading) verifyLog(ctx context.Context, registryURL, stableID string, entries []DidKeyEvidence, now time.Time) (*VerifiedLogHead, error) {
	if s == nil {
		return VerifyDidLogEntries(stableID, entries, now)
	}
	key := logKey(ctx, registryURL, stableID)
	if checked := s.checkedOf(key, entries); checked != nil {
		return checked.head, checked.err
	}
	checked := checkedLog{entries: entries}
	checked.head, checked.err = VerifyDidLogEntries(stableID, entries, now)
	s.mu.Lock()
	s.heads[key] = checked
	s.mu.Unlock()
	if checked.err != nil {
		// Wrong in itself, whatever this reader knows and whichever key was named
		// a moment before.
		s.failures.add(key, checked.err)
	}
	return checked.head, checked.err
}

// checkedOf is the check of exactly these entries, or nil.
func (s *senderReading) checkedOf(key string, entries []DidKeyEvidence) *checkedLog {
	s.mu.Lock()
	checked, kept := s.heads[key]
	s.mu.Unlock()
	if !kept || !reflect.DeepEqual(checked.entries, entries) {
		return nil
	}
	return &checked
}

// askTimes is when the last question of a kind may begin, and when all of them end.
type askTimes struct{ last, ends time.Time }

// setTimes gives the reading its time from now on: left for whoever has no home
// yet, known for known senders, which take nothing from each other. A question is
// begun only while at least half of the time that one has is left.
func (s *senderReading) setTimes(now time.Time, left, known time.Duration, quick bool) {
	s.times = askTimes{last: now.Add(left / 2), ends: now.Add(left)}
	s.knownTimes = askTimes{last: now.Add(known - s.failures.limit/2), ends: now.Add(known)}
	if quick {
		s.knownTimes.last = now.Add(known / 2)
	}
	s.quick.Store(quick)
}

// until says until when a question of a kind may begin, and when one that begins
// now ends. A known sender's has its full time once it has begun, but for a reader
// that must not stand still.
func (s *senderReading) until(known bool) askTimes {
	switch {
	case !known:
		return s.times
	case s.quick.Load():
		return s.knownTimes
	}
	return askTimes{last: s.knownTimes.last, ends: time.Now().Add(s.failures.limit)}
}

// asked ends the time of a reading whose questions were asked beforehand: what was
// not foreseen has the short time.
func (s *senderReading) asked() {
	s.setTimes(time.Now(), quickSenderTime, quickSenderTime, true)
	s.beforehand = true
}

// judged runs the judgement of one row, of a message of stableID, and says whether
// a question of it was left out. The history of an identity is let go with its
// last row.
func (s *senderReading) judged(stableID string, judge func() error) (leftOut bool, err error) {
	s.leftOut.Store(false)
	s.judging.Store(true)
	err = judge()
	s.judging.Store(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rows[stableID]--; s.rows[stableID] == 0 {
		s.letGoLocked(stableID)
	}
	return s.leftOut.Load(), err
}

// letGoLocked forgets what was answered about an identity.
func (s *senderReading) letGoLocked(stableID string) {
	about := "/v1/did/" + urlPathEscape(stableID) + "/"
	for question, answer := range s.answers {
		if strings.Contains(question, about) {
			s.keptBy(strings.HasPrefix(question, knownFailure)).Add(-int64(len(answer.body)))
			delete(s.answers, question)
		}
	}
	for key := range s.heads {
		if strings.HasSuffix(key, " "+stableID) {
			delete(s.heads, key)
		}
	}
}

// knownNow compares what is known of an identity as its message is judged with what
// was known when it was asked about beforehand (AskSenders). When that has moved,
// the answers are older than what is known, and it is asked about again.
func (s *senderReading) knownNow(stableID string, known knownIdentity) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if then, asked := s.knownThen[stableID]; asked && s.beforehand && !sameKnown(then, known) {
		s.letGoLocked(stableID)
		s.knownThen[stableID] = known
	}
}

func sameKnown(a, b knownIdentity) bool {
	if a.home != b.home || (a.state == nil) != (b.state == nil) {
		return false
	}
	return a.state == nil || a.state.Seq == b.state.Seq && a.state.EntryHash == b.state.EntryHash
}

func logKey(ctx context.Context, registryURL, stableID string) string {
	key := "log " + registryURL + " " + stableID
	if ctx.Value(knownSenderKey{}) != nil {
		key = knownFailure + key
	}
	return key
}

// badLog is what was wrong with the history that registryURL gave of stableID
// lately, or nil: it is not read and checked anew for each message.
func (s *senderReading) badLog(ctx context.Context, registryURL, stableID string) error {
	if s == nil {
		return nil
	}
	return s.failures.of(logKey(ctx, registryURL, stableID))
}

// checkLog runs the check of a history, whose signatures take time: it counts in
// the time of whoever was asked about, and is left out when that is used up.
func (s *senderReading) checkLog(ctx context.Context, registryURL, stableID string, entries []DidKeyEvidence, check func() ([]DidKeyEvidence, *StableIdentityVerification)) ([]DidKeyEvidence, *StableIdentityVerification) {
	if s == nil {
		return check()
	}
	used, most := &s.checked, s.failures.limit
	switch {
	case ctx.Value(knownSenderKey{}) != nil:
		used, most = &s.knownChecked, 2*s.failures.limit
	case s.own(registryURL):
		used, most = &s.ownChecked, APITimeout()
	}
	late := s.quick.Load() && !s.own(registryURL) && s.checkedOf(logKey(ctx, registryURL, stableID), entries) == nil &&
		!time.Now().Before(s.until(ctx.Value(knownSenderKey{}) != nil).last)
	if late || time.Duration(used.Load()) >= most {
		s.leftOut.Store(true)
		return nil, &StableIdentityVerification{Outcome: StableIdentityDegraded, Error: errNotAsked.Error(), ReadError: errNotAsked}
	}
	started := time.Now()
	verified, result := check()
	took := time.Since(started)
	used.Add(int64(took))
	if s.quick.Load() && !s.own(registryURL) {
		s.failures.spendQuick(took)
	}
	if used != &s.ownChecked {
		s.failures.spend(took, used == &s.knownChecked)
	}
	return verified, result
}

func (s *senderReading) keptBy(known bool) *atomic.Int64 {
	if known {
		return &s.knownKept
	}
	return &s.kept
}

// keep reads an answer up to limit, while the reading may keep more.
func (s *senderReading) keep(body io.Reader, limit int64, known bool) ([]byte, error) {
	kept, read, room := s.keptBy(known), int64(0), int64(senderReadingKeeps)
	if s.judging.Load() {
		// One row is judged at a time, and has a place of its own: what is kept for
		// the rows after it does not keep it out.
		room += outsideAnswerMax
	}
	data, err := ReadAllBounded(readerFunc(func(p []byte) (int, error) {
		n, err := body.Read(p)
		read += int64(n)
		if kept.Add(int64(n)) > room {
			return n, errNotAsked
		}
		return n, err
	}), limit)
	if err != nil {
		kept.Add(-read)
	}
	return data, err
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// senderAnswer is what one question was answered, for whoever asks it again.
type senderAnswer struct {
	done    chan struct{}
	status  int
	header  http.Header
	body    []byte
	records []string
	err     error
	// heldUp: the reader was, while it asked.
	heldUp bool
}

// heardBody is the body of an answer about a sender, and whether the reader was
// held up while it asked for it.
type heardBody struct {
	io.ReadCloser
	reading *senderReading
	heldUp  func() bool
}

// unheard is err, why the answer resp does not read, and that nobody was asked when
// the reader was held up meanwhile: an answer that came to nothing then says nothing
// of whoever gave it.
func unheard(resp *http.Response, err error) error {
	body, ok := resp.Body.(heardBody)
	if !ok || err == nil || errors.Is(err, ErrResponseTooLarge) || !body.heldUp() {
		return err
	}
	body.reading.leftOut.Store(true)
	return errors.Join(errNotAsked, err)
}

type (
	senderReadingKey struct{}
	quickSendersKey  struct{}
)

// WithQuickSenders is for a reader that must not stand still, as the loop of
// `aweb mail sync`: its readings give outside registries quickSenderTime in half a
// minute, all together. Whoever does not answer in it was not asked: the mail is
// marked (InboxMessage.LeftOut), and AskSenders asks with the full time.
func WithQuickSenders(ctx context.Context) context.Context {
	return context.WithValue(WithSenderFailures(ctx), quickSendersKey{}, true)
}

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
	limit, known, quickTime := failures.begin(now)
	quick := ctx.Value(quickSendersKey{}) != nil && !whole
	if whole {
		limit, known = failures.limit, 2*failures.limit
	} else if quick {
		limit, known = min(limit, quickTime), min(known, quickTime)
	}
	reading := &senderReading{
		failures: failures, own: c.ownOrigin,
		slots: make(chan struct{}, senderReadingAsks), knownSlots: make(chan struct{}, senderReadingAsks), answers: map[string]*senderAnswer{}, ownFailed: map[string]error{}, rows: map[string]int{}, heads: map[string]checkedLog{}, knownThen: map[string]knownIdentity{},
	}
	reading.setTimes(now, limit, known, quick)
	return context.WithValue(ctx, senderReadingKey{}, reading)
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

// answerMax is the most that is read of an answer from registryURL to path.
func (r *RegistryResolver) answerMax(registryURL, path string) int64 {
	if r.ownOrigin(registryURL) {
		return MaxResponseSize
	}
	return outsideMax(path)
}

func outsideMax(path string) int64 {
	if strings.HasPrefix(path, "/v1/did/") && strings.HasSuffix(path, "/log") {
		return outsideAnswerMax
	}
	return outsideSmallMax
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
	known, err := c.knownIdentity(stableID)
	if err != nil {
		return ctx
	}
	if senderReadingOf(ctx).knownNow(stableID, known); known.home == "" {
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
		return s.askOwn(req, origin, send)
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
		known := ctx.Value(knownSenderKey{}) != nil
		answer.body, err = s.keep(resp.Body, outsideMax(req.URL.Path), known)
		if err != nil && !errors.Is(err, ErrResponseTooLarge) && !errors.Is(err, errNotAsked) {
			err = &url.Error{Op: "Get", URL: origin, Err: err}
		}
		return err
	})
	if answer.err != nil {
		return nil, answer.err
	}
	return &http.Response{
		Status: fmt.Sprintf("%d %s", answer.status, http.StatusText(answer.status)), StatusCode: answer.status, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: answer.header.Clone(), Body: heardBody{io.NopCloser(bytes.NewReader(answer.body)), s, func() bool { return answer.heldUp }}, ContentLength: int64(len(answer.body)), Request: req,
	}, nil
}

// askOwn asks the reader's own service or registry, which may hold others too. It
// has the time that it ever had, once or twice in the reading when it fails.
func (s *senderReading) askOwn(req *http.Request, origin string, send func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	subject := subjectOf(req.URL.String())
	s.mu.Lock()
	failed, used := cmp.Or(s.ownFailed[origin], s.ownFailed[subject]), s.ownUsed
	s.mu.Unlock()
	switch {
	case failed != nil:
		return nil, &earlierFailure{failed}
	case used >= 2*APITimeout():
		return nil, errNotAsked
	}
	started, listening := time.Now(), s.failures.listen()
	resp, err := send(req)
	if err != nil && listening.heldUp(APITimeout()) {
		s.leftOut.Store(true)
		return nil, errors.Join(errNotAsked, err)
	}
	if err != nil && req.Context().Err() == nil {
		if unconnected(err) {
			subject = origin
		}
		s.mu.Lock()
		s.ownFailed[subject] = err
		s.ownUsed += time.Since(started)
		s.mu.Unlock()
	}
	if err == nil {
		resp.Body = heardBody{resp.Body, s, func() bool { return listening.heldUp(APITimeout()) }}
	}
	return resp, err
}

// subjectOf is what a failure of question stands for beside its registry: the
// identity that was asked about, or else the question alone.
func subjectOf(question string) string {
	before, after, ok := strings.Cut(question, "/v1/did/")
	if !ok {
		return question
	}
	stableID, _, _ := strings.Cut(after, "/")
	return before + "/v1/did/" + stableID
}

// unconnected says whether no connection could be made at all: the one failure
// that is the registry's own, whoever was asked about.
func unconnected(err error) bool {
	var dial *net.OpError
	return errors.As(err, &dial) && dial.Op == "dial" || errors.As(err, new(*net.DNSError))
}

// fail remembers that whom did not answer a question. About known senders it is
// remembered apart, takes nothing of the others' time, and stands for the one
// identity: what fails on another's history does not make a home silent
// (docs/trust-model.md).
func (s *senderReading) fail(ctx context.Context, question, whom string, err error) {
	switch {
	case ctx.Value(knownSenderKey{}) == nil:
		s.failures.add(whom, err)
	case unconnected(err):
		s.failures.add(knownFailure+whom, err)
	default:
		s.failures.add(subjectOf(question), err)
	}
}

const knownFailure = "known "

// once asks a question of whom, once in the reading.
func (s *senderReading) once(ctx context.Context, question, whom string, ask func(context.Context, *senderAnswer) error) (answer *senderAnswer) {
	defer func() {
		if errors.Is(answer.err, errNotAsked) {
			s.leftOut.Store(true)
			// It may be asked yet, when there is room or a turn for it.
			s.mu.Lock()
			if s.answers[question] == answer {
				delete(s.answers, question)
			}
			s.mu.Unlock()
		}
	}()
	known := ctx.Value(knownSenderKey{}) != nil
	if known {
		question = knownFailure + question
	}
	s.mu.Lock()
	kept, asked := s.answers[question]
	if answer = kept; !asked {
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
	slots := s.slots
	if known {
		slots = s.knownSlots
		answer.err = s.knownSlot(ctx, question, whom)
	} else {
		answer.err = s.slot(ctx, question, whom)
	}
	if answer.err != nil {
		return answer
	}
	defer func() { <-slots }()
	ends := s.until(known).ends
	bounded, cancel := context.WithDeadline(ctx, ends)
	defer cancel()
	listening, given := s.failures.listen(), time.Until(ends)
	done := s.begun(known)
	answer.err = ask(bounded, answer)
	answer.heldUp = listening.heldUp(given)
	heldUp := answer.err != nil && answer.heldUp
	done(answer.err != nil && !errors.Is(answer.err, ErrResponseTooLarge) && !isTXTNotFound(answer.err), heldUp)
	switch {
	case answer.err == nil, errors.Is(answer.err, errNotAsked), isTXTNotFound(answer.err):
	case errors.Is(answer.err, ErrResponseTooLarge):
		s.failures.add(subjectOf(question), answer.err)
	case ctx.Err() != nil:
		answer.err = errors.Join(errNotAsked, answer.err) // The caller's end, not whom's.
	case heldUp:
		answer.err = errors.Join(errNotAsked, answer.err)
	case s.quick.Load() && bounded.Err() != nil:
		// Cut short: it had no full time, and says nothing.
		answer.err = errors.Join(errNotAsked, answer.err)
	case listening.passed() < given/2:
		// It may be asked at the next look: a registry or DNS that refuses at once
		// is often back soon. The time that it took is counted all the same.
	default:
		s.fail(ctx, question, whom, answer.err)
	}
	return answer
}

// knownSlot waits for its turn: each before it ends within its own time.
func (s *senderReading) knownSlot(ctx context.Context, question, whom string) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(errNotAsked, err)
	}
	select {
	case s.knownSlots <- struct{}{}:
	case <-ctx.Done():
		return errors.Join(errNotAsked, ctx.Err())
	}
	failed := s.failures.of(knownFailure + whom)
	if failed == nil {
		failed = s.failures.of(subjectOf(question))
	}
	switch {
	case failed != nil:
		failed = &earlierFailure{failed}
	case !time.Now().Before(s.until(true).last):
		failed = errNotAsked
	default:
		return nil
	}
	<-s.knownSlots
	return failed
}

// slot waits for its turn to ask whom, and refuses what need not or can no
// longer be asked.
func (s *senderReading) slot(ctx context.Context, question, whom string) error {
	if failed := cmp.Or(s.failures.of(whom), s.failures.of(subjectOf(question))); failed != nil {
		return &earlierFailure{failed}
	}
	last := s.until(false).last
	wait := time.NewTimer(time.Until(last))
	defer wait.Stop()
	if !time.Now().Before(last) {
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
	c.askSenders(ctx, senders, 1)
	senderReadingOf(ctx).asked()
	return ctx
}

func (c *Client) askMailSenders(ctx context.Context, lists ...[]InboxMessage) {
	var senders []ReceivedSender
	for _, mails := range lists {
		for _, m := range mails {
			senders = append(senders, MailSender(m))
		}
	}
	c.askSenders(ctx, senders, 2)
}

// askSenders asks at once what the rows are judged by, which is then done one
// after the other, when there are least senders or more. It decides and saves
// nothing, and what it does not foresee is asked as a row is judged.
func (c *Client) askSenders(ctx context.Context, senders []ReceivedSender, least int) {
	registry := c.addressRegistry()
	if registry == nil || senderReadingOf(ctx) == nil {
		return
	}
	type who struct{ address, stableID, did string }
	first := map[who]ReceivedSender{}
	reading := senderReadingOf(ctx)
	if !reading.counted {
		reading.counted = true
		for _, sender := range senders {
			reading.rows[sender.StableID]++
		}
	}
	for _, sender := range senders {
		if hasPermanentID(sender.StableID) {
			first[who{sender.Address, sender.StableID, sender.DID}] = sender
		}
	}
	if len(first) < least {
		return
	}
	var all sync.WaitGroup
	for _, sender := range first {
		all.Go(func() { c.askSender(ctx, registry, sender) })
	}
	all.Wait()
}

// checkBeforehand reads a history and checks its signatures, which takes time.
// Nothing is kept but that: whether it goes on from what this reader knows is
// judged with the row, so a fork is found there.
func (r *RegistryResolver) checkBeforehand(ctx context.Context, registryURL, stableID string) {
	reading := senderReadingOf(ctx)
	if reading.badLog(ctx, registryURL, stableID) != nil {
		return
	}
	entries, err := r.fetchDIDLog(ctx, registryURL, stableID)
	if err != nil || len(entries) == 0 {
		return
	}
	reading.checkLog(ctx, registryURL, stableID, entries, func() ([]DidKeyEvidence, *StableIdentityVerification) {
		_, _ = reading.verifyLog(ctx, registryURL, stableID, entries, r.now())
		return nil, &StableIdentityVerification{}
	})
}

func (c *Client) askSender(ctx context.Context, registry *RegistryResolver, sender ReceivedSender) {
	known, err := c.knownIdentity(sender.StableID)
	if err != nil {
		return
	}
	reading := senderReadingOf(ctx)
	reading.mu.Lock()
	reading.knownThen[sender.StableID] = known
	reading.mu.Unlock()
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
			// The first entry of a history proves its key alone.
			first := key.LogHead != nil && key.LogHead.Seq == 1 && known.state == nil
			if key.CurrentDIDKey != sender.DID || !first && (known.state == nil || known.state.CurrentDIDKey != key.CurrentDIDKey) {
				registry.checkBeforehand(ctx, at, sender.StableID)
			}
		}
	}
	if known.home != "" {
		all.Go(func() {
			askKey(home, known.home, registry)
			c.askSenderAnswers(home, &keyProof{registry: registry, url: known.home}, sender)
		})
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
			c.askSenderAnswers(ctx, &keyProof{registry: registry, url: authority.RegistryURL}, sender)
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
