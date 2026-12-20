package run

import (
	"context"
	"errors"
	"io"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	awid "github.com/awebai/aw/aweb/awid"
)

// The event stream client policy, docs/event-stream-client-policy.md, sections
// 2 to 6, for the Go clients of GET /v1/events/stream: `aw run` (eventbus.go)
// and the `aw wake` broker (wake/stream.go). A client owns its loop, how it
// reports its state and how it is asked for a stream; every decision about
// when a connection closes, what an end means and how long to wait is made
// here.
const (
	// A connection's planned close is drawn uniformly between these (§2).
	StreamPlannedCloseMin = 3*time.Minute + 30*time.Second
	StreamPlannedCloseMax = 4 * time.Minute

	// The delay after a transient failure doubles between these (§3).
	StreamRetryDelayMin = 1 * time.Second
	StreamRetryDelayMax = 15 * time.Second

	// The delay after a refusal doubles between these (§4).
	StreamRefusedDelayMin = 1 * time.Minute
	StreamRefusedDelayMax = 15 * time.Minute

	// StreamRetryAfterMax caps Retry-After; a larger or unparsable value is
	// treated as this (§3).
	StreamRetryAfterMax = 5 * time.Minute

	// StreamSilenceLimit is how long an open stream may deliver no bytes: two
	// missed 30-second heartbeats plus 15 seconds (§6).
	StreamSilenceLimit = 75 * time.Second
)

// ErrStreamSilent ends a connection that read nothing for StreamSilenceLimit.
var ErrStreamSilent = errors.New("event stream silent for " + StreamSilenceLimit.String())

var (
	errStreamPlannedClose = errors.New("event stream planned close")
	errStreamReopened     = errors.New("event stream reopened by its client")
	errStreamEnded        = errors.New("event stream connection ended")
)

// StreamReload reads a stream's credentials again from where they are kept
// and returns the opener that uses them. ctx is the context of the connection
// attempt the reload serves: it ends when the stream's owner stops it.
type StreamReload func(ctx context.Context) (EventStreamOpener, error)

// StreamPolicyConfig is what the policy takes from outside. Every field has
// a real default; tests supply a clock they advance by hand.
type StreamPolicyConfig struct {
	Now func() time.Time
	// Timer returns a channel that receives after d and a function that
	// releases the timer.
	Timer func(d time.Duration) (<-chan time.Time, func())
	// Rand returns a uniform draw in [0, 1).
	Rand func() float64
}

func (c *StreamPolicyConfig) applyDefaults() {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Timer == nil {
		c.Timer = func(d time.Duration) (<-chan time.Time, func()) {
			timer := time.NewTimer(d)
			return timer.C, func() { timer.Stop() }
		}
	}
	if c.Rand == nil {
		c.Rand = rand.Float64
	}
}

// StreamEndKind is what the end of one connection attempt means.
type StreamEndKind int

const (
	// StreamEndStopped: the stream's owner stopped it. Nothing else does (§1).
	StreamEndStopped StreamEndKind = iota
	// StreamEndPlannedClose: reconnect at once; not an outage (§2).
	StreamEndPlannedClose
	// StreamEndTransient: retry on the transient delay (§3).
	StreamEndTransient
	// StreamEndRefused: the stream is quarantined (§4).
	StreamEndRefused
)

func (k StreamEndKind) String() string {
	switch k {
	case StreamEndStopped:
		return "stopped"
	case StreamEndPlannedClose:
		return "planned close"
	case StreamEndTransient:
		return "transient"
	case StreamEndRefused:
		return "refused"
	default:
		return "unknown"
	}
}

// StreamEnd is how one connection attempt ended and what the client does next.
type StreamEnd struct {
	Kind StreamEndKind
	// Cause is the HTTP status, the terminal event's name or "silence". For a
	// refused stream it is the refusal that holds the quarantine. It is empty
	// for a transient failure that has no such name; Err describes it.
	Cause string
	Err   error
	// Wait is how long to wait before the next attempt, and NextAttempt when
	// that is. Both are zero for a planned close and a stopped stream.
	Wait        time.Duration
	NextAttempt time.Time
	// EnteredRefused is true for the end that starts a quarantine and false
	// for every refused retry inside it (§8).
	EnteredRefused bool
}

// ClassifyStreamFailure says whether a failed open or the error that ended an
// open stream is transient or a refusal, and names its cause.
//
// 408, 409, 425 and 429 describe a moment, not the caller: they are transient,
// as is every answer outside 4xx. Every other 4xx is a refusal. The grant
// terminal events are refusals, except verification_unavailable, which says
// the server could not check the grant. Everything else — a failure to open,
// an early end, a read error — is transient.
func ClassifyStreamFailure(err error) (StreamEndKind, string) {
	if status, ok := awid.HTTPStatusCode(err); ok {
		cause := strconv.Itoa(status)
		switch status {
		case http.StatusRequestTimeout, http.StatusConflict, http.StatusTooEarly, http.StatusTooManyRequests:
			return StreamEndTransient, cause
		}
		if status >= 400 && status < 500 {
			return StreamEndRefused, cause
		}
		return StreamEndTransient, cause
	}
	var closed *awid.AgentEventStreamClosedError
	if errors.As(err, &closed) {
		if closed.Retryable() {
			return StreamEndTransient, closed.Event
		}
		return StreamEndRefused, closed.Event
	}
	return StreamEndTransient, ""
}

// streamRetryAfter is the minimum wait a failed open's Retry-After asks for,
// as RetryAfterWait reads it. It is zero when the answer has no header.
func streamRetryAfter(err error, now time.Time) time.Duration {
	header, ok := awid.HTTPRetryAfter(err)
	if !ok {
		return 0
	}
	wait, _ := RetryAfterWait(header, now)
	return wait
}

// RetryAfterWait reads a Retry-After value: delta-seconds or an HTTP-date,
// capped at StreamRetryAfterMax (§3). A value that is neither is treated as
// the cap. ok is false only when there is no value.
func RetryAfterWait(header string, now time.Time) (wait time.Duration, ok bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, false
	}
	wait = StreamRetryAfterMax
	if isDigits(header) {
		// Digits that overflow are larger than the cap.
		if seconds, err := strconv.ParseInt(header, 10, 64); err == nil && seconds < int64(StreamRetryAfterMax/time.Second) {
			wait = time.Duration(seconds) * time.Second
		}
	} else if at, err := http.ParseTime(header); err == nil {
		wait = at.Sub(now)
	}
	if wait < 0 {
		return 0, true
	}
	if wait > StreamRetryAfterMax {
		return StreamRetryAfterMax, true
	}
	return wait, true
}

// StreamTransientDelay is §3's transient delay: it starts at
// StreamRetryDelayMin and doubles to StreamRetryDelayMax, each wait is drawn
// uniformly between half of the delay and all of it, and an answer's
// Retry-After is waited out first. Its zero value is ready. StreamPolicy
// keeps one per stream; a client with its own loop may keep one too.
type StreamTransientDelay struct {
	delay time.Duration
}

// Next returns the wait before the next attempt after err, and doubles the
// delay. draw is a uniform draw in [0, 1).
func (d *StreamTransientDelay) Next(err error, now time.Time, draw float64) time.Duration {
	if d.delay == 0 {
		d.delay = StreamRetryDelayMin
	}
	delay := d.delay
	d.delay = min(delay*2, StreamRetryDelayMax)
	return streamRetryAfter(err, now) + jitteredDelay(delay, draw)
}

// Reset returns the delay to its start: a stream was confirmed live.
func (d *StreamTransientDelay) Reset() { d.delay = StreamRetryDelayMin }

// jitteredDelay is delay drawn uniformly between half of it and all of it.
func jitteredDelay(delay time.Duration, draw float64) time.Duration {
	half := delay / 2
	return half + time.Duration(draw*float64(delay-half))
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// StreamPolicy holds one stream's reconnect state across its connections.
// One goroutine drives it: Connect, then the connection's Open and End, then
// Wait. Request and Refused may be called from any goroutine.
type StreamPolicy struct {
	cfg    StreamPolicyConfig
	reload StreamReload

	mu           sync.Mutex
	open         EventStreamOpener
	transient    StreamTransientDelay
	refusedDelay time.Duration
	refused      bool
	refusedCause string
	// request holds at most one explicit request made during a quarantine.
	request chan struct{}
}

// NewStreamPolicy returns the policy for one stream. open makes a connection.
// reload, when not nil, is called before every retry of a refused stream
// (§4). It must read the same identity from the same place: a refused client
// retries as itself or not at all (§5).
func NewStreamPolicy(open EventStreamOpener, reload StreamReload, cfg StreamPolicyConfig) *StreamPolicy {
	cfg.applyDefaults()
	return &StreamPolicy{
		cfg:          cfg,
		reload:       reload,
		open:         open,
		refusedDelay: StreamRefusedDelayMin,
		request:      make(chan struct{}, 1),
	}
}

// Refused reports whether the stream is quarantined.
func (p *StreamPolicy) Refused() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.refused
}

// Request is an explicit request for the stream. A quarantined stream retries
// at once and, if refused again, continues from the 1-minute delay (§4). It
// changes nothing for a stream that is not quarantined.
func (p *StreamPolicy) Request() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.refused {
		return
	}
	p.refusedDelay = StreamRefusedDelayMin
	select {
	case p.request <- struct{}{}:
	default:
	}
}

// Wait waits out end.Wait and reports whether to make another attempt: false
// only when ctx is done. A planned close does not wait. A quarantined stream's
// wait also ends on Request.
func (p *StreamPolicy) Wait(ctx context.Context, end StreamEnd) bool {
	if ctx.Err() != nil || end.Kind == StreamEndStopped {
		return false
	}
	if end.Kind == StreamEndPlannedClose {
		return true
	}
	var request <-chan struct{}
	if end.Kind == StreamEndRefused {
		request = p.request
	}
	fired, release := p.cfg.Timer(end.Wait)
	defer release()
	select {
	case <-ctx.Done():
		return false
	case <-fired:
		return true
	case <-request:
		return true
	}
}

// confirmed records that a stream is streaming: its first event or heartbeat
// has been read, the opening connected event included. The transient delay
// returns to its start and the refused state ends. It returns the cause of
// the refusal it ended, or "".
//
// The refused delay is left where it is: the server writes its heartbeat and
// the connected event before it checks the grant, so it can accept the open,
// send both and then refuse, every time. If either reset the delay, that
// stream would be retried once a minute for ever. See served.
func (p *StreamPolicy) confirmed() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.transient.Reset()
	cause := ""
	if p.refused {
		cause = p.refusedCause
	}
	p.refused, p.refusedCause = false, ""
	select {
	case <-p.request:
	default:
	}
	return cause
}

// served records that the server is serving this caller: an event other
// than the opening connected event was read, or a connection that opened
// reached its planned close. Only then does the refused delay return to its
// start (§4).
func (p *StreamPolicy) served() {
	p.mu.Lock()
	p.refusedDelay = StreamRefusedDelayMin
	p.mu.Unlock()
}

// failed records a failure and decides the wait before the next attempt.
//
// A quarantine holds until a stream is confirmed, so a transient failure
// inside one keeps the quarantine's pace and its cause.
func (p *StreamPolicy) failed(kind StreamEndKind, cause string, err error) StreamEnd {
	now := p.cfg.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	end := StreamEnd{Kind: kind, Cause: cause, Err: err}
	if kind == StreamEndRefused {
		end.EnteredRefused = !p.refused
		p.refused, p.refusedCause = true, cause
	}
	if p.refused {
		end.Kind, end.Cause = StreamEndRefused, p.refusedCause
		delay := p.refusedDelay
		p.refusedDelay = min(delay*2, StreamRefusedDelayMax)
		end.Wait = streamRetryAfter(err, now) + jitteredDelay(delay, p.cfg.Rand())
	} else {
		end.Wait = p.transient.Next(err, now, p.cfg.Rand())
	}
	end.NextAttempt = now.Add(end.Wait)
	return end
}

// streamActivitySource is an event source that reports what it reads below
// the level of events. awid.AgentEventStream is one.
type streamActivitySource interface {
	OnRead(func())
	OnComment(func())
}

// StreamConnection is one connection attempt: its planned close, its silence
// watchdog and its confirmation.
type StreamConnection struct {
	policy    *StreamPolicy
	parent    context.Context
	ctx       context.Context
	cancel    context.CancelCauseFunc
	deadline  time.Time
	onConfirm func(endedRefusal string)

	confirmOnce sync.Once
	lastRead    atomic.Int64
	// isOpen is true once the server answered the open with a stream.
	isOpen atomic.Bool
	// opened carries the silence watch's timer from Open to watch.
	opened chan streamTimer
	done   chan struct{}
}

type streamTimer struct {
	fired   <-chan time.Time
	release func()
}

// Connect starts a connection attempt and draws its planned close. onConfirm,
// when not nil, is called once if the stream is confirmed live, with the
// cause of the quarantine that confirmation ended or "". It runs on the
// goroutine that reads the source. Every connection must be finished with End.
func (p *StreamPolicy) Connect(ctx context.Context, onConfirm func(endedRefusal string)) *StreamConnection {
	plannedIn := StreamPlannedCloseMin + time.Duration(p.cfg.Rand()*float64(StreamPlannedCloseMax-StreamPlannedCloseMin))
	conn := &StreamConnection{
		policy:    p,
		parent:    ctx,
		deadline:  p.cfg.Now().Add(plannedIn),
		onConfirm: onConfirm,
		opened:    make(chan streamTimer, 1),
		done:      make(chan struct{}),
	}
	conn.ctx, conn.cancel = context.WithCancelCause(ctx)
	planned, release := p.cfg.Timer(plannedIn)
	go conn.watch(planned, release)
	return conn
}

// watch closes the connection at its planned close, or when it has been open
// and silent for StreamSilenceLimit.
func (c *StreamConnection) watch(planned <-chan time.Time, releasePlanned func()) {
	defer close(c.done)
	defer releasePlanned()
	var silence streamTimer
	defer func() {
		if silence.release != nil {
			silence.release()
		}
	}()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-planned:
			c.cancel(errStreamPlannedClose)
			return
		case silence = <-c.opened:
		case <-silence.fired:
			idle := c.policy.cfg.Now().Sub(time.Unix(0, c.lastRead.Load()))
			if idle >= StreamSilenceLimit {
				c.cancel(ErrStreamSilent)
				return
			}
			silence.fired, silence.release = c.policy.cfg.Timer(StreamSilenceLimit - idle)
		}
	}
}

// Context is the connection's context. It is done at the planned close, on
// silence, on Reopen, and when the stream's owner stops it.
func (c *StreamConnection) Context() context.Context { return c.ctx }

// Open makes the connection. A quarantined stream first reads its credentials
// again; if they cannot be read the attempt fails without a request (§4).
// The stream is asked to end at the planned close.
func (c *StreamConnection) Open() (awid.EventSource, error) {
	p := c.policy
	p.mu.Lock()
	open, reload := p.open, p.refused && p.reload != nil
	p.mu.Unlock()
	if reload {
		reloaded, err := p.reload(c.ctx)
		if err != nil {
			return nil, err
		}
		p.mu.Lock()
		p.open = reloaded
		p.mu.Unlock()
		open = reloaded
	}
	source, err := open(c.ctx, c.deadline)
	if err != nil {
		return nil, err
	}
	c.isOpen.Store(true)
	c.read()
	if activity, ok := source.(streamActivitySource); ok {
		activity.OnRead(c.read)
		activity.OnComment(c.confirm)
	}
	// The silence watch starts here, not in watch, so that a connection that
	// opened always has one, however soon it ends.
	fired, release := p.cfg.Timer(StreamSilenceLimit)
	c.opened <- streamTimer{fired: fired, release: release}
	return source, nil
}

// read records that the connection delivered bytes. Every byte counts (§6).
func (c *StreamConnection) read() {
	c.lastRead.Store(c.policy.cfg.Now().UnixNano())
}

// confirm records the stream as streaming: its first event or heartbeat has
// been read (§3).
func (c *StreamConnection) confirm() {
	c.confirmOnce.Do(func() {
		ended := c.policy.confirmed()
		if c.onConfirm != nil {
			c.onConfirm(ended)
		}
	})
}

// Event records that the source delivered ev. The client calls it for every
// event Next returns, passing that event. Any event counts as a read and
// confirms the stream. An event other than the opening connected event also
// shows the server is serving this caller, which returns the refused delay
// to its start; connected does not, because the server sends it before it
// checks the grant.
func (c *StreamConnection) Event(ev *awid.AgentEvent) {
	c.read()
	c.confirm()
	if ev != nil && ev.Type != awid.AgentEventConnected {
		c.policy.served()
	}
}

// Reopen closes the connection because its client wants a fresh one. It ends
// like a planned close — reconnect at once, not an outage — but the
// connection has not reached its planned close, so the refused delay stays.
func (c *StreamConnection) Reopen() {
	c.cancel(errStreamReopened)
}

// plannedCloseReached records a planned close. A connection that opened and
// lasted to its planned close was served. An attempt that reached its
// deadline before any answer arrived was not: it reconnects at once like any
// planned close, and the refused delay stays where it is.
func (c *StreamConnection) plannedCloseReached() {
	if c.isOpen.Load() {
		c.policy.served()
	}
}

// End finishes the attempt and classifies it. err is what Open returned, or
// what ended the reading of the source.
func (c *StreamConnection) End(err error) StreamEnd {
	stopped := c.parent.Err() != nil
	closedBy := context.Cause(c.ctx)
	c.cancel(errStreamEnded)
	<-c.done
	select {
	case unwatched := <-c.opened:
		// The connection ended before watch took its silence timer.
		unwatched.release()
	default:
	}
	switch {
	case stopped:
		return StreamEnd{Kind: StreamEndStopped, Err: err}
	case errors.Is(closedBy, errStreamReopened):
		return StreamEnd{Kind: StreamEndPlannedClose}
	case errors.Is(closedBy, errStreamPlannedClose):
		c.plannedCloseReached()
		return StreamEnd{Kind: StreamEndPlannedClose}
	case errors.Is(closedBy, ErrStreamSilent):
		return c.policy.failed(StreamEndTransient, "silence", ErrStreamSilent)
	}
	// The deadline travels to the server as whole seconds, so a server that
	// closes at the deadline it was asked for can do so up to a second before
	// this connection's own timer. That end is the planned close.
	if errors.Is(err, io.EOF) && !c.policy.cfg.Now().Before(c.deadline.Truncate(time.Second)) {
		c.plannedCloseReached()
		return StreamEnd{Kind: StreamEndPlannedClose}
	}
	kind, cause := ClassifyStreamFailure(err)
	return c.policy.failed(kind, cause, err)
}
