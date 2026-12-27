package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/localdrafts"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/awebai/aw/aweb/internal/wake"
	streampolicy "github.com/awebai/aw/aweb/run"
	"github.com/spf13/cobra"
)

// newEventsCommand is aw's `events stream`, copied (cmd/aw/events.go), on
// the standing home's verified team client.
func newEventsCommand() *cobra.Command {
	events := &cobra.Command{Use: "events", Short: "Follow what happens as it happens"}
	var timeout int
	var human, humanDomain string
	stream := &cobra.Command{
		Use:   "stream",
		Short: "Listen to real-time agent events via SSE",
		Long: "Listen to real-time agent events via SSE.\n\n" +
			"With --human DID --human-domain D, or signed in on this machine with no home\n" +
			"selected, they are the person's own, in their active team or --team's: mail that\n" +
			"arrives for them. It ends with the process that started it.\n\n" +
			"A message_draft event is a mail that its author is still writing. It is unsigned\n" +
			"and never stored: with --json its line is the server's event as it is, and the\n" +
			"mail with the same message_id replaces it.\n\n" +
			"With --json --local-drafts, also print the drafts that this user's agents on this\n" +
			"machine write with `aweb mail draft --local`. It is a stopgap for a server that\n" +
			"has no live drafts: such a draft is from some process of this user, and no server\n" +
			"checked its author or its conversation.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEventsStream(cmd, timeout)
		},
	}
	stream.Flags().IntVar(&timeout, "timeout", 0, "Stop after N seconds (0 = indefinite)")
	stream.Flags().Bool("keepalive", false, "With --json, print {\"type\":\"keepalive\"} when the server is heard and no line was printed for "+eventsKeepaliveEvery.String())
	stream.Flags().Bool("local-drafts", false, "A stopgap, with --json: also print the drafts that this user's agents on this machine write with 'mail draft --local'; for a person whose key the service holds it does nothing")
	addPersonFlags(stream, &human, &humanDomain, "Listen")
	events.AddCommand(stream)
	addSubscriptionCommands(events)
	return events
}

func runEventsStream(cmd *cobra.Command, timeoutSeconds int) error {
	baseCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
	defer stop()

	ctx := baseCtx
	if timeoutSeconds > 0 {
		var cancel context.CancelFunc
		// The event stream is indefinite unless the caller explicitly supplies --timeout.
		ctx, cancel = context.WithTimeout(baseCtx, time.Duration(timeoutSeconds)*time.Second)
		defer cancel()
	}

	asJSON, _ := cmd.Flags().GetBool("json")
	keepalive, _ := cmd.Flags().GetBool("keepalive")
	localDrafts, _ := cmd.Flags().GetBool("local-drafts")
	out, errOut := cmd.OutOrStdout(), cmd.ErrOrStderr()
	if keepalive && !asJSON {
		return errors.New("--keepalive is for --json: its line is a JSON object")
	}
	if localDrafts && !asJSON {
		return errors.New("--local-drafts is for --json: its line is a JSON object")
	}
	lines := &eventOutput{out: out, enc: json.NewEncoder(out)}
	if held, err := heldMailOf(cmd); err != nil {
		return err
	} else if held != nil {
		return held.runEvents(ctx, lines, asJSON, keepalive, out, errOut)
	}
	source, err := newEventsSource(ctx, cmd)
	if err != nil {
		return err
	}

	if localDrafts {
		// For the whole subscription, also between two streams: a local draft
		// needs no server.
		listener, err := localdrafts.Listen(func(line []byte) { lines.localDraft(line, errOut) })
		if err != nil {
			return err
		}
		defer listener.Close()
	}
	return followEvents(ctx, eventsFollow{source: source, lines: lines, asJSON: asJSON, keepalive: keepalive, out: out, errOut: errOut, name: "aweb events stream"})
}

// eventsFollow is one subscription: where its streams come from, and where
// and how its events are printed.
type eventsFollow struct {
	source            eventsSource
	lines             *eventOutput
	asJSON, keepalive bool
	out, errOut       io.Writer
	// name is the command's, for what it says on errOut.
	name string
	// printed, when set, is told each event whose line was written.
	printed func(*awid.AgentEvent)
	// line, when set, is the event as its JSON line shows it.
	line func(*awid.AgentEvent) *awid.AgentEvent
}

// followEvents prints f's events until ctx ends, the source says that the
// subscription is over, or a failure that another stream cannot fix.
func followEvents(ctx context.Context, f eventsFollow) error {
	source, lines := f.source, f.lines
	printed := newPrintedEvents(printedEventsLimit)
	// A subscription is made of several streams: the server closes every
	// stream at its duration cap (MAX_STREAM_DURATION,
	// server/src/aweb/routes/events.py) and a proxy may cut one sooner. So
	// the end of a stream is a reconnect, and only the context (--timeout or
	// Ctrl-C) ends the subscription.
	// Reconnects are paced by docs/event-stream-client-policy.md §3, the
	// transient delay every Go stream client keeps: an answer's Retry-After
	// first, then a delay drawn between half of it and all of it, so clients
	// that failed together do not come back together (aweb-aegq.4.25).
	var delay streampolicy.StreamTransientDelay
	for {
		stream, closeStream, err := source.open(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, errEventsOver) {
				return nil
			}
			if !source.retry(err) {
				return err
			}
			if !sleepUntil(ctx, delay.Next(err, time.Now(), rand.Float64())) {
				return nil
			}
			continue
		}

		streamStartedAt := time.Now()
		if f.keepalive {
			// Every read is the server heard: an event, or its idle heartbeat.
			stream.OnRead(lines.keepalive)
		}
		delivered, endErr, outputErr := drainEventStream(ctx, stream, lines, printed, f)
		streamLasted := time.Since(streamStartedAt)
		closeStream()

		if outputErr != nil {
			return outputErr
		}
		if ctx.Err() != nil {
			return nil
		}
		retryable, fatal := classifyStreamEnd(endErr)
		if fatal != nil {
			return fatal
		}
		if retryable != nil {
			// The server asked to be retried; say why, and back off as
			// for a stream that was not served.
			fmt.Fprintf(f.errOut, "%s: %v; reconnecting\n", f.name, retryable)
			delivered = false
			streamLasted = 0
		}
		// A stream that was served starts the next reconnect from the
		// shortest delay, so a healthy subscription reconnecting at the
		// duration cap does not ratchet its delay upward. A healthy idle
		// stream delivers nothing substantive (the preamble does not count
		// and keepalives are comments that never become events), so having
		// lasted past the health threshold also counts as served.
		if delivered || streamLasted >= healthyStreamDuration() {
			delay.Reset()
		}
		if !sleepUntil(ctx, delay.Next(retryable, time.Now(), rand.Float64())) {
			return nil
		}
	}
}

// eventsSource opens each stream of a subscription, and says whether one that
// did not open is worth opening again.
type eventsSource interface {
	open(ctx context.Context) (*awid.AgentEventStream, func(), error)
	retry(err error) bool
	remember(cursor string) error
}

// errEventsOver ends a subscription that has nobody left to tell.
var errEventsOver = errors.New("the subscription is over")

func newEventsSource(ctx context.Context, cmd *cobra.Command) (eventsSource, error) {
	person, err := actingPerson(cmd)
	if err != nil {
		return nil, err
	}
	if person != nil {
		return &personEvents{person: person, team: selectedTeam(cmd), operation: cmd.CommandPath(), startedBy: os.Getppid()}, nil
	}
	home, err := selectedMessagingHome(cmd)
	if err != nil {
		return nil, err
	}
	client, service, err := teamOrSeatClient(ctx, home, selectedTeam(cmd), newTeamClient)
	if err != nil {
		return nil, err
	}
	cursor, err := eventCursorFile(home.Root, client.DID(), client.GrantID(), service.Team, service.Base)
	if err != nil {
		return nil, err
	}
	return &homeEvents{client: client, cursor: cursor}, nil
}

// homeEvents is a home's: one client throughout.
type homeEvents struct {
	client *aweb.Client
	cursor eventBookmark
}

func (s *homeEvents) open(ctx context.Context) (*awid.AgentEventStream, func(), error) {
	return s.cursor.open(ctx, s.client.Client)
}

func (s *homeEvents) remember(cursor string) error { return s.cursor.remember(cursor) }

// A request the server refuses on its merits is refused the same way on
// every retry; retrying would hide the reason.
func (homeEvents) retry(err error) bool { return !isFatalStreamOpenError(err) }

// personEvents is a person's. Their custody is opened for each stream and
// released once it is open, so that between streams it is neither held, which
// would refuse the commands that need it alone, nor able to sign. It is over
// when the process that started it ends: a program's that ended without
// stopping it.
type personEvents struct {
	person          *personSelection
	team, operation string
	startedBy       int
	// opened is whether a stream has been, in what team from then on team
	// says; asks is whether their key asks them for its passphrase each time.
	opened, asks bool
	// adopt, when set, is given each stream's client before it opens, and may
	// refuse it (mailSync.adopt).
	adopt func(messaging) error
	// noCursor: each stream starts with no retained cursor, and none is kept
	// (`aweb mail sync`, whose catch-up is its own cursor). The
	// retained cursor is one file for the person, the team and the service,
	// so a second process on it would skip what the first one read.
	noCursor bool
	cursor   eventBookmark
	// client, when set, gives each stream's client in place of the person's
	// own custody: a grant seat that reads for the person (mailSync.client).
	client func(context.Context) (messaging, error)
}

func (s *personEvents) open(ctx context.Context) (*awid.AgentEventStream, func(), error) {
	if os.Getppid() != s.startedBy {
		return nil, nil, errEventsOver
	}
	open := s.client
	if open == nil {
		open = func(ctx context.Context) (messaging, error) {
			return personMessaging(ctx, s.person, s.team, s.operation)
		}
	}
	m, err := open(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer m.Close()
	if s.adopt != nil {
		if err := s.adopt(m); err != nil {
			return nil, nil, err
		}
	}
	asks := false
	if m.person != nil {
		m.person.told = s.opened
		asks = m.person.release == nil
	}
	var stream *awid.AgentEventStream
	var closeStream func()
	if s.noCursor {
		stream, closeStream, err = openEventStream(ctx, m.Client.Client)
	} else {
		home, homeErr := loadHumanParent(s.person.Domain, s.person.ID)
		if homeErr != nil {
			return nil, nil, homeErr
		}
		cursor, cursorErr := eventCursorFile(home.dir, s.person.ID, s.person.Domain, m.Service.Team, m.Service.Base)
		if cursorErr != nil {
			return nil, nil, cursorErr
		}
		s.cursor = cursor
		stream, closeStream, err = s.cursor.open(ctx, m.Client.Client)
	}
	if err == nil {
		s.opened, s.asks, s.team = true, asks, m.Service.Team
	}
	return stream, closeStream, err
}

func (s *personEvents) remember(cursor string) error {
	if s.noCursor {
		return nil
	}
	return s.cursor.remember(cursor)
}

type eventBookmark struct {
	file awconfig.RecoveryFile
	last string
}

func eventCursorFile(home, identity, issuer, team, service string) (eventBookmark, error) {
	userHome, err := os.UserHomeDir()
	if err != nil {
		return eventBookmark{}, fmt.Errorf("locate retained event cursor: %w", err)
	}
	// Like the channel delivery store, cursor state is scoped to the identity
	// home but lives outside its credential layout.
	root := filepath.Join(userHome, ".config", "aweb-standing", "event-cursors", wake.HomeKey(home))
	scope := eventCursorScope(identity, issuer, team, service)
	return eventBookmark{file: awconfig.RecoveryFile{
		Home: awconfig.IdentityHome{Root: root},
		Name: scope,
	}}, nil
}

// eventCursorScope is what a retained event cursor belongs to: the person,
// their team and its service.
func eventCursorScope(person, domain, team, service string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{person, domain, team, service}, "\x00")))
	return fmt.Sprintf("%x", sum[:8])
}

func (bookmark *eventBookmark) open(ctx context.Context, client *awid.Client) (*awid.AgentEventStream, func(), error) {
	raw, err := bookmark.file.ReadBounded(8192)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("read retained event cursor: %w", err)
	}
	bookmark.last = string(raw)
	return openEventStreamFrom(ctx, client, &bookmark.last)
}

func (bookmark *eventBookmark) remember(cursor string) error {
	if cursor == "" || cursor == bookmark.last {
		return nil
	}
	if err := bookmark.file.Write([]byte(cursor)); err != nil {
		return fmt.Errorf("retain event cursor: %w", err)
	}
	bookmark.last = cursor
	return nil
}

// retry is for what passes once a first stream has shown that the person can
// follow: their sign-in in use by another command, and a registry or a
// service that cannot be reached. A person who would be asked for a
// passphrase at each attempt is told instead.
func (s *personEvents) retry(err error) bool {
	if !s.opened || s.asks {
		return false
	}
	var founding *orgcreate.Error
	if errors.As(err, &founding) && founding.Code == "founding_in_progress" || errors.Is(err, awconfig.ErrLockUnavailable) {
		return true
	}
	var service *awid.APIError
	if errors.As(err, &service) {
		return !isFatalStreamOpenError(err)
	}
	return registryUnavailable(err)
}

// defaultHealthyStreamDuration is how long a stream must last to count as
// served even though it carried nothing substantive: one server heartbeat
// interval. It is deliberately not the server's duration cap, since a stream a
// proxy cut early still shows a working server.
const defaultHealthyStreamDuration = 30 * time.Second

// healthyStreamDuration is overridable through AWEB_EVENTS_HEALTHY_STREAM_MS so
// tests need not hold a stream open for the real interval.
func healthyStreamDuration() time.Duration {
	if raw := os.Getenv("AWEB_EVENTS_HEALTHY_STREAM_MS"); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms > 0 {
			return time.Duration(ms) * time.Millisecond
		}
	}
	return defaultHealthyStreamDuration
}

// sleepUntil waits for d, reporting false when the context ended first so the
// caller stops rather than reconnecting after a cancellation.
func sleepUntil(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// openEventStream opens one stream, honouring cancellation while the open is in
// flight. The deadline is the subscription's remaining time; the server
// clamps it to its own cap. The stream's body is bound to the subscription's
// context, so --timeout and Ctrl-C end a stream that is open and idle. The
// returned close function releases the body and its context together.
func openEventStream(ctx context.Context, client *awid.Client) (*awid.AgentEventStream, func(), error) {
	return openEventStreamFrom(ctx, client, nil)
}

func openEventStreamFrom(ctx context.Context, client *awid.Client, after *string) (*awid.AgentEventStream, func(), error) {
	deadline := time.Now().Add(24 * time.Hour)
	if dl, ok := ctx.Deadline(); ok {
		deadline = dl
	}

	type streamResult struct {
		stream *awid.AgentEventStream
		err    error
	}
	openCtx, cancelOpen := context.WithCancel(ctx)
	streamCh := make(chan streamResult, 1)
	go func() {
		if after != nil {
			stream, err := client.EventStreamAfter(openCtx, deadline, *after)
			streamCh <- streamResult{stream: stream, err: err}
		} else {
			stream, err := client.EventStream(openCtx, deadline)
			streamCh <- streamResult{stream: stream, err: err}
		}
	}()

	select {
	case <-ctx.Done():
		cancelOpen()
		return nil, nil, ctx.Err()
	case result := <-streamCh:
		if result.err != nil {
			cancelOpen()
			return nil, nil, result.err
		}
		stream := result.stream
		return stream, func() {
			_ = stream.Close()
			cancelOpen()
		}, nil
	}
}

// eventsKeepaliveEvery is how long `events stream --json --keepalive` prints
// nothing before it prints a keepalive line, when it hears the server. The
// server writes at least each 30 s (an event or its heartbeat), so a reader
// gets a line at least each minute from a stream that is connected.
const eventsKeepaliveEvery = 25 * time.Second

// eventOutput writes the JSON lines of a subscription and knows when the last
// one was written. The stream's reader writes them, and so do each sender of
// a local draft (--local-drafts) and each act of `aweb mail sync`: mu makes
// every line whole.
type eventOutput struct {
	mu       sync.Mutex
	out      io.Writer
	enc      *json.Encoder
	last     time.Time
	writeErr error
	// ended says that the subscription said its end (end).
	ended bool
}

// errOutputEnded is a line after the end, which nobody is told.
var errOutputEnded = errors.New("the subscription said its end")

// end writes v as the line that says the end: no line of the subscription is
// written after it, by whichever act. Only an answer is (answer).
func (l *eventOutput) end(v any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.writeErr != nil || l.ended {
		return l.writeErr
	}
	l.ended = true
	return l.enc.Encode(v)
}

// event writes ev as one line. A live draft's line is the server's event as
// it is: every field of the wire, and nothing of this client's.
func (l *eventOutput) event(ev *awid.AgentEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ended {
		return errOutputEnded
	}
	l.last = time.Now()
	if ev.Type == awid.AgentEventMessageDraft {
		var line bytes.Buffer
		if err := json.Compact(&line, ev.Raw); err != nil {
			return err
		}
		line.WriteByte('\n')
		_, err := l.out.Write(line.Bytes())
		return err
	}
	return l.enc.Encode(ev)
}

// line writes v as one line: a line of the subscription that is no event.
func (l *eventOutput) line(v any) error { return l.write(v, false) }

// answer writes v, the answer to what the subscription was asked, which is
// owed after its end too.
func (l *eventOutput) answer(v any) error { return l.write(v, true) }

func (l *eventOutput) write(v any, afterEnd bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.writeErr != nil {
		return l.writeErr
	}
	if l.ended && !afterEnd {
		return errOutputEnded
	}
	l.last = time.Now()
	return l.enc.Encode(v)
}

// keepalive writes a keepalive line when none was written for
// eventsKeepaliveEvery. It runs on the goroutine that reads the stream.
func (l *eventOutput) keepalive() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.writeErr != nil || l.ended || time.Since(l.last) < eventsKeepaliveEvery {
		return
	}
	l.last = time.Now()
	_, l.writeErr = io.WriteString(l.out, "{\"type\":\"keepalive\"}\n")
}

// localDraft writes the message_draft line of raw, a line from the local path
// (--local-drafts). A line that is not a well-formed draft is reported on
// errOut and dropped.
func (l *eventOutput) localDraft(raw []byte, errOut io.Writer) {
	line, err := checkedLocalDraft(raw)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		fmt.Fprintf(errOut, "aweb events stream: a local line is not a draft: %v\n", err)
		return
	}
	if l.writeErr != nil {
		return
	}
	l.last = time.Now()
	_, l.writeErr = l.out.Write(append(line, '\n'))
}

// failed is the output failure of a keepalive line or of a local draft's,
// which its caller cannot return.
func (l *eventOutput) failed() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.writeErr
}

// printedEvents remembers which messages this subscription has already printed.
// Each new stream announces everything still actionable, so mail that stays
// unread is announced again after every reconnect; a consumer is told once. It
// keeps the newest limit messages, forgetting the oldest first, so a
// subscription that runs for weeks does not grow without bound; a forgotten
// message that is announced again prints again.
type printedEvents struct {
	limit int
	seen  map[string]struct{}
	order []string
}

// printedEventsLimit bounds how many messages a subscription remembers.
const printedEventsLimit = 10_000

func newPrintedEvents(limit int) *printedEvents {
	return &printedEvents{limit: limit, seen: map[string]struct{}{}}
}

// firstTime reports whether ev should be printed: always for events that do not
// name a message, and only the first time for one that does. A live draft is
// always printed: each one is the newer text of the mail it names.
func (p *printedEvents) firstTime(ev *awid.AgentEvent) bool {
	if strings.TrimSpace(ev.MessageID) == "" || ev.Type == awid.AgentEventMessageDraft {
		return true
	}
	key := string(ev.Type) + "\x00" + ev.MessageID
	if _, seen := p.seen[key]; seen {
		return false
	}
	if len(p.order) >= p.limit {
		delete(p.seen, p.order[0])
		p.order = p.order[1:]
	}
	p.seen[key] = struct{}{}
	p.order = append(p.order, key)
	return true
}

// drainEventStream prints events until the stream ends. It reports whether the
// stream did real work, why it ended, and, separately, an output failure, which
// is fatal. The connected preamble and error frames are lifecycle, not work.
func drainEventStream(ctx context.Context, stream *awid.AgentEventStream, lines *eventOutput, printed *printedEvents, f eventsFollow) (delivered bool, endErr error, outputErr error) {
	for {
		ev, err := stream.Next(ctx)
		if failed := lines.failed(); failed != nil {
			return delivered, nil, failed
		}
		if err != nil {
			return delivered, err, nil
		}
		if ev.Type != awid.AgentEventCursor && printed.firstTime(ev) {
			if ev.Type != awid.AgentEventConnected && ev.Type != awid.AgentEventError {
				delivered = true
			}
			if f.asJSON {
				// Reconnecting cannot fix an output failure, and carrying on
				// would drop the event without a trace.
				shown := ev
				if f.line != nil {
					shown = f.line(ev)
				}
				if err := lines.event(shown); err != nil {
					return delivered, nil, err
				}
			} else {
				output := &eventTextWriter{Writer: f.out}
				diagnostic := &eventTextWriter{Writer: f.errOut}
				writeEventText(output, diagnostic, ev)
				if err := errors.Join(output.err, diagnostic.err); err != nil {
					return delivered, nil, err
				}
			}
			if f.printed != nil {
				f.printed(ev)
			}
		}
		if err := f.source.remember(ev.Cursor); err != nil {
			return delivered, nil, err
		}
	}
}

type eventTextWriter struct {
	io.Writer
	err error
}

func (w *eventTextWriter) Write(data []byte) (int, error) {
	n, err := w.Writer.Write(data)
	if n < len(data) && err == nil {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.err = err
	}
	return n, err
}

// classifyStreamEnd sorts why a stream ended. Only the failures reconnecting
// cannot fix are fatal: a grant that ended, and a frame that does not decode.
// A grant-verification outage the server asks to retry is returned as
// retryable. Every other read error is a transport end and reconnects, so an
// error the client does not recognise (an HTTP/2 stream reset, say) never ends
// the subscription.
func classifyStreamEnd(err error) (retryable error, fatal error) {
	if err == nil {
		return nil, nil
	}
	var closed *awid.AgentEventStreamClosedError
	if errors.As(err, &closed) {
		if closed.Retryable() {
			return err, nil
		}
		return nil, err
	}
	var decode *awid.AgentEventDecodeError
	if errors.As(err, &decode) {
		return nil, err
	}
	return nil, nil
}

// isFatalStreamOpenError reports whether reopening would fail the same way: a
// 4xx refusal (bad credentials, a revoked certificate, a malformed deadline),
// except 408 and 429, whose meaning is to retry later.
func isFatalStreamOpenError(err error) bool {
	var standing *awid.MemberStandingError
	if errors.As(err, &standing) {
		return true
	}
	var apiErr *awid.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.StatusCode {
		case http.StatusRequestTimeout, http.StatusTooManyRequests:
			return false
		}
		return apiErr.StatusCode >= 400 && apiErr.StatusCode < 500
	}
	return false
}

func writeEventText(out, errOut io.Writer, ev *awid.AgentEvent) {
	switch ev.Type {
	case awid.AgentEventConnected:
		termtext.Fprintln(out, "[connected] agent_id=%s team_id=%s", ev.AgentID, ev.TeamID)
	case awid.AgentEventActionableMail:
		conversation := ""
		if strings.TrimSpace(ev.ConversationID) != "" {
			conversation = fmt.Sprintf(" conversation_id=%s", ev.ConversationID)
		}
		termtext.Fprintln(out,
			"[actionable_mail] from=%s wake_mode=%s unread=%d%s message_id=%s subject=%q",
			preferredIdentityDisplayLabel(ev.FromAlias, ev.FromAddress, ev.FromStableID, ev.FromDID, ""),
			eventTextValue(ev.WakeMode),
			ev.UnreadCount,
			conversation,
			ev.MessageID,
			ev.Subject,
		)
	case awid.AgentEventActionableChat:
		conversation := ""
		if strings.TrimSpace(ev.ConversationID) != "" {
			conversation = fmt.Sprintf(" conversation_id=%s", ev.ConversationID)
		}
		termtext.Fprintln(out,
			"[actionable_chat] from=%s wake_mode=%s unread=%d sender_waiting=%t%s session_id=%s message_id=%s",
			preferredIdentityDisplayLabel(ev.FromAlias, ev.FromAddress, ev.FromStableID, ev.FromDID, ""),
			eventTextValue(ev.WakeMode),
			ev.UnreadCount,
			ev.SenderWaiting,
			conversation,
			ev.SessionID,
			ev.MessageID,
		)
	case awid.AgentEventMessageDraft:
		termtext.Fprintln(out,
			"[message_draft] from=%s conversation_id=%s message_id=%s seq=%d kind=%s final=%t text=%q",
			preferredIdentityDisplayLabel("", "", ev.FromStableID, ev.FromDID, ""),
			ev.ConversationID,
			ev.MessageID,
			ev.Seq,
			eventTextValue(ev.Kind),
			ev.Final,
			ev.Text,
		)
	case awid.AgentEventControlPause:
		termtext.Fprintln(out, "[control_pause] signal_id=%s", ev.SignalID)
	case awid.AgentEventControlResume:
		termtext.Fprintln(out, "[control_resume] signal_id=%s", ev.SignalID)
	case awid.AgentEventControlInterrupt:
		termtext.Fprintln(out, "[control_interrupt] signal_id=%s", ev.SignalID)
	case awid.AgentEventError:
		termtext.Fprintln(errOut, "[error] %s", ev.Text)
	default:
		termtext.Fprintln(out, "[%s] %s", ev.Type, string(ev.Raw))
	}
}

func eventTextValue(value string) string {
	if value == "" {
		return "-"
	}
	return value
}
