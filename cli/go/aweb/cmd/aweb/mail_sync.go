package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/localdrafts"
	"github.com/spf13/cobra"
)

// `aweb mail sync` is one long-lived process that keeps a program's own copy
// of a person's mail current (docs/mail-and-chat.md, "A program's copy of a
// person's mail"). The program reads JSON lines from its stdout and writes
// JSON lines to its stdin. It is made to ask the service little:
//
//   - a catch-up reads the list of threads, newest activity first, and then
//     only the threads that changed since the cursor that the program gave;
//   - one event stream says that a mail came in, and one read brings it;
//   - a resolve, a reopen or a quiet thread line, which no event says, comes
//     on the person's passive stream of mail changes, and only these are read
//     from there (mail_sync_notices.go);
//   - a send into a thread that the process has listed is one request, on the
//     connection of the open stream where the service speaks HTTP/2;
//   - nothing is asked on a timer. A catch-up runs at the start, when the
//     program asks for one, and when the stream comes back after a failure.
//
// The person's custody is opened for each of these and closed after it, as
// for their event stream (personEvents): between two, it is neither held nor
// able to sign.

const (
	// mailSyncVersion is the version of the lines, in the ready line.
	mailSyncVersion = 1
	// mailSyncMaxLineIn is the longest line that the process reads.
	mailSyncMaxLineIn = 256 * 1024
	// mailSyncMaxID is the longest id of a send.
	mailSyncMaxID = 64
	// mailSyncMaxCursor is the longest cursor that the process reads; its own
	// are shorter.
	mailSyncMaxCursor = 200
	// mailSyncListPage is how many threads one read of the list asks for: the
	// most that the service gives.
	mailSyncListPage = 100
	// mailSyncThreadPage is how many mails one read of a whole thread asks
	// for, the most that the service gives; mailSyncNewPage is the same for a
	// thread of which only the newest mails are read.
	mailSyncThreadPage = 500
	mailSyncNewPage    = 100
	// mailSyncLookupPage is how many threads the process reads to find the
	// row of a thread that it has not listed and that just had a mail.
	mailSyncLookupPage = 20
	// mailSyncSeenLimit bounds how many printed mails the process remembers,
	// and how many mails it holds whose evidence cannot be read for now.
	mailSyncSeenLimit = 10_000
	// mailSyncHeldBatch is how many held mails one retry reads, the oldest
	// first: a service whose evidence stays unreadable costs at most this
	// many reads for each wait.
	mailSyncHeldBatch = 20
)

var (
	// mailSyncOverlap is how far before its cursor a catch-up reads again: a
	// mail whose time is before the cursor's can be stored after the read
	// that made the cursor.
	mailSyncOverlap = 2 * time.Minute
	// mailSyncEvery is the least time between the starts of two catch-ups.
	mailSyncEvery = 10 * time.Second
	// A catch-up that failed runs again after mailSyncRetryInitial, and after
	// twice the last wait each time, up to mailSyncRetryMax.
	mailSyncRetryInitial = time.Second
	mailSyncRetryMax     = time.Minute
)

func newMailSyncCmd() *cobra.Command {
	var human, humanDomain, since string
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Keep a program's copy of a person's mail current",
		Long: "Keep a program's copy of a person's mail current: one process, JSON lines out\n" +
			"on stdout and JSON lines in on stdin. It needs --json, and a person who is\n" +
			"signed in on this machine: --human DID --human-domain D, or the selected one.\n\n" +
			"Out: a ready line; then a catch-up, which is a thread line for each thread\n" +
			"that it reads and a mail line for each of its mails; then a synced line with a\n" +
			"cursor; then every line of `aweb events stream --json`, and the mail line of\n" +
			"each mail that comes in. With --since CURSOR, the cursor of the newest synced\n" +
			"line, a catch-up prints only the mails that are newer. A mail that cannot be\n" +
			"verified or read is a withheld line in place of its mail line: its message_id,\n" +
			"conversation_id, created_at and a code, and nothing of its content. A thread\n" +
			"line has no preview, sender or subject, and a title only when the client\n" +
			"checked it; an actionable_mail line has no subject or sender address. A\n" +
			"resolve or reopen of a thread, which no event says, prints its mail line and\n" +
			"then the thread's line with the thread's state (thread), from the person's\n" +
			"passive mail changes. A quiet line of a thread (an agent's state, points or\n" +
			"thinking), which no event says either, prints its mail line the same way.\n\n" +
			"In: {\"op\":\"send\",\"id\":ID,\"to\":NAME,\"subject\":TEXT,\"body\":TEXT} starts a thread,\n" +
			"{\"op\":\"send\",\"id\":ID,\"conversation_id\":C,\"body\":TEXT} continues one, and\n" +
			"{\"op\":\"sync\"} asks for a catch-up now. Each send is answered with a sent line\n" +
			"or an error line that has its id. A send with \"message_id\":UUID chooses the mail's\n" +
			"message ID: given again under it, it never makes a second mail, and its line's\n" +
			"result says what is true (sent, sent_before, sent_before_body_not_compared,\n" +
			"conflict or unknown).\n\n" +
			"It marks nothing read, and it sends plaintext only, as a person does. It ends\n" +
			"when its stdin closes, on SIGTERM, and with the process that started it.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMailSync(cmd, since)
		},
	}
	cmd.Flags().StringVar(&since, "since", "", "Print only what is newer than this cursor, from an earlier synced line")
	cmd.Flags().Bool("keepalive", false, "Print {\"type\":\"keepalive\"} when the server is heard and no line was printed for "+eventsKeepaliveEvery.String())
	cmd.Flags().Bool("local-drafts", false, "A stopgap: also print the drafts that this user's agents on this machine write with 'mail draft --local'")
	addPersonFlags(cmd, &human, &humanDomain, "Sync")
	return cmd
}

// The lines that the process prints, beside those of the event stream.
type (
	syncReadyLine struct {
		Type string `json:"type"`
		V    int    `json:"v"`
		Team string `json:"team"`
	}
	syncThreadLine struct {
		Type   string                `json:"type"`
		Thread awid.ConversationItem `json:"thread"`
	}
	syncMailLine struct {
		Type string            `json:"type"`
		Mail awid.InboxMessage `json:"mail"`
	}
	// syncWithheldLine stands in the place of the mail line of a mail that
	// cannot be verified or read: nothing of its content, its subject or its
	// sender, only where it is and why (syncWithheldCode).
	syncWithheldLine struct {
		Type           string `json:"type"`
		MessageID      string `json:"message_id"`
		ConversationID string `json:"conversation_id"`
		CreatedAt      string `json:"created_at"`
		Code           string `json:"code"`
	}
	syncSyncedLine struct {
		Type   string `json:"type"`
		Cursor string `json:"cursor"`
	}
	syncSentLine struct {
		Type           string `json:"type"`
		ID             string `json:"id"`
		MessageID      string `json:"message_id"`
		ConversationID string `json:"conversation_id"`
		DeliveredAt    string `json:"delivered_at"`
		// Result is what a send with a message_id came to: sent,
		// sent_before or sent_before_body_not_compared (mail_message_id.go).
		Result string `json:"result,omitempty"`
	}
	syncErrorLine struct {
		Type    string `json:"type"`
		ID      string `json:"id,omitempty"`
		Code    string `json:"code"`
		Message string `json:"message"`
		// For a send with a message_id: its result, conflict or unknown,
		// with its message ID and the conversation when it is known.
		Result         string `json:"result,omitempty"`
		MessageID      string `json:"message_id,omitempty"`
		ConversationID string `json:"conversation_id,omitempty"`
	}
)

// The codes of an error line.
const (
	// syncReadFailed has no id: a read failed, and the process tries again.
	syncReadFailed = "read_failed"
	// syncBadLine is a line in that the process cannot act on.
	syncBadLine = "bad_line"
	// syncNotSent is a send that failed before the mail went to the service.
	syncNotSent = "not_sent"
	// syncRefused is a send that the service answered with a refusal.
	syncRefused = "refused"
	// syncUnknownOutcome is a send that the service did not answer: the mail
	// may be sent. The process never sends it again. A send with a
	// message_id may be given again under the same message_id: it never
	// makes a second mail.
	syncUnknownOutcome = unknownOutcomeCode
	// syncMessageIDConflict is a send whose message_id names another mail.
	syncMessageIDConflict = messageIDConflictCode
)

// syncOp is a line in.
type syncOp struct {
	Op             string `json:"op"`
	ID             string `json:"id"`
	To             string `json:"to"`
	Subject        string `json:"subject"`
	Body           string `json:"body"`
	ConversationID string `json:"conversation_id"`
	// MessageID is the mail's message ID, chosen by the program: a send
	// given again under it never makes a second mail.
	MessageID string `json:"message_id"`
}

// syncArrival is a mail to read: one that the event stream said waits, one
// that the process sent, or one that it holds. conversationID and createdAt
// are the service's words for it, empty when they are not known.
type syncArrival struct {
	messageID, conversationID, createdAt string
}

// syncReader is what the process reads mail with: the person's mail client,
// for one act (messaging).
type syncReader interface {
	Message(ctx context.Context, messageID string) (*awid.InboxResponse, error)
	ListConversationsWithParams(ctx context.Context, p awid.ConversationListParams) (*awid.ConversationsResponse, error)
	MailConversationWithParams(ctx context.Context, p awid.MailConversationParams) (*awid.InboxResponse, error)
}

type mailSync struct {
	person          *personSelection
	team, operation string
	lines           *eventOutput
	errOut          io.Writer
	// api and sse are the two HTTP clients of every client that the process
	// makes. They share one transport, so a read or a send goes on the
	// connection of the open stream where the service speaks HTTP/2, and no
	// act opens a connection of its own while another is warm.
	api, sse *http.Client
	cancel   context.CancelFunc

	// scope names the person and the team in a cursor. since is the time of
	// the cursor that the program gave, zero for none: the program holds
	// everything up to it. newest is the time of the newest activity that a
	// catch-up printed, which the next cursor says.
	scope         string
	since, newest time.Time
	caughtUp      bool
	lastCatchUp   time.Time
	// linesDue says that the next catch-up reads the list of threads to its
	// end for quiet lines (readThreads): at the start, and when the notice
	// follower may have missed some (askLines). linesAlways, that every
	// catch-up does: the follower has stopped. Both under mu.
	linesDue, linesAlways bool
	// beforeLines says that the program's cursor is of a client that did not
	// know quiet lines, until a catch-up has read them.
	beforeLines bool

	arrived chan syncArrival
	asked   chan struct{}
	// done is closed when the process ends.
	done <-chan struct{}

	mu sync.Mutex
	// threads are the rows of the threads that the process has printed;
	// seen, the mails that it printed, the oldest forgotten first.
	threads   map[string]awid.ConversationItem
	seen      map[string]struct{}
	seenOrder []string
	// expected are the mails that will be printed without the notice
	// follower: the event stream said that they wait, or this process sent
	// them. The oldest is forgotten first.
	expected      map[string]struct{}
	expectedOrder []string
	outErr        error
	// held are the mails whose evidence could not be read for now
	// (awid.VerificationStale), by message ID: no line is printed for them,
	// the cursor of a synced line does not pass the oldest (syncedCursor),
	// and retryHeld reads them again. heldMore wakes the loop when a mail is
	// held.
	held     map[string]syncArrival
	heldMore chan struct{}
	// unheld is a mail that waits for its evidence and that the full held
	// mails left out; unheldAt is its time, or the oldest of several. The
	// cursor of a synced line never passes it.
	unheld   bool
	unheldAt time.Time
	// cursor is the cursor of the last synced line.
	cursor string
	// titles are the titles of threads that the client checked, by
	// conversation (checkTitle).
	titles map[string]syncTitle
	// heldNotices are the held mails that are resolve or reopen notices, by
	// message ID, with their conversation (holdNotice).
	heldNotices map[string]string
	// firstCatchUp is closed when the first catch-up has run, done or
	// failed (afterFirstCatchUp).
	firstCatchUp <-chan struct{}
	// positioned is closed when the notice follower took its first
	// position, a reset with no cursor; catchUpBegan says that the first
	// catch-up began. A first position after that asks for a catch-up
	// (firstPosition).
	positioned   chan struct{}
	catchUpBegan bool
	// standing is the member standing source of the last client that open
	// made: its verified statement starts the next client's source.
	standing *teamStandingSource
}

// syncTitle is a thread's title as the client checked it: the subject of its
// first mail, firstMessageID, when the client verified that mail (verified);
// else the thread has no title, and its first mail is not read again for it.
type syncTitle struct {
	firstMessageID, subject string
	verified                bool
}

func runMailSync(cmd *cobra.Command, since string) error {
	if asJSON, _ := cmd.Flags().GetBool("json"); !asJSON {
		return usage("aweb mail sync prints JSON lines for a program: add --json")
	}
	keepalive, _ := cmd.Flags().GetBool("keepalive")
	localDrafts, _ := cmd.Flags().GetBool("local-drafts")
	person, err := actingPerson(cmd)
	if err != nil {
		return err
	}
	if person == nil {
		return usage("aweb mail sync is a person's: name them with --human and --human-domain, or sign in on this machine")
	}
	ctx, stop := signal.NotifyContext(commandContext(cmd), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	out := cmd.OutOrStdout()
	transport := awid.NewSSETransport()
	defer transport.CloseIdleConnections()
	s := &mailSync{
		person: person, team: selectedTeam(cmd), operation: cmd.CommandPath(),
		lines: &eventOutput{out: out, enc: json.NewEncoder(out)}, errOut: cmd.ErrOrStderr(),
		api: &http.Client{Timeout: awid.APITimeout(), Transport: transport}, sse: &http.Client{Transport: transport},
		cancel: cancel, done: ctx.Done(),
		arrived: make(chan syncArrival, 256), asked: make(chan struct{}, 1),
		threads: map[string]awid.ConversationItem{}, seen: map[string]struct{}{},
		expected: map[string]struct{}{},
		held:     map[string]syncArrival{}, heldMore: make(chan struct{}, 1), titles: map[string]syncTitle{},
		linesDue: true,
	}
	return s.run(ctx, cmd.InOrStdin(), since, keepalive, localDrafts)
}

func (s *mailSync) run(ctx context.Context, in io.Reader, since string, keepalive, localDrafts bool) error {
	m, err := s.open(ctx)
	if err != nil {
		return err
	}
	if m.person == nil || m.person.release == nil {
		m.Close()
		return usage("aweb mail sync needs a person who is signed in on this machine: a key that asks for its passphrase would ask at every read")
	}
	s.team = m.Service.Team
	s.scope = syncCursorScope(s.person.ID, s.person.Domain, s.team)
	if since = strings.TrimSpace(since); since != "" && !s.takeCursor(since) {
		fmt.Fprintln(s.errOut, "aweb mail sync: --since is not a cursor of this person and team; catching up on everything")
	}
	if !s.emit(syncReadyLine{Type: "ready", V: mailSyncVersion, Team: s.team}) {
		m.Close()
		return s.failed()
	}
	if localDrafts {
		// From the ready line to the end, also between two streams: a local
		// draft needs no server.
		listener, err := localdrafts.Listen(func(line []byte) { s.lines.localDraft(line, s.errOut) })
		if err != nil {
			m.Close()
			return err
		}
		defer listener.Close()
	}
	// The first send is a write: whether the service takes gzip is asked
	// now, one time for the process, beside the catch-up's reads.
	m.WarmRequestCompression(ctx)

	sends, answered := make(chan syncOp, 64), make(chan struct{})
	go s.readLines(ctx, in, sends)
	go func() {
		defer close(answered)
		for op := range sends {
			s.send(ctx, op)
		}
	}()

	// The notice follower: an agent's resolve, reopen or quiet line comes on
	// no event (mail_sync_notices.go). Its stream opens before the first catch-up,
	// so that a notice stored while the catch-up reads is a hint, and it
	// handles its hints after the catch-up.
	firstDone := make(chan struct{})
	s.firstCatchUp, s.positioned = firstDone, make(chan struct{})
	follow, stopFollowing := context.WithCancel(ctx)
	followed := make(chan struct{})
	go func() {
		defer close(followed)
		s.followNotices(follow, personNotices{s})
	}()
	defer func() {
		stopFollowing()
		<-followed
	}()

	s.beginFirstCatchUp(ctx)
	first := s.catchUp(ctx, m)
	m.Close()
	close(firstDone)

	// Live, after the first catch-up, done or failed: a catch-up that keeps
	// failing does not keep a mail that comes in from the program.
	streamEnded := make(chan error, 1)
	go func() {
		defer close(streamEnded)
		streamEnded <- followEvents(ctx, eventsFollow{
			source: s.events(), lines: s.lines, asJSON: true, keepalive: keepalive,
			out: s.lines.out, errOut: s.errOut, name: "aweb mail sync", printed: s.eventPrinted,
			line: syncEventLine,
		})
	}()
	// Each stream that opens, opens the person's custody, which makes its
	// folder and its lock file when they are missing. So the process returns
	// only when the event stream has ended, as with the notice follower: else
	// it writes there after the end. The whole process is canceled for it,
	// and not only the stream: an event that waits for room in s.arrived,
	// which nobody reads any more, waits for s.done.
	defer func() {
		s.cancel()
		<-streamEnded
	}()

	var due <-chan time.Time
	retry := mailSyncRetryInitial
	after := func(err error) {
		if err == nil {
			retry = mailSyncRetryInitial
			return
		}
		due = time.After(retry)
		if retry *= 2; retry > mailSyncRetryMax {
			retry = mailSyncRetryMax
		}
	}
	again := func() {
		due = nil
		m, err := s.open(ctx)
		if err != nil {
			s.readError(err)
			after(err)
			return
		}
		defer m.Close()
		after(s.catchUp(ctx, m))
		// A held notice that the catch-up printed: its thread's state.
		s.heldNoticeStates(ctx, personNotices{s})
	}
	after(first)
	// The held mails are read again after mailSyncRetryInitial, and after
	// twice the last wait each time that a retry printed none, up to
	// mailSyncRetryMax: the waits of upstream's sync for the same mails
	// (awid.WatchMailChanges).
	var heldDue <-chan time.Time
	heldWait := mailSyncRetryInitial
	retryHeld := func() {
		heldDue = nil
		progress := false
		m, err := s.open(ctx)
		if err == nil {
			progress, err = s.retryHeld(ctx, m)
			m.Close()
		}
		if err != nil {
			s.readError(err)
		}
		// A held notice whose line is printed now: its thread's state.
		s.heldNoticeStates(ctx, personNotices{s})
		heldWait = nextHeldWait(heldWait, progress)
		if s.holding() {
			heldDue = time.After(heldWait)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return s.failed()
		case <-answered:
			// stdin closed, and every send that it gave is answered.
			return s.failed()
		case err := <-streamEnded:
			// Nil when the process that started this one has ended.
			if failed := s.failed(); failed != nil {
				return failed
			}
			return err
		case arrival := <-s.arrived:
			s.fetch(ctx, arrival)
		case <-s.asked:
			if due != nil {
				continue
			}
			if wait := mailSyncEvery - time.Since(s.lastCatchUp); wait > 0 {
				due = time.After(wait)
				continue
			}
			again()
		case <-due:
			again()
		case <-s.heldMore:
			if heldDue == nil {
				heldWait = mailSyncRetryInitial
				heldDue = time.After(heldWait)
			}
		case <-heldDue:
			retryHeld()
		}
	}
}

// nextHeldWait is the wait before the next retry of the held mails, after a
// retry that waited wait: the first wait again when it printed a mail, and
// else twice as long, up to mailSyncRetryMax.
func nextHeldWait(wait time.Duration, progress bool) time.Duration {
	if progress {
		return mailSyncRetryInitial
	}
	return min(wait*2, mailSyncRetryMax)
}

// open is the person's mail client for one act of the process. The caller
// closes it.
func (s *mailSync) open(ctx context.Context) (messaging, error) {
	m, err := personMessaging(ctx, s.person, s.team, s.operation)
	if err != nil {
		return messaging{}, err
	}
	// A selected custody shows no signature; the process says nothing of its
	// own on stderr for each act.
	m.person.told = true
	s.shareConnections(m.Client.Client)
	// The acts of one process share the statement that the last client
	// verified (teamStandingSource.held, start).
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.standing != nil {
		if held := s.standing.held(); held != nil {
			m.standing.start(held)
		}
	}
	s.standing = m.standing
	return m, nil
}

func (s *mailSync) shareConnections(c *awid.Client) {
	c.SetHTTPClient(s.api)
	c.SetSSEClient(s.sse)
}

// emit prints v as one line. An output that fails ends the process: nobody
// reads it any more.
func (s *mailSync) emit(v any) bool {
	err := s.lines.line(v)
	if err == nil {
		return true
	}
	s.mu.Lock()
	if s.outErr == nil {
		s.outErr = err
	}
	s.mu.Unlock()
	s.cancel()
	return false
}

func (s *mailSync) failed() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.outErr != nil {
		return s.outErr
	}
	return s.lines.failed()
}

// readError prints the error line of a read that failed. A read that the end
// of the process cut is no failure.
func (s *mailSync) readError(err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	s.emit(syncErrorLine{Type: "error", Code: syncReadFailed, Message: syncErrorText(err)})
}

// syncErrorText is err in one plain line.
func syncErrorText(err error) string {
	return awid.SanitizeErrorText(codedRefusalText(err, err.Error()))
}

// ask asks for a catch-up; several asks before it starts are one.
func (s *mailSync) ask() {
	select {
	case s.asked <- struct{}{}:
	default:
	}
}

// events is the person's event stream for the process, after its first
// open, which has shown that the person can follow. The catch-up is the
// process's cursor: a stream starts with no retained event cursor, the one
// that `aweb events stream --human` keeps for the person
// (personEvents.noCursor).
func (s *mailSync) events() *syncEvents {
	return &syncEvents{sync: s, personEvents: &personEvents{
		person: s.person, team: s.team, operation: s.operation, startedBy: os.Getppid(),
		opened: true, prepare: s.shareConnections, noCursor: true,
	}}
}

// syncEvents is the person's event stream for the process. A stream that
// opens after one that did not is the service back: mail may have come in
// that no event will say, so a catch-up is asked for.
type syncEvents struct {
	*personEvents
	sync   *mailSync
	failed bool
}

func (e *syncEvents) open(ctx context.Context) (*awid.AgentEventStream, func(), error) {
	stream, closeStream, err := e.personEvents.open(ctx)
	switch {
	case err != nil:
		e.failed = true
	case e.failed:
		e.failed = false
		e.sync.ask()
	}
	return stream, closeStream, err
}

// eventPrinted is told each event of the stream whose line was printed. For a
// mail that waits, the process reads the mail and prints its line.
func (s *mailSync) eventPrinted(ev *awid.AgentEvent) {
	if ev.Type != awid.AgentEventActionableMail || strings.TrimSpace(ev.MessageID) == "" {
		return
	}
	var raw struct {
		CreatedAt string `json:"created_at"`
	}
	_ = json.Unmarshal(ev.Raw, &raw)
	s.expect(strings.TrimSpace(ev.MessageID))
	arrival := syncArrival{messageID: strings.TrimSpace(ev.MessageID), conversationID: strings.TrimSpace(ev.ConversationID)}
	if !syncTime(raw.CreatedAt).IsZero() {
		// Only a time: a withheld line may carry it (printMail).
		arrival.createdAt = strings.TrimSpace(raw.CreatedAt)
	}
	select {
	case s.arrived <- arrival:
	case <-s.done:
	}
}

// fetch reads one mail that came in, and prints its line. Each new stream
// says again every mail that still waits unread: a mail that this process
// printed, or that is older than the cursor that the program gave, the
// program already has, and nothing is read for it.
func (s *mailSync) fetch(ctx context.Context, arrival syncArrival) {
	if s.printed(arrival.messageID) {
		return
	}
	if at := syncTime(arrival.createdAt); !at.IsZero() && !s.since.IsZero() && at.Before(s.since.Add(-mailSyncOverlap)) {
		return
	}
	if !s.caughtUp {
		// The catch-up that still has to run brings it.
		s.ask()
		return
	}
	m, err := s.open(ctx)
	if err == nil {
		defer m.Close()
		err = s.printMail(ctx, m, arrival)
	}
	var undecryptable *awid.DecryptionError
	switch {
	case errors.As(err, &undecryptable):
		// A mail that this client cannot decrypt, and whose thread or time
		// the event did not say: a catch-up reads it in its thread, which
		// keeps it as a row with no content, and prints its withheld line.
		s.ask()
	case err != nil:
		s.readError(err)
		s.ask()
	}
}

// errSyncMailGone is a mail that the service no longer gives.
var errSyncMailGone = errors.New("the service did not give the mail")

// printMail reads the mail of want and prints its line (deliver), after the
// line of its thread when the process has not printed that thread. The
// conversation and the time of want are used where the read does not give
// them. A mail that this client cannot decrypt is no mail of an exact read:
// its withheld line is printed from want, and with no conversation or time
// in want, the read's error is returned.
func (s *mailSync) printMail(ctx context.Context, r syncReader, want syncArrival) error {
	var mail awid.InboxMessage
	resp, err := r.Message(ctx, want.messageID)
	var undecryptable *awid.DecryptionError
	switch {
	case errors.As(err, &undecryptable):
		if want.conversationID == "" || want.createdAt == "" {
			return err
		}
		mail = awid.InboxMessage{MessageID: want.messageID, ConversationID: want.conversationID, CreatedAt: want.createdAt, DecryptError: undecryptable.Code}
	case err != nil:
		var api *awid.APIError
		if errors.As(err, &api) && api.StatusCode == http.StatusNotFound {
			return fmt.Errorf("%w %s: %w", errSyncMailGone, want.messageID, err)
		}
		return err
	case resp == nil || len(resp.Messages) != 1 || resp.Messages[0].MessageID != want.messageID:
		return fmt.Errorf("%w %s", errSyncMailGone, want.messageID)
	default:
		mail = resp.Messages[0]
	}
	if strings.TrimSpace(mail.ConversationID) == "" {
		mail.ConversationID = want.conversationID
	}
	if strings.TrimSpace(mail.ConversationID) == "" {
		// A legacy mail in no conversation has no thread to be a row of.
		return nil
	}
	if strings.TrimSpace(mail.CreatedAt) == "" {
		mail.CreatedAt = want.createdAt
	}
	if _, listed := s.thread(mail.ConversationID); !listed {
		if err := s.printThread(ctx, r, mail); err != nil {
			return err
		}
	}
	s.deliver(mail)
	return nil
}

// printThread reads the newest threads for the thread of mail, which it just
// read, and prints its line.
func (s *mailSync) printThread(ctx context.Context, r syncReader, mail awid.InboxMessage) error {
	conversationID := mail.ConversationID
	page, err := r.ListConversationsWithParams(ctx, awid.ConversationListParams{Limit: mailSyncLookupPage, ConversationType: "mail"})
	if err != nil {
		return err
	}
	for _, thread := range page.Conversations {
		if strings.TrimSpace(thread.ConversationID) == conversationID {
			s.checkTitle(ctx, r, thread, []awid.InboxMessage{mail})
			s.threadLine(thread)
			return nil
		}
	}
	fmt.Fprintf(s.errOut, "aweb mail sync: the thread %s is not among the newest %d; its line comes with the next catch-up\n", conversationID, mailSyncLookupPage)
	return nil
}

// catchUp prints what the program does not have, and then a synced line. With
// no cursor that is every thread, whole. With one, it is a thread line for
// each row of the list that the process reads, and the mails that are newer
// than the cursor less the overlap; the list is read until its rows are older
// than that. It prints the error line of a read that fails, and no synced
// line then.
func (s *mailSync) catchUp(ctx context.Context, r syncReader) error {
	s.lastCatchUp = time.Now()
	err := s.readThreads(ctx, r)
	if err != nil {
		s.readError(err)
		return err
	}
	s.caughtUp = true
	if !s.synced() {
		return s.failed()
	}
	return nil
}

// synced prints a synced line (syncedCursor).
func (s *mailSync) synced() bool {
	s.cursor = s.syncedCursor()
	return s.emit(syncSyncedLine{Type: "synced", Cursor: s.cursor})
}

// syncedCursor is the cursor of a synced line now: the time of the newest
// activity that a catch-up printed, and never after a held mail (or one that
// the full held mails left out), so a start with it reads that mail again. A
// held mail of no known time makes it the cursor of nothing, with which a
// start reads everything.
func (s *mailSync) syncedCursor() string {
	at := s.newest
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unheld && s.unheldAt.Before(at) {
		at = s.unheldAt
	}
	for _, held := range s.held {
		if created := syncTime(held.createdAt); created.IsZero() || created.Before(at) {
			at = created
		}
		if at.IsZero() {
			break
		}
	}
	return syncCursor(s.scope, at)
}

// readThreads is the reads of a catch-up. The list is newest activity first,
// so a row that is older than the floor ends it: every later row is older
// too. On a service that leaves the quiet thread lines out of a thread's
// activity (awid.ConversationsResponse.QuietLinesExcluded) that is not true
// of a thread whose only news is such a line, for example an agent's state or
// its points. So when lines are due, the list is read to its end, one request
// for each mailSyncListPage threads, and each thread with news of that kind is
// read (lineNews). Between two such catch-ups the notice follower prints the
// lines, from where its last stream ended. After a cursor of a client that did
// not know quiet lines (cursorBeforeLines), the first catch-up reads each
// thread that has one whole.
func (s *mailSync) readThreads(ctx context.Context, r syncReader) (err error) {
	s.mu.Lock()
	lines := s.linesDue || s.linesAlways
	s.linesDue = false
	s.mu.Unlock()
	defer func() {
		if err != nil && lines {
			s.mu.Lock()
			s.linesDue = true
			s.mu.Unlock()
		}
	}()
	// The cursor of a catch-up is the newest one that this process printed,
	// or else the program's.
	var floor time.Time
	if !s.newest.IsZero() {
		floor = s.newest.Add(-mailSyncOverlap)
	}
	newest := s.newest
	cursor := ""
	older := false
	for {
		// past says that an earlier page came to a row older than the floor:
		// this page is read only for its lines.
		past := older
		page, err := r.ListConversationsWithParams(ctx, awid.ConversationListParams{Limit: mailSyncListPage, Cursor: cursor, ConversationType: "mail"})
		if err != nil {
			return err
		}
		for _, thread := range page.Conversations {
			conversationID := strings.TrimSpace(thread.ConversationID)
			if conversationID == "" {
				// A legacy mail in no conversation is no thread.
				continue
			}
			// A client that did not know quiet lines printed none of this
			// thread, whatever its cursor says: the thread is read whole.
			from := floor
			if s.beforeLines && thread.NewestLineAt != "" {
				from = time.Time{}
			}
			activity := syncTime(thread.LastMessageAt)
			if activity.After(newest) {
				newest = activity
			}
			if !floor.IsZero() && !activity.IsZero() && activity.Before(floor) {
				older = true
				if !from.IsZero() && (!lines || !lineNews(thread, floor)) {
					// Its mails are not read: its title is the one that the
					// process checked, or none.
					if !past && !s.threadLine(thread) {
						return s.failed()
					}
					continue
				}
			}
			at, err := s.readThread(ctx, r, thread, from)
			if err != nil {
				return err
			}
			if at.After(newest) {
				newest = at
			}
		}
		cursor = strings.TrimSpace(page.NextCursor)
		if cursor == "" || older && !(lines && page.QuietLinesExcluded) {
			break
		}
	}
	s.newest, s.beforeLines = newest, false
	return nil
}

// lineNews says whether thread, whose last message is older than floor, may
// have a quiet line that is not: its newest line of a key whose newest holds
// is not older, or its agent works. The service points at no thinking line, no
// starting line and no "state: read": they say nothing in the row. A thinking
// line comes while the thread's state is working. The other two are not found
// in a thread with no other news.
func lineNews(thread awid.ConversationItem, floor time.Time) bool {
	at := syncTime(thread.NewestLineAt)
	return thread.Working || !at.IsZero() && !at.Before(floor)
}

// askLines asks for a catch-up that reads the list to its end for quiet lines
// (readThreads): the notice follower may have missed some.
func (s *mailSync) askLines() {
	s.dueLines()
	s.ask()
}

// dueLines has the next catch-up, whenever it comes, look for quiet lines too.
func (s *mailSync) dueLines() {
	s.mu.Lock()
	s.linesDue = true
	s.mu.Unlock()
}

// readThread prints the line of thread, and then its mails, oldest first: all
// of them, or with a floor those that are not older than it. It returns the
// time of the newest one. The title of the thread line is checked against the
// mails that it read first (checkTitle).
func (s *mailSync) readThread(ctx context.Context, r syncReader, thread awid.ConversationItem, floor time.Time) (time.Time, error) {
	conversationID := strings.TrimSpace(thread.ConversationID)
	var newest time.Time
	show := func(mail awid.InboxMessage) bool {
		mail.ConversationID = conversationID
		if at := syncTime(mail.CreatedAt); at.After(newest) {
			newest = at
		}
		return s.deliver(mail)
	}
	lined := false
	line := func(read []awid.InboxMessage) bool {
		if lined {
			return true
		}
		lined = true
		s.checkTitle(ctx, r, thread, read)
		return s.threadLine(thread)
	}
	params := awid.MailConversationParams{ConversationID: conversationID, Limit: mailSyncThreadPage, Order: "asc", KeepUndecryptable: true}
	if !floor.IsZero() {
		params.Limit, params.Order = mailSyncNewPage, "desc"
	}
	// newer are the mails to print, of a read with a floor; read, every mail
	// that such a read gave, for the title. A whole read gives the first page
	// for the title, and keeps no mail.
	var newer, read []awid.InboxMessage
	for {
		page, err := r.MailConversationWithParams(ctx, params)
		if err != nil {
			return newest, err
		}
		if !floor.IsZero() {
			read = append(read, page.Messages...)
		}
		if floor.IsZero() && !line(page.Messages) {
			// Oldest first: the first page holds the first mail.
			return newest, s.failed()
		}
		reached := false
		for _, mail := range page.Messages {
			if floor.IsZero() {
				if !show(mail) {
					return newest, s.failed()
				}
				continue
			}
			if at := syncTime(mail.CreatedAt); !at.IsZero() && at.Before(floor) {
				reached = true
				break
			}
			newer = append(newer, mail)
		}
		params.Cursor = strings.TrimSpace(page.NextCursor)
		if reached || !page.HasMore || params.Cursor == "" {
			break
		}
	}
	if !line(read) {
		return newest, s.failed()
	}
	for i := len(newer) - 1; i >= 0; i-- {
		if !show(newer[i]) {
			return newest, s.failed()
		}
	}
	return newest, nil
}

// threadLine prints the line of a thread and remembers its row (lineRow).
func (s *mailSync) threadLine(thread awid.ConversationItem) bool {
	return s.emit(syncThreadLine{Type: "thread", Thread: s.lineRow(thread)})
}

// lineRow remembers the row of a thread, and gives it as a thread line has
// it. The line leaves out what the service says of the thread's newest mail,
// which nobody checked (its preview, its sender and its subject), and it has
// a title only when the client checked it (checkTitle): with none, the
// program keeps the one that it has. The row that it remembers is the
// service's whole.
func (s *mailSync) lineRow(thread awid.ConversationItem) awid.ConversationItem {
	conversationID := strings.TrimSpace(thread.ConversationID)
	s.mu.Lock()
	s.threads[conversationID] = thread
	title, known := s.titles[conversationID]
	s.mu.Unlock()
	thread.LastMessagePreview, thread.LastMessageFrom, thread.Subject, thread.Title = "", "", "", ""
	if known && title.verified && title.firstMessageID == strings.TrimSpace(thread.FirstMessageID) {
		thread.Title = title.subject
	}
	return thread
}

// checkTitle learns the title of thread when the process has not checked it
// yet: the subject of its first mail, when the client verified that mail. It
// takes the first mail from read, the mails that the caller has just read,
// and else reads it once. A first mail that is withheld gives no title, and is
// not read again for it; one whose evidence cannot be read for now, or that
// the read did not give, leaves the title unknown until the next check.
func (s *mailSync) checkTitle(ctx context.Context, r syncReader, thread awid.ConversationItem, read []awid.InboxMessage) {
	conversationID, first := strings.TrimSpace(thread.ConversationID), strings.TrimSpace(thread.FirstMessageID)
	if first == "" {
		return
	}
	s.mu.Lock()
	title, known := s.titles[conversationID]
	s.mu.Unlock()
	if known && title.firstMessageID == first {
		return
	}
	learn := func(mail awid.InboxMessage) {
		code, stale := syncWithheldCode(mail)
		if stale || mail.MessageID != first || strings.TrimSpace(mail.ConversationID) != conversationID {
			return
		}
		s.mu.Lock()
		s.titles[conversationID] = syncTitle{firstMessageID: first, subject: mail.Subject, verified: code == ""}
		s.mu.Unlock()
	}
	for _, mail := range read {
		if mail.MessageID == first {
			mail.ConversationID = conversationID
			learn(mail)
			return
		}
	}
	if resp, err := r.Message(ctx, first); err == nil && resp != nil && len(resp.Messages) == 1 {
		learn(resp.Messages[0])
	}
}

// syncEventKeys are the keys of the raw event that an actionable_mail line of
// the sync keeps: none of them is the mail's content.
var syncEventKeys = map[string]bool{
	"type": true, "message_id": true, "conversation_id": true, "from_alias": true, "from_did": true,
	"from_stable_id": true, "priority": true, "content_mode": true, "message_version": true,
	"encrypted": true, "unread_count": true, "wake_mode": true, "channel": true, "created_at": true,
}

// syncEventLine is the line of an event of the sync's stream. An
// actionable_mail line leaves out the subject and the sender's address, which
// the service says and nobody checked, and keeps of the raw event only
// syncEventKeys: the mail's own line, checked, follows. Its from_alias stays,
// unchecked, as a hint of who wakes, which a program never draws.
func syncEventLine(ev *awid.AgentEvent) *awid.AgentEvent {
	if ev.Type != awid.AgentEventActionableMail {
		return ev
	}
	line := *ev
	line.Subject, line.FromAddress, line.Raw = "", "", nil
	var raw map[string]json.RawMessage
	if json.Unmarshal(ev.Raw, &raw) == nil && raw != nil {
		maps.DeleteFunc(raw, func(key string, _ json.RawMessage) bool { return !syncEventKeys[key] })
		line.Raw, _ = json.Marshal(raw)
	}
	return &line
}

func (s *mailSync) thread(conversationID string) (awid.ConversationItem, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	thread, listed := s.threads[conversationID]
	return thread, listed
}

// syncWithheldCode says how a mail that was read is printed. code is empty
// for a mail that the client verified, which has its mail line; else it is
// the code of the mail's withheld line, the words of upstream's sync
// (mailSyncWithheldReason): the decryption error of a mail that this client
// cannot decrypt (awid.DecryptionError's code), or the verification status of
// a mail that is not verified. stale is a mail whose evidence could not be
// read for now (awid.VerificationStale): it has no line yet, and is read
// again.
func syncWithheldCode(mail awid.InboxMessage) (code string, stale bool) {
	switch {
	case mail.DecryptError != "":
		return mail.DecryptError, false
	case mail.VerificationStatus == awid.Verified || mail.VerificationStatus == awid.VerifiedCustodial:
		return "", false
	case mail.VerificationStatus == awid.VerificationStale:
		return "", true
	case mail.VerificationStatus == "":
		return string(awid.Unverified), false
	}
	return string(mail.VerificationStatus), false
}

// deliver prints the line of a mail that was read, by syncWithheldCode: its
// mail line, or its withheld line; or it holds the mail and prints nothing.
// It returns false when the output failed.
func (s *mailSync) deliver(mail awid.InboxMessage) bool {
	code, stale := syncWithheldCode(mail)
	if stale {
		s.hold(mail)
		return true
	}
	s.remember(mail)
	if code != "" {
		return s.emit(syncWithheldLine{Type: "withheld", MessageID: mail.MessageID, ConversationID: mail.ConversationID, CreatedAt: mail.CreatedAt, Code: code})
	}
	// The line leaves out what repeats the mail for a verifier: the signed
	// payload, the signature and the encrypted envelope.
	mail.SignedPayload, mail.Signature, mail.Encrypted = "", "", nil
	return s.emit(syncMailLine{Type: "mail", Mail: mail})
}

// remember remembers that the process printed the line of mail, and holds it
// no more.
func (s *mailSync) remember(mail awid.InboxMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.held, mail.MessageID)
	if _, seen := s.seen[mail.MessageID]; !seen {
		if len(s.seenOrder) >= mailSyncSeenLimit {
			delete(s.seen, s.seenOrder[0])
			s.seenOrder = s.seenOrder[1:]
		}
		s.seen[mail.MessageID] = struct{}{}
		s.seenOrder = append(s.seenOrder, mail.MessageID)
	}
}

// hold keeps a mail whose evidence could not be read for now, for
// retryHeld, and wakes the loop for it. A mail whose line the process printed
// before is not held: the program has it. At most mailSyncSeenLimit are held:
// a mail past that is said on stderr, and the cursor stays at its time
// (syncedCursor), so the next start with the cursor brings it.
func (s *mailSync) hold(mail awid.InboxMessage) {
	s.mu.Lock()
	if _, seen := s.seen[mail.MessageID]; seen {
		s.mu.Unlock()
		return
	}
	_, already := s.held[mail.MessageID]
	full := !already && len(s.held) >= mailSyncSeenLimit
	if !already && !full {
		s.held[mail.MessageID] = syncArrival{messageID: mail.MessageID, conversationID: mail.ConversationID, createdAt: mail.CreatedAt}
	}
	s.mu.Unlock()
	if full {
		s.mu.Lock()
		if at := syncTime(mail.CreatedAt); !s.unheld || at.Before(s.unheldAt) {
			s.unheld, s.unheldAt = true, at
		}
		s.mu.Unlock()
		fmt.Fprintf(s.errOut, "aweb mail sync: %d mails wait for their evidence; the mail %s is not read again by this process, and the next start with the cursor brings it\n", mailSyncSeenLimit, mail.MessageID)
		return
	}
	select {
	case s.heldMore <- struct{}{}:
	default:
	}
}

// holding says whether a mail is held.
func (s *mailSync) holding() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.held) > 0
}

// retryHeld reads again the oldest held mails, at most mailSyncHeldBatch, and
// prints the line of each whose evidence it reads now (printMail). A mail
// that the service no longer gives is held no more, with a word on stderr.
// progress says whether a mail left the held ones. When one did, and a
// catch-up has run, it prints a synced line whose cursor has moved.
func (s *mailSync) retryHeld(ctx context.Context, r syncReader) (progress bool, err error) {
	s.mu.Lock()
	batch := make([]syncArrival, 0, len(s.held))
	for _, held := range s.held {
		batch = append(batch, held)
	}
	s.mu.Unlock()
	slices.SortFunc(batch, func(a, b syncArrival) int {
		if c := syncTime(a.createdAt).Compare(syncTime(b.createdAt)); c != 0 {
			return c
		}
		return strings.Compare(a.messageID, b.messageID)
	})
	if len(batch) > mailSyncHeldBatch {
		batch = batch[:mailSyncHeldBatch]
	}
	for _, held := range batch {
		err = s.printMail(ctx, r, held)
		if errors.Is(err, errSyncMailGone) {
			s.mu.Lock()
			delete(s.held, held.messageID)
			s.mu.Unlock()
			fmt.Fprintf(s.errOut, "aweb mail sync: the service no longer gives the mail %s, which waited for its evidence\n", held.messageID)
			err = nil
		}
		if err != nil {
			break
		}
		if !s.isHeld(held.messageID) {
			progress = true
		}
	}
	if progress && s.caughtUp && s.syncedCursor() != s.cursor && !s.synced() {
		return progress, s.failed()
	}
	return progress, err
}

func (s *mailSync) isHeld(messageID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, held := s.held[messageID]
	return held
}

func (s *mailSync) printed(messageID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, seen := s.seen[messageID]
	return seen
}

// expect remembers a mail that will be printed without the notice follower.
func (s *mailSync) expect(messageID string) {
	if messageID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.expected == nil {
		s.expected = map[string]struct{}{}
	}
	if _, known := s.expected[messageID]; known {
		return
	}
	if len(s.expectedOrder) >= mailSyncSeenLimit {
		delete(s.expected, s.expectedOrder[0])
		s.expectedOrder = s.expectedOrder[1:]
	}
	s.expected[messageID] = struct{}{}
	s.expectedOrder = append(s.expectedOrder, messageID)
}

// known says whether the mail messageID is printed, or will be printed
// without the notice follower.
func (s *mailSync) known(messageID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, seen := s.seen[messageID]
	_, expected := s.expected[messageID]
	return seen || expected
}

// readLines reads the lines in and gives each send to sends, which it closes
// when stdin ends.
func (s *mailSync) readLines(ctx context.Context, in io.Reader, sends chan<- syncOp) {
	defer close(sends)
	reader := bufio.NewReaderSize(in, 64*1024)
	for {
		line, tooLong, err := readSyncLine(reader)
		if tooLong {
			s.emit(syncErrorLine{Type: "error", Code: syncBadLine, Message: fmt.Sprintf("a line in is longer than %d bytes; it was not read", mailSyncMaxLineIn)})
		} else if len(bytes.TrimSpace(line)) > 0 {
			s.readLine(ctx, line, sends)
		}
		if err != nil || ctx.Err() != nil {
			return
		}
	}
}

// readSyncLine reads one line, without its end. A line that is longer than
// mailSyncMaxLineIn is read to its end and not kept.
func readSyncLine(reader *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		part, err := reader.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(part) > mailSyncMaxLineIn+1 {
				line, tooLong = nil, true
			} else {
				line = append(line, part...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return bytes.TrimRight(line, "\r\n"), tooLong, err
	}
}

func (s *mailSync) readLine(ctx context.Context, line []byte, sends chan<- syncOp) {
	var op syncOp
	if err := json.Unmarshal(line, &op); err != nil {
		s.emit(syncErrorLine{Type: "error", Code: syncBadLine, Message: "a line in is not a JSON object with the fields of an op"})
		return
	}
	bad := func(format string, args ...any) {
		id := op.ID
		if len(id) > mailSyncMaxID {
			id = ""
		}
		s.emit(syncErrorLine{Type: "error", ID: id, Code: syncBadLine, Message: fmt.Sprintf(format, args...)})
	}
	switch op.Op {
	case "sync":
		s.ask()
	case "send":
		newThread := strings.TrimSpace(op.To) != ""
		switch {
		case op.ID == "" || len(op.ID) > mailSyncMaxID:
			bad("a send needs an id of at most %d bytes", mailSyncMaxID)
		case op.Body == "":
			bad("a send needs a body")
		case newThread == (strings.TrimSpace(op.ConversationID) != ""):
			bad("a send names a recipient with to, or a thread with conversation_id, and not both")
		case newThread && strings.TrimSpace(op.Subject) == "":
			bad("a new thread needs a subject")
		case !newThread && op.Subject != "":
			bad("a thread's title is fixed: a send with conversation_id has no subject")
		case op.MessageID != "" && !conversationUUID.MatchString(op.MessageID):
			bad("a send's message_id is a lowercase UUID, as aweb prints one")
		default:
			select {
			case sends <- op:
			case <-ctx.Done():
			}
		}
	default:
		bad("the op %q is not one of this process", awid.SanitizeErrorText(op.Op))
	}
}

// send sends one mail and prints its sent line, or its error line. Then it
// prints the line of the mail as the service holds it, after the line of its
// thread when the thread is new.
func (s *mailSync) send(ctx context.Context, op syncOp) {
	failed := func(code string, err error) {
		s.emit(syncErrorLine{Type: "error", ID: op.ID, Code: code, Message: syncErrorText(err)})
	}
	kind, value, err := resolveMailTarget(mailSendFlags{to: op.To, conversationID: op.ConversationID})
	if err != nil {
		failed(syncBadLine, err)
		return
	}
	m, err := s.open(ctx)
	if err != nil {
		failed(syncNotSent, err)
		return
	}
	defer m.Close()
	m.describeMail(value, op.Subject, op.Body)
	req := &awid.SendMessageRequest{Subject: op.Subject, Body: op.Body, Priority: awid.PriorityNormal, ConversationID: strings.TrimSpace(op.ConversationID)}
	chooseMessageID(req, op.MessageID)
	recipient := value
	if kind == "conversation" {
		err = s.continueThread(ctx, m, req)
	} else {
		if err = startNewThread(req); err == nil {
			// A stable ID takes the strict path of `mail send --to-did`; the
			// sync sends plaintext only, which that path needs.
			byStableTeamID := kind == "did" && strings.HasPrefix(value, "did:aw:")
			kind, value, err = nameMailRecipient(ctx, m, req, kind, value, true, byStableTeamID)
		}
	}
	if err != nil {
		failed(syncNotSent, err)
		return
	}
	var resp *awid.SendMessageResponse
	if kind == "alias" {
		resp, err = m.SendMessage(ctx, req)
	} else {
		resp, err = m.SendMessageByIdentity(ctx, req)
	}
	if err == nil {
		err = newThreadAnswered(req, resp)
		if err != nil {
			failed(syncUnknownOutcome, err)
			s.ask()
			return
		}
	}
	if err != nil {
		var conflict *awid.MessageIDConflictError
		var unknown *awid.SendOutcomeUnknownError
		switch {
		case errors.As(err, &conflict):
			s.emit(syncErrorLine{Type: "error", ID: op.ID, Code: syncMessageIDConflict, Message: syncErrorText(err),
				Result: resultConflict, MessageID: conflict.MessageID, ConversationID: conflict.ConversationID})
			return
		case errors.As(err, &unknown):
			s.emit(syncErrorLine{Type: "error", ID: op.ID, Code: syncUnknownOutcome, Message: syncErrorText(err),
				Result: resultUnknown, MessageID: unknown.MessageID, ConversationID: unknown.ConversationID})
			// The next catch-up says whether the mail is there.
			s.ask()
			return
		}
		if kind != "conversation" {
			err = networkError(err, recipient)
		}
		code := syncSendFailure(err)
		failed(code, err)
		if code == syncUnknownOutcome {
			// The next catch-up says whether the mail is there.
			s.ask()
		}
		return
	}
	s.expect(strings.TrimSpace(resp.MessageID))
	conversationID := strings.TrimSpace(resp.ConversationID)
	if conversationID == "" {
		conversationID = req.ConversationID
	}
	if !s.emit(syncSentLine{Type: "sent", ID: op.ID, MessageID: resp.MessageID, ConversationID: conversationID, DeliveredAt: resp.DeliveredAt, Result: resp.Result}) {
		return
	}
	if err := s.printMail(ctx, m, syncArrival{messageID: resp.MessageID, conversationID: conversationID}); err != nil {
		s.readError(err)
		s.ask()
	}
}

// syncThreadReader is what continueThread asks the service with.
type syncThreadReader interface {
	MailConversationEncryption(ctx context.Context, conversationID string) (awid.ConversationEncryptionReading, error)
	AddressMailConversation(ctx context.Context, req *awid.SendMessageRequest) error
	AddressMailConversationFrom(req *awid.SendMessageRequest, thread awid.ConversationItem) (bool, error)
}

// errSyncNotPlaintext is a send into a thread that is end-to-end encrypted, or
// that the service does not say is plaintext.
var errSyncNotPlaintext = errors.New("the conversation's plaintext mode could not be verified; no mail was sent")

// continueThread names whom req, a mail into an existing thread, goes to, and
// refuses it unless the thread reads as plaintext: the sync sends plaintext
// only. A thread that the process has listed says who it is with, and any
// other is asked for it beside the question of its encryption.
func (s *mailSync) continueThread(ctx context.Context, c syncThreadReader, req *awid.SendMessageRequest) error {
	var reading awid.ConversationEncryptionReading
	read := make(chan error, 1)
	conversationID := req.ConversationID
	go func() {
		var err error
		reading, err = c.MailConversationEncryption(ctx, conversationID)
		read <- err
	}()
	addressed := false
	var addressErr error
	if thread, listed := s.thread(conversationID); listed {
		addressed, addressErr = c.AddressMailConversationFrom(req, thread)
	}
	if addressErr == nil && !addressed {
		addressErr = c.AddressMailConversation(ctx, req)
	}
	if err := <-read; err != nil {
		return err
	}
	if reading.State != awid.ConversationPlaintext {
		return errSyncNotPlaintext
	}
	return addressErr
}

// syncSendFailure is the code of a send that the client gave to the service
// and that failed. Only an answer of the service says that nothing was sent.
func syncSendFailure(err error) string {
	var api *awid.APIError
	if errors.As(err, &api) {
		return syncRefused
	}
	// The member's standing is read at the registry before the mail goes.
	var standing *awid.MemberStandingError
	var registry *awid.RegistryError
	if errors.As(err, &standing) || errors.As(err, &registry) {
		return syncNotSent
	}
	return syncUnknownOutcome
}

// A cursor is "s3.", the scope, ".", and a time: the microseconds since 1970
// of the newest activity that a catch-up printed, in base 36. The scope is 16
// hexadecimal digits of the SHA-256 of the person's ID, their domain and the
// team, so a cursor is used only for the copy that it was made for. A client
// that did not know quiet thread lines wrote "s1.": everything up to its time
// is in the copy but such lines (cursorBeforeLines). "s2." is upstream's.

const (
	syncCursorForm            = "s3"
	syncCursorFormBeforeLines = "s1"
)

// takeCursor starts the process from the program's cursor since. It returns
// false for one that is not of this person and team, and starts from nothing.
func (s *mailSync) takeCursor(since string) bool {
	at, ok := parseSyncCursor(since, s.scope)
	s.since, s.newest, s.beforeLines = at, at, ok && cursorBeforeLines(since)
	return ok
}

// cursorBeforeLines says that a client that did not know quiet thread lines
// made cursor, which parseSyncCursor took.
func cursorBeforeLines(cursor string) bool {
	return strings.HasPrefix(cursor, syncCursorFormBeforeLines+".")
}

func syncCursorScope(personID, personDomain, team string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(personID) + "\x00" + strings.TrimSpace(personDomain) + "\x00" + strings.TrimSpace(team)))
	return hex.EncodeToString(sum[:8])
}

func syncCursor(scope string, newest time.Time) string {
	micros := int64(0)
	if !newest.IsZero() {
		micros = newest.UnixMicro()
	}
	return syncCursorForm + "." + scope + "." + strconv.FormatInt(micros, 36)
}

// parseSyncCursor is the time of cursor, for scope. A cursor of another
// scope, or one that this process did not make, is no cursor: ok is false,
// and the catch-up is of everything.
func parseSyncCursor(cursor, scope string) (at time.Time, ok bool) {
	if len(cursor) > mailSyncMaxCursor {
		return time.Time{}, false
	}
	parts := strings.Split(cursor, ".")
	if len(parts) != 3 || (parts[0] != syncCursorForm && parts[0] != syncCursorFormBeforeLines) || parts[1] != scope {
		return time.Time{}, false
	}
	micros, err := strconv.ParseInt(parts[2], 36, 64)
	if err != nil || micros < 0 {
		return time.Time{}, false
	}
	if micros == 0 {
		return time.Time{}, true
	}
	return time.UnixMicro(micros).UTC(), true
}

// syncTime is a time of the service, or zero for one that it cannot read.
func syncTime(value string) time.Time {
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(value))
	if err != nil {
		return time.Time{}
	}
	return at.UTC()
}
