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
<<<<<<< HEAD
	"slices"
	"strconv"
=======
	"path/filepath"
	"reflect"
>>>>>>> origin/one-organisation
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
//   - a resolve or reopen, which no event says, comes on the person's passive
//     stream of mail changes, and only it is read from there
//     (mail_sync_notices.go);
//   - a send into a thread that the process has listed is one request, on the
//     connection of the open stream where the service speaks HTTP/2;
//   - nothing is asked on a timer. A catch-up runs at the start, when the
//     program asks for one, and when the stream comes back after a failure.
//
// The person's custody is opened for each of these and closed after it, as
// for their event stream (personEvents): between two, it is neither held nor
// able to sign.

const (
<<<<<<< HEAD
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
=======
	mailSyncMaxLine = 256 * 1024
	mailSyncMaxID   = 64
	// mailSyncThreadPage is the most rows that the service gives of the
	// person's threads in one read.
	mailSyncThreadPage = 100
)

type mailSyncLine struct {
	Type   string             `json:"type"`
	V      int                `json:"v,omitempty"`
	Team   string             `json:"team,omitempty"`
	Cursor string             `json:"cursor,omitempty"`
	Mail   *awid.InboxMessage `json:"mail,omitempty"`
	// ThreadLine is the typed line that the mail carries, on a mail line: the
	// signed field, as its sender signed it, when it is a line and the body
	// agrees (typedThreadLine, lineTyped). Absent for a mail that states no
	// line by the field; a body-only line is the reader's to read from the
	// body. Whether it counts is the reader's rule (docs/mail-and-chat.md,
	// "The reader's rule").
	ThreadLine *awid.ThreadLine `json:"thread_line,omitempty"`
	// Thread is a thread's row, on a thread line (threadLine).
	Thread         *awid.ConversationItem `json:"thread,omitempty"`
	ID             string                 `json:"id,omitempty"`
	MessageID      string                 `json:"message_id,omitempty"`
	ConversationID string                 `json:"conversation_id,omitempty"`
	DeliveredAt    string                 `json:"delivered_at,omitempty"`
	CreatedAt      string                 `json:"created_at,omitempty"`
	Code           string                 `json:"code,omitempty"`
	// Result is what a send with a message_id came to (mail_message_id.go):
	// sent, sent_before or sent_before_body_not_compared on a sent line,
	// conflict or unknown on its error line.
	Result  string `json:"result,omitempty"`
	Message string `json:"message,omitempty"`
}

type mailSyncOp struct {
	Op             string `json:"op"`
	ID             string `json:"id"`
	To             string `json:"to"`
	ConversationID string `json:"conversation_id"`
	Subject        string `json:"subject"`
	Body           string `json:"body"`
	// MessageID is the mail's message ID, chosen by the program: a send
	// given again under it never makes a second mail.
	MessageID string `json:"message_id"`
}
>>>>>>> origin/one-organisation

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
			"passive mail changes.\n\n" +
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
<<<<<<< HEAD
=======
	cmd.Flags().StringVar(&since, "since", "", "Resume from an earlier synced cursor for this person, team and service")
	cmd.Flags().Bool("keepalive", false, "Print {\"type\":\"keepalive\"} when the server is heard and no line was printed for "+eventsKeepaliveEvery.String())
>>>>>>> origin/one-organisation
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
<<<<<<< HEAD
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

	arrived chan syncArrival
	asked   chan struct{}
	// done is closed when the process ends.
	done <-chan struct{}

	mu sync.Mutex
	// threads are the rows of the threads that the process has printed;
	// encrypted, the threads in which it saw an end-to-end encrypted mail;
	// seen, the mails that it printed, the oldest forgotten first.
	threads   map[string]awid.ConversationItem
	encrypted map[string]bool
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
}

// syncTitle is a thread's title as the client checked it: the subject of its
// first mail, firstMessageID, when the client verified that mail (verified);
// else the thread has no title, and its first mail is not read again for it.
type syncTitle struct {
	firstMessageID, subject string
	verified                bool
=======
	person     *personSelection
	selected   *humanParent
	membership personMembership
	operation  string
	// Serialize custody access between the watch signer and one stdin send.
	custody sync.Mutex
	output  sync.Mutex
	encoder *json.Encoder
	outErr  error
	// cursor is the cursor of the last synced line, empty before the first.
	cursor string
	// keepalive is --keepalive; last is when the last line was written.
	keepalive bool
	last      time.Time

	// listing serializes what the process knows of the person's threads.
	// threads are the service's rows of the threads whose line it printed,
	// by conversation; titles, the first mails that it holds verified.
	listing sync.Mutex
	threads map[string]awid.ConversationItem
	titles  map[string]mailSyncTitle
	// listedThrough is the time of the newest mail in the last list of the
	// threads that the process read whole (listThreads).
	listedThrough time.Time

	// standing is the standing source of the last client that open made. Its
	// verified statement starts the next client's source, so the acts of one
	// process share a statement for its lifetime, as an agent's commands
	// share the one in its home. Read and written with custody held.
	standing *teamStandingSource
}

// mailSyncTitle is a thread's title as this process checked it: the subject
// of a verified mail, which is the title when the mail is the thread's first.
type mailSyncTitle struct {
	firstMessageID, subject string
}

// mailSyncThreadLister is the read of the person's threads.
type mailSyncThreadLister interface {
	ListConversationsWithParams(ctx context.Context, p awid.ConversationListParams) (*awid.ConversationsResponse, error)
>>>>>>> origin/one-organisation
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
<<<<<<< HEAD
		person: person, team: selectedTeam(cmd), operation: cmd.CommandPath(),
		lines: &eventOutput{out: out, enc: json.NewEncoder(out)}, errOut: cmd.ErrOrStderr(),
		api: &http.Client{Timeout: awid.APITimeout(), Transport: transport}, sse: &http.Client{Transport: transport},
		cancel: cancel, done: ctx.Done(),
		arrived: make(chan syncArrival, 256), asked: make(chan struct{}, 1),
		threads: map[string]awid.ConversationItem{}, encrypted: map[string]bool{}, seen: map[string]struct{}{},
		expected: map[string]struct{}{},
		held:     map[string]syncArrival{}, heldMore: make(chan struct{}, 1), titles: map[string]syncTitle{},
	}
	return s.run(ctx, cmd.InOrStdin(), since, keepalive, localDrafts)
=======
		person: person, selected: selected, membership: member,
		operation: cmd.CommandPath(), encoder: json.NewEncoder(cmd.OutOrStdout()),
		threads: map[string]awid.ConversationItem{}, titles: map[string]mailSyncTitle{},
	}
	s.keepalive, _ = cmd.Flags().GetBool("keepalive")
	custody, err := openPersonCustody(ctx, person)
	if err != nil {
		return err
	}
	keyMatches := custody.selected.DIDKey == selected.record.DIDKey && filepath.Clean(custody.selected.RecordDir) == filepath.Clean(selected.dir)
	custody.close()
	if !keyMatches {
		return refuse("selected_person_mismatch", "the selected custody disagrees with the current person record")
	}
	return s.run(ctx, cmd.InOrStdin(), strings.TrimSpace(since))
>>>>>>> origin/one-organisation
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
	if since = strings.TrimSpace(since); since != "" {
		at, ok := parseSyncCursor(since, s.scope)
		if !ok {
			fmt.Fprintln(s.errOut, "aweb mail sync: --since is not a cursor of this person and team; catching up on everything")
		}
		s.since, s.newest = at, at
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

	// The notice follower: an agent's resolve or reopen comes on no event
	// (mail_sync_notices.go). Its stream opens before the first catch-up,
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

func (s *mailSync) readThreads(ctx context.Context, r syncReader) error {
	// The cursor of a catch-up is the newest one that this process printed,
	// or else the program's.
	var floor time.Time
	if !s.newest.IsZero() {
		floor = s.newest.Add(-mailSyncOverlap)
	}
<<<<<<< HEAD
	newest := s.newest
	cursor := ""
	for {
		page, err := r.ListConversationsWithParams(ctx, awid.ConversationListParams{Limit: mailSyncListPage, Cursor: cursor, ConversationType: "mail"})
=======
	// The person's threads first, so that a thread's line precedes its mails.
	if err := s.listThreads(ctx, watch.Client.Client); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		if err := s.readFailed(err); err != nil {
			return err
		}
	}
	// With --keepalive, every read of the stream is the server heard: a
	// change, or its heartbeat.
	var heard func()
	if s.keepalive {
		heard = s.heard
	}
	watchDone := make(chan error, 1)
	go func() {
		watchDone <- watch.Client.Client.WatchMailChanges(ctx, after, func(_ context.Context, row awid.InboxMessage) error {
			if err := check(); err != nil {
				return err
			}
			if row.ConversationID == "" {
				return nil
			}
			reason := mailSyncWithheldReason(row)
			if err := s.beforeMail(ctx, watch.Client.Client, row, reason == ""); err != nil {
				return err
			}
			if reason != "" {
				// A mail that cannot be verified or read is reported without its
				// content, and the sync goes on past it (aweb-aegm.13). Its time
				// is the service's, so a program can place the row in its thread.
				return s.emit(mailSyncLine{Type: "withheld", MessageID: row.MessageID, ConversationID: row.ConversationID, CreatedAt: row.CreatedAt, Code: reason})
			}
			line := mailSyncLine{Type: "mail", ThreadLine: syncedThreadLine(row)}
			row.Signature, row.SignedPayload, row.Encrypted = "", "", nil
			line.Mail = &row
			return s.emit(line)
		}, func(cursor string, incomplete bool) error {
			if incomplete {
				return nil
			}
			if err := check(); err != nil {
				return err
			}
			return s.synced(mailSyncCursor(scope, cursor))
		}, heard)
	}()
	ops := make(chan mailSyncOp)
	go s.readOps(ctx, input, ops, cancel)
	var watchErr error
loop:
	for {
		select {
		case watchErr = <-watchDone:
			break loop
		case op, ok := <-ops:
			if ok {
				act := s.send
				if op.Op == "sync" {
					act = s.catchUp
				}
				if err := act(ctx, op); err == nil {
					continue
				}
			}
			cancel()
			watchErr = <-watchDone
			break loop
		case <-ctx.Done():
			watchErr = <-watchDone
			break loop
		}
	}
	select {
	case err := <-bindingFailed:
		return err
	default:
	}
	s.output.Lock()
	defer s.output.Unlock()
	if s.outErr != nil {
		return s.outErr
	}
	if ctx.Err() != nil {
		return nil
	}
	return watchErr
}

// mailSyncWithheldReason is why a row is withheld: its decryption error code
// (encryption_key_missing, decrypt_failed), or the verification status of a
// row that is not verified. It is empty for a verified, readable row.
func mailSyncWithheldReason(row awid.InboxMessage) string {
	if row.DecryptError != "" {
		return row.DecryptError
	}
	if row.VerificationStatus == awid.Verified || row.VerificationStatus == awid.VerifiedCustodial {
		return ""
	}
	if row.VerificationStatus == "" {
		return string(awid.Unverified)
	}
	return string(row.VerificationStatus)
}

// listThreads prints a thread line for each of the person's threads that is
// new or whose row changed. The service lists them newest activity first, so
// it reads until a row whose last mail is older than the newest one of the
// list before (listedThrough): no mail came to that row or to a later one
// since. The first list reads them all.
func (s *mailSync) listThreads(ctx context.Context, r mailSyncThreadLister) error {
	s.listing.Lock()
	defer s.listing.Unlock()
	return s.listThreadsLocked(ctx, r)
}

func (s *mailSync) listThreadsLocked(ctx context.Context, r mailSyncThreadLister) error {
	params := awid.ConversationListParams{Limit: mailSyncThreadPage, ConversationType: "mail"}
	newest := s.listedThrough
	for {
		page, err := r.ListConversationsWithParams(ctx, params)
		if err != nil {
			return err
		}
		for _, thread := range page.Conversations {
			// A time that cannot be read is zero, and never ends the list.
			activity, _ := time.Parse(time.RFC3339Nano, thread.LastMessageAt)
			if !activity.IsZero() && activity.Before(s.listedThrough) {
				s.listedThrough = newest
				return nil
			}
			if activity.After(newest) {
				newest = activity
			}
			if thread.ConversationID == "" {
				// A legacy mail in no conversation is no thread.
				continue
			}
			if printed, ok := s.threads[thread.ConversationID]; ok && reflect.DeepEqual(printed, thread) {
				continue
			}
			if err := s.threadLine(thread); err != nil {
				return err
			}
		}
		if page.NextCursor == "" {
			s.listedThrough = newest
			return nil
		}
		if page.NextCursor == params.Cursor {
			return errors.New("aweb: mail thread index did not advance")
		}
		params.Cursor = page.NextCursor
	}
}

// threadLine prints the line of a thread and remembers its row. The line
// leaves out what the service says of the thread's mails and nobody checked
// (its preview, its last sender, its subject and its title), and it has a
// title only when this process holds the thread's first mail verified: with
// none, a program keeps the title that it has. The caller holds listing.
func (s *mailSync) threadLine(thread awid.ConversationItem) error {
	s.threads[thread.ConversationID] = thread
	thread.LastMessagePreview, thread.LastMessageFrom, thread.Subject, thread.Title = "", "", "", ""
	if title := s.titles[thread.ConversationID]; title.firstMessageID != "" && title.firstMessageID == thread.FirstMessageID {
		thread.Title = title.subject
	}
	return s.emit(mailSyncLine{Type: "thread", Thread: &thread})
}

// beforeMail prints what a program needs of a mail's thread before the mail's
// own line: the thread's line when the process has printed none, and its line
// again, with its title, when the mail is the thread's first and verified. A
// thread list that cannot be read is an error line, and the mail's line
// follows all the same: the thread's line comes with the next list.
func (s *mailSync) beforeMail(ctx context.Context, r mailSyncThreadLister, row awid.InboxMessage, verified bool) error {
	s.listing.Lock()
	defer s.listing.Unlock()
	thread, listed := s.threads[row.ConversationID]
	learned := verified && (!listed || thread.FirstMessageID == row.MessageID) && s.titles[row.ConversationID].firstMessageID != row.MessageID
	if learned {
		// For a thread not listed yet, the list says whether this mail is
		// its first: threadLine uses the subject only then.
		s.titles[row.ConversationID] = mailSyncTitle{firstMessageID: row.MessageID, subject: row.Subject}
	}
	switch {
	case !listed:
		if err := s.listThreadsLocked(ctx, r); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return s.readFailed(err)
		}
	case learned:
		return s.threadLine(thread)
	}
	return nil
}

// synced prints a synced line and remembers its cursor.
func (s *mailSync) synced(cursor string) error {
	s.output.Lock()
	defer s.output.Unlock()
	s.cursor = cursor
	return s.write(mailSyncLine{Type: "synced", Cursor: cursor})
}

// catchUp answers {"op":"sync"}, a program's ask for a catch-up now. The
// change watch already brings every mail, so what a program can lack is a
// thread's row as it is now: the process lists the threads again, with this
// act's own client and the binding check of a send, and then repeats the
// last synced line. Before the first synced line it repeats none: the watch
// prints that one when the first read is whole. A list that cannot be read
// is an error line with code read_failed, and no synced line.
func (s *mailSync) catchUp(ctx context.Context, _ mailSyncOp) error {
	s.listing.Lock()
	defer s.listing.Unlock()
	s.custody.Lock()
	defer s.custody.Unlock()
	err := s.checkBinding()
	if err == nil {
		var m messaging
		if m, err = s.open(ctx); err == nil {
			err = s.listThreadsLocked(ctx, m)
			m.Close()
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return s.readFailed(err)
	}
	s.output.Lock()
	defer s.output.Unlock()
	if s.cursor == "" {
		return s.outErr
	}
	return s.write(mailSyncLine{Type: "synced", Cursor: s.cursor})
}

// open is the person's messaging client for one act of the process, a send or
// a catch-up, refused when the selected membership or service is no longer
// the one that the process started with. The caller holds custody and closes
// the client.
func (s *mailSync) open(ctx context.Context) (messaging, error) {
	m, err := personMessaging(ctx, s.person, s.membership.teamID, s.operation)
	if err != nil {
		return messaging{}, err
	}
	if m.Service.Team != s.membership.teamID || m.Service.Base != s.membership.awebURL ||
		m.Service.Registry != s.membership.pin || m.Service.IdentityRegistry != s.membership.identityRegistry ||
		m.standing.signed.Certificate.CertificateID != s.membership.cert.CertificateID {
		m.Close()
		return messaging{}, refuse("selected_person_mismatch", "the selected membership or service changed; start mail sync again")
	}
	m.person.told = true
	if s.standing != nil {
		m.standing.start(s.standing.held())
	}
	s.standing = m.standing
	return m, nil
}

// readFailed prints the error line of a read of the person's threads that
// failed. It has no id: it answers no line in.
func (s *mailSync) readFailed(err error) error {
	return s.emit(mailSyncLine{Type: "error", Code: "read_failed", Message: awid.SanitizeErrorText(err.Error())})
}

func (s *mailSync) emit(line mailSyncLine) error {
	s.output.Lock()
	defer s.output.Unlock()
	return s.write(line)
}

func (s *mailSync) write(line mailSyncLine) error {
	if s.outErr == nil {
		s.last = time.Now()
		s.outErr = s.encoder.Encode(line)
	}
	return s.outErr
}

// heard writes a keepalive line when the server is heard and no line was
// written for eventsKeepaliveEvery, as `events stream --json --keepalive`
// does: a program that reads no line for longer knows the process is stuck.
func (s *mailSync) heard() {
	s.output.Lock()
	defer s.output.Unlock()
	if time.Since(s.last) >= eventsKeepaliveEvery {
		_ = s.write(mailSyncLine{Type: "keepalive"})
	}
}

func (s *mailSync) readOps(ctx context.Context, input io.Reader, ops chan<- mailSyncOp, stop context.CancelFunc) {
	defer close(ops)
	reader := bufio.NewReader(input)
	for ctx.Err() == nil {
		var line []byte
		tooLong := false
		var err error
		for {
			var chunk []byte
			chunk, err = reader.ReadSlice('\n')
			if err == nil {
				chunk = bytes.TrimRight(chunk, "\r\n")
			}
			tooLong = tooLong || len(line)+len(chunk) > mailSyncMaxLine
			if !tooLong {
				line = append(line, chunk...)
			}
			if err != bufio.ErrBufferFull {
				break
			}
		}
		if ctx.Err() != nil {
			return
		}
		if tooLong || len(bytes.TrimSpace(line)) != 0 {
			decoder := json.NewDecoder(bytes.NewReader(line))
			decoder.DisallowUnknownFields()
			var op mailSyncOp
			if tooLong || !uniqueExportMembers(bytes.TrimSpace(line)) || decoder.Decode(&op) != nil || decoder.Decode(new(any)) != io.EOF || !op.valid() {
				if len(op.ID) > mailSyncMaxID {
					op.ID = ""
				}
				if s.emit(mailSyncLine{Type: "error", ID: op.ID, Code: "bad_line", Message: "expected {\"op\":\"sync\"}, or a bounded send with its ID, body, either recipient and subject or a conversation ID, and any message_id a lowercase UUID"}) != nil {
					stop()
					return
				}
			} else {
				select {
				case ops <- op:
				case <-ctx.Done():
					return
				}
			}
		}
		if err != nil {
			if err != io.EOF {
				_ = s.emit(mailSyncLine{Type: "error", Code: "bad_line", Message: "could not read stdin"})
			}
			return
		}
	}
}

func (op mailSyncOp) valid() bool {
	if op.Op == "sync" {
		return op == mailSyncOp{Op: "sync"}
	}
	newThread := strings.TrimSpace(op.To) != ""
	return op.Op == "send" && strings.TrimSpace(op.ID) != "" && len(op.ID) <= mailSyncMaxID && op.Body != "" &&
		(op.MessageID == "" || conversationUUID.MatchString(op.MessageID)) &&
		((newThread && strings.TrimSpace(op.ConversationID) == "" && strings.TrimSpace(op.Subject) != "") ||
			(!newThread && conversationUUID.MatchString(strings.TrimSpace(op.ConversationID)) && op.Subject == ""))
}

func (s *mailSync) send(ctx context.Context, op mailSyncOp) error {
	// The watch can receive the new row as soon as it commits. Emit its send
	// notice first, then release stdout so the watch can print the row.
	s.output.Lock()
	defer s.output.Unlock()
	failure := func(code string, err error) error {
		return s.write(mailSyncLine{Type: "error", ID: op.ID, Code: code, Message: awid.SanitizeErrorText(err.Error())})
	}
	if s.outErr != nil {
		return s.outErr
	}
	s.custody.Lock()
	defer s.custody.Unlock()
	if err := s.checkBinding(); err != nil {
		return failure("not_sent", err)
	}
	kind, target, err := resolveMailTarget(mailSendFlags{to: op.To, conversationID: op.ConversationID})
	if err != nil {
		return failure("bad_line", err)
	}
	m, err := s.open(ctx)
	if err != nil {
		return failure("not_sent", err)
	}
	defer m.Close()
	m.describeMail(target, op.Subject, op.Body)
	req := &awid.SendMessageRequest{Subject: op.Subject, Body: op.Body, Priority: awid.PriorityNormal}
	chooseMessageID(req, op.MessageID)
	if kind == "conversation" {
		req.ConversationID = target
		reading, err := m.MailConversationEncryption(ctx, target)
		if err != nil {
			return failure("not_sent", err)
		}
		if reading.State != awid.ConversationPlaintext {
			return failure("not_sent", errors.New("the conversation's plaintext mode could not be verified; no mail was sent"))
		}
	} else {
		if err := startNewThread(req); err != nil {
			return failure("not_sent", err)
		}
		if err := bindMailSyncRecipient(ctx, m, req, kind, target); err != nil {
			return failure("not_sent", err)
		}
	}
	if err := s.checkBinding(); err != nil {
		return failure("not_sent", err)
	}
	var result *awid.SendMessageResponse
	if req.ToAlias != "" {
		result, err = m.SendMessage(ctx, req)
	} else {
		result, err = m.SendMessageByIdentity(ctx, req)
	}
	if err != nil {
		// A send with a message_id says its result, with the message and the
		// conversation when it is known (chosenSendError's two outcomes).
		var conflict *awid.MessageIDConflictError
		var unknown *awid.SendOutcomeUnknownError
		switch {
		case errors.As(err, &conflict):
			return s.write(mailSyncLine{Type: "error", ID: op.ID, Code: messageIDConflictCode, Message: awid.SanitizeErrorText(err.Error()),
				Result: resultConflict, MessageID: conflict.MessageID, ConversationID: conflict.ConversationID})
		case errors.As(err, &unknown):
			return s.write(mailSyncLine{Type: "error", ID: op.ID, Code: unknownOutcomeCode, Message: awid.SanitizeErrorText(err.Error()),
				Result: resultUnknown, MessageID: unknown.MessageID, ConversationID: unknown.ConversationID})
		}
		var unresolved *awid.RecipientResolutionError
		var standing *awid.MemberStandingError
		if errors.As(err, &unresolved) || errors.As(err, &standing) {
			return failure("not_sent", err)
		}
		if code, ok := awid.HTTPStatusCode(err); ok && code >= http.StatusBadRequest && code < http.StatusInternalServerError {
			return failure("refused", err)
		}
		return failure("unknown_outcome", err)
	}
	if err := newThreadAnswered(req, result); err != nil {
		return failure("unknown_outcome", err)
	}
	conversationID := req.ConversationID
	if sentBefore(result) && req.NewConversation && result.ConversationID != "" {
		// A mail sent before under its message_id is in the thread that its
		// first send opened (newThreadAnswered).
		conversationID = result.ConversationID
	}
	if result.MessageID == "" || (result.ConversationID != "" && result.ConversationID != conversationID) {
		return failure("unknown_outcome", errors.New("the service did not confirm the exact conversation and message"))
	}
	return s.write(mailSyncLine{Type: "sent", ID: op.ID, MessageID: result.MessageID,
		ConversationID: conversationID, DeliveredAt: result.DeliveredAt, Result: result.Result})
}

func bindMailSyncRecipient(ctx context.Context, c messaging, req *awid.SendMessageRequest, kind, target string) error {
	if kind == "did" && strings.HasPrefix(target, "did:aw:") {
		key, err := mailTeamRecipientKey(ctx, c, target, teamServiceResolver)
>>>>>>> origin/one-organisation
		if err != nil {
			return err
		}
		older := false
		for _, thread := range page.Conversations {
			conversationID := strings.TrimSpace(thread.ConversationID)
			if conversationID == "" {
				// A legacy mail in no conversation is no thread.
				continue
			}
			activity := syncTime(thread.LastMessageAt)
			if activity.After(newest) {
				newest = activity
			}
			if !floor.IsZero() && !activity.IsZero() && activity.Before(floor) {
				// The list is newest activity first: every later row is
				// older too. Its mails are not read: its title is the one
				// that the process checked, or none.
				if !s.threadLine(thread) {
					return s.failed()
				}
				older = true
				continue
			}
			at, err := s.readThread(ctx, r, thread, floor)
			if err != nil {
				return err
			}
			if at.After(newest) {
				newest = at
			}
		}
		cursor = strings.TrimSpace(page.NextCursor)
		if older || cursor == "" {
			break
		}
	}
	s.newest = newest
	return nil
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
	if mail.Encrypted != nil || mail.ContentMode == awid.ContentModeEncryptedV2 || mail.DecryptError != "" {
		s.encrypted[mail.ConversationID] = true
	}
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
		// A thread that the process has listed says who it is with: nothing
		// is read. Any other thread is asked for it.
		addressed := false
		if thread, listed := s.thread(req.ConversationID); listed {
			addressed, err = m.AddressMailConversationFrom(req, thread)
		}
		if err == nil && !addressed {
			err = m.AddressMailConversation(ctx, req)
		}
		if err == nil && s.isEncrypted(req.ConversationID) {
			fmt.Fprintf(s.errOut, "Note: %s\n", awid.PlaintextIntoEncryptedNotice)
		}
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

func (s *mailSync) isEncrypted(conversationID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.encrypted[conversationID]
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

// A cursor is "s1.", the scope, ".", and a time: the microseconds since 1970
// of the newest activity that a catch-up printed, in base 36. The scope is 16
// hexadecimal digits of the SHA-256 of the person's ID, their domain and the
// team, so a cursor is used only for the copy that it was made for.

func syncCursorScope(personID, personDomain, team string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(personID) + "\x00" + strings.TrimSpace(personDomain) + "\x00" + strings.TrimSpace(team)))
	return hex.EncodeToString(sum[:8])
}

func syncCursor(scope string, newest time.Time) string {
	micros := int64(0)
	if !newest.IsZero() {
		micros = newest.UnixMicro()
	}
	return "s1." + scope + "." + strconv.FormatInt(micros, 36)
}

// parseSyncCursor is the time of cursor, for scope. A cursor of another
// scope, or one that this process did not make, is no cursor: ok is false,
// and the catch-up is of everything.
func parseSyncCursor(cursor, scope string) (at time.Time, ok bool) {
	if len(cursor) > mailSyncMaxCursor {
		return time.Time{}, false
	}
	parts := strings.Split(cursor, ".")
	if len(parts) != 3 || parts[0] != "s1" || parts[1] != scope {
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

// syncedThreadLine is the typed line of a verified mail for its sync line,
// read before the line drops the mail's signed payload, or nil.
func syncedThreadLine(row awid.InboxMessage) *awid.ThreadLine {
	line, source := typedThreadLine(row)
	if source != lineTyped {
		return nil
	}
	typed := line.ThreadLine
	return &typed
}
