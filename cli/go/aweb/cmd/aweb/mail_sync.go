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
	"net/http"
	"os"
	"os/signal"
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
	// mailSyncSeenLimit bounds how many printed mails the process remembers.
	mailSyncSeenLimit = 10_000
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
			"line, a catch-up prints only the mails that are newer. A resolve or reopen of a\n" +
			"thread, which no event says, prints its mail line and then the thread's line\n" +
			"with the thread's state (thread), from the person's passive mail changes.\n\n" +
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

// syncArrival is a mail that the event stream said waits.
type syncArrival struct {
	messageID string
	createdAt time.Time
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
		threads: map[string]awid.ConversationItem{}, encrypted: map[string]bool{}, seen: map[string]struct{}{},
		expected: map[string]struct{}{},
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

	first := s.catchUp(ctx, m)
	m.Close()

	// The notice follower, after the first catch-up as the event stream: an
	// agent's resolve or reopen comes on no event (mail_sync_notices.go).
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

	// Live, after the first catch-up, done or failed: a catch-up that keeps
	// failing does not keep a mail that comes in from the program.
	streamEnded := make(chan error, 1)
	go func() {
		streamEnded <- followEvents(ctx, eventsFollow{
			source: s.events(), lines: s.lines, asJSON: true, keepalive: keepalive,
			out: s.lines.out, errOut: s.errOut, name: "aweb mail sync", printed: s.eventPrinted,
		})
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
	}
	after(first)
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
		}
	}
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
	select {
	case s.arrived <- syncArrival{messageID: strings.TrimSpace(ev.MessageID), createdAt: syncTime(raw.CreatedAt)}:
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
	if !arrival.createdAt.IsZero() && !s.since.IsZero() && arrival.createdAt.Before(s.since.Add(-mailSyncOverlap)) {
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
		err = s.printMail(ctx, m, arrival.messageID, "")
	}
	if err != nil {
		s.readError(err)
		s.ask()
	}
}

// printMail reads the mail messageID and prints its line, after the line of
// its thread when the process has not printed that thread. conversationID is
// the mail's conversation when the caller knows it.
func (s *mailSync) printMail(ctx context.Context, m messaging, messageID, conversationID string) error {
	resp, err := m.Message(ctx, messageID)
	if err != nil {
		return err
	}
	if resp == nil || len(resp.Messages) != 1 || resp.Messages[0].MessageID != messageID {
		return fmt.Errorf("the service did not give the mail %s", messageID)
	}
	mail := resp.Messages[0]
	if strings.TrimSpace(mail.ConversationID) == "" {
		mail.ConversationID = conversationID
	}
	if strings.TrimSpace(mail.ConversationID) == "" {
		// A legacy mail in no conversation has no thread to be a row of.
		return nil
	}
	if _, listed := s.thread(mail.ConversationID); !listed {
		if err := s.printThread(ctx, m, mail.ConversationID); err != nil {
			return err
		}
	}
	s.mail(mail)
	return nil
}

// printThread reads the newest threads for conversationID, which just had a
// mail, and prints its line.
func (s *mailSync) printThread(ctx context.Context, m messaging, conversationID string) error {
	page, err := m.ListConversationsWithParams(ctx, awid.ConversationListParams{Limit: mailSyncLookupPage, ConversationType: "mail"})
	if err != nil {
		return err
	}
	for _, thread := range page.Conversations {
		if strings.TrimSpace(thread.ConversationID) == conversationID {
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
func (s *mailSync) catchUp(ctx context.Context, m messaging) error {
	s.lastCatchUp = time.Now()
	err := s.readThreads(ctx, m)
	if err != nil {
		s.readError(err)
		return err
	}
	s.caughtUp = true
	if !s.emit(syncSyncedLine{Type: "synced", Cursor: syncCursor(s.scope, s.newest)}) {
		return s.failed()
	}
	return nil
}

func (s *mailSync) readThreads(ctx context.Context, m messaging) error {
	// The cursor of a catch-up is the newest one that this process printed,
	// or else the program's.
	var floor time.Time
	if !s.newest.IsZero() {
		floor = s.newest.Add(-mailSyncOverlap)
	}
	newest := s.newest
	cursor := ""
	for {
		page, err := m.ListConversationsWithParams(ctx, awid.ConversationListParams{Limit: mailSyncListPage, Cursor: cursor, ConversationType: "mail"})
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
			if !s.threadLine(thread) {
				return s.failed()
			}
			activity := syncTime(thread.LastMessageAt)
			if activity.After(newest) {
				newest = activity
			}
			if !floor.IsZero() && !activity.IsZero() && activity.Before(floor) {
				// The list is newest activity first: every later row is
				// older too.
				older = true
				continue
			}
			at, err := s.readThread(ctx, m, conversationID, floor)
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

// readThread prints the mails of one thread, oldest first: all of them, or
// with a floor those that are not older than it. It returns the time of the
// newest one.
func (s *mailSync) readThread(ctx context.Context, m messaging, conversationID string, floor time.Time) (time.Time, error) {
	var newest time.Time
	show := func(mail awid.InboxMessage) bool {
		mail.ConversationID = conversationID
		if at := syncTime(mail.CreatedAt); at.After(newest) {
			newest = at
		}
		return s.mail(mail)
	}
	params := awid.MailConversationParams{ConversationID: conversationID, Limit: mailSyncThreadPage, Order: "asc", KeepUndecryptable: true}
	if !floor.IsZero() {
		params.Limit, params.Order = mailSyncNewPage, "desc"
	}
	var newer []awid.InboxMessage
	for {
		page, err := m.MailConversationWithParams(ctx, params)
		if err != nil {
			return newest, err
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
	for i := len(newer) - 1; i >= 0; i-- {
		if !show(newer[i]) {
			return newest, s.failed()
		}
	}
	return newest, nil
}

// threadLine prints the line of a thread and remembers its row.
func (s *mailSync) threadLine(thread awid.ConversationItem) bool {
	s.mu.Lock()
	s.threads[strings.TrimSpace(thread.ConversationID)] = thread
	s.mu.Unlock()
	return s.emit(syncThreadLine{Type: "thread", Thread: thread})
}

func (s *mailSync) thread(conversationID string) (awid.ConversationItem, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	thread, listed := s.threads[conversationID]
	return thread, listed
}

// mail prints the line of a mail that the client has verified, and remembers
// that it did. The line leaves out what repeats the mail for a verifier: the
// signed payload, the signature and the encrypted envelope.
func (s *mailSync) mail(mail awid.InboxMessage) bool {
	s.mu.Lock()
	if mail.Encrypted != nil || mail.ContentMode == awid.ContentModeEncryptedV2 {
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
	s.mu.Unlock()
	mail.SignedPayload, mail.Signature, mail.Encrypted = "", "", nil
	return s.emit(syncMailLine{Type: "mail", Mail: mail})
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
	if err := s.printMail(ctx, m, resp.MessageID, conversationID); err != nil {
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
