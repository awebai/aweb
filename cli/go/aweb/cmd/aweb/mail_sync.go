package main

import (
	"bufio"
	"bytes"
	"cmp"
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
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/localdrafts"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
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
	// mailSyncWaitingNamed is how many senders a waiting line names; its count
	// is of all the held mails.
	mailSyncWaitingNamed = 20
	// mailSyncWaitingName is how many characters of a name stderr shows: a
	// stranger chose it.
	mailSyncWaitingName = 80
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
	// mailSyncSendWait is how long the process, when it ends, waits for the
	// service's answer to the mail that it is sending.
	mailSyncSendWait = 2 * time.Second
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
			"line, a catch-up prints only the mails that are newer. A replay line comes\n" +
			"first without a cursor, or when it is not served: what follows, up to the next\n" +
			"synced line, can be mail that the program has. A mail that cannot be\n" +
			"verified or read is a withheld line in place of its mail line: its message_id,\n" +
			"conversation_id, created_at and a code, and nothing of its content. A thread\n" +
			"line has no preview, sender or subject, and a title only when the client\n" +
			"checked it; an actionable_mail line has no subject, sender address or DID. A\n" +
			"mail line has thread_line beside mail when the mail signed a thread line, and\n" +
			"thread_act when it signed an act. A\n" +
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
			"It marks nothing read. A new thread is plaintext, and a mail into a thread is\n" +
			"encrypted as the thread is. It ends\n" +
			"when its stdin closes, on SIGTERM, and with the process that started it. Each\n" +
			"send that it took has its line before it ends: for the mail that it is sending\n" +
			"at a SIGTERM it waits " + mailSyncSendWait.String() + " for the answer, and it sends no other.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMailSync(cmd, since)
		},
	}
	cmd.Flags().StringVar(&since, "since", "", "Print only what is newer than this cursor, from an earlier synced line")
	cmd.Flags().Bool("keepalive", false, "Print {\"type\":\"keepalive\"} when the server is heard and no line was printed for "+eventsKeepaliveEvery.String())
	cmd.Flags().Bool("local-drafts", false, "A stopgap: also print the drafts that this user's agents on this machine write with 'mail draft --local'; for a person whose key the service holds it does nothing")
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
		// HasMore says, in a catch-up of each thread's newest mails only
		// (mailSync.recent), that the thread has older ones.
		HasMore bool `json:"has_more,omitempty"`
	}
	syncMailLine struct {
		Type string            `json:"type"`
		Mail awid.InboxMessage `json:"mail"`
		// ThreadLine is the mail's signed field thread_line, as its sender
		// signed it (typedThreadLine). It is left out of the line of a mail
		// with no field, whose line, if any, its body says; and it points to
		// nil, null in the line, when the field is no line or the body says
		// something else: that is ordinary mail, whatever its body says.
		// Whether a line counts is the program's to check, as for a line of
		// a body: its sender.
		ThreadLine **awid.ThreadLine `json:"thread_line,omitempty"`
		// ThreadAct is what the mail does in its thread (checkedAct).
		ThreadAct *awid.ThreadAct `json:"thread_act,omitempty"`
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
		// Reason says more than the code: registryFork.
		Reason string `json:"reason,omitempty"`
	}
	// syncReplayLine says that the lines up to the next synced line can be of
	// mails that the program has: it gave no cursor, or the cursor that it
	// gave, or the one of the change stream, is not served.
	syncReplayLine struct {
		Type string `json:"type"`
	}
	// syncWaitingLine says that the process holds mails: they have no line of
	// their own yet, and are read again. Nothing of it is confirmed.
	syncWaitingLine struct {
		Type    string              `json:"type"`
		Count   int                 `json:"count"`
		Senders []syncWaitingSender `json:"senders"`
	}
	syncWaitingSender struct {
		// ClaimedFrom is the sender as the mail names them: an address, a name
		// or an ID.
		ClaimedFrom string `json:"claimed_from"`
		Reason      string `json:"reason"`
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
		Type string `json:"type"`
		ID   string `json:"id,omitempty"`
		Code string `json:"code"`
		// Reason says more than the code, for a program: it is a word of its
		// own, so a program that knows only the codes reads the line as before
		// (syncErrorReason).
		Reason string `json:"reason,omitempty"`
		// Status is the HTTP status of the refusal of a notices_stopped line.
		Status  int    `json:"status,omitempty"`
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
	// TeamID is the team that the program sends in, when it says it.
	TeamID string `json:"team_id"`
}

// syncArrival is a mail to read: one that the event stream said waits, one
// that the process sent, or one that it holds. conversationID and createdAt
// are the service's words for it, empty when they are not known.
type syncArrival struct {
	messageID, conversationID, createdAt string
	// tried is how many retries read it (retryHeld).
	tried int
	// sender is whom a held mail's registries are asked about.
	sender awid.ReceivedSender
	// leftOut says that there was no time to ask about the sender
	// (awid.InboxMessage.LeftOut).
	leftOut bool
	// waits is, of a held mail, who it claims to be from and why it waits.
	waits syncWaitingSender
	// lookup is the domain whose failed lookup a held mail waits for, or "".
	lookup string
}

// syncReader is what the process reads mail with: the person's mail client,
// for one act (messaging).
type syncReader interface {
	Message(ctx context.Context, messageID string) (*awid.InboxResponse, error)
	ListConversationsWithParams(ctx context.Context, p awid.ConversationListParams) (*awid.ConversationsResponse, error)
	MailConversationWithParams(ctx context.Context, p awid.MailConversationParams) (*awid.InboxResponse, error)
}

// senderAsker is a reader that can ask about the senders of several mails at
// once, so that no sender's registry keeps the others back.
type senderAsker interface {
	AskSenders(ctx context.Context, senders []awid.ReceivedSender) context.Context
}

var _ senderAsker = messaging{}

type mailSync struct {
	person *personSelection
	// service, when set, is the mail of a person whose key their service holds:
	// the service reads, and nothing here sends (runHeld).
	service         *heldMail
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
	scope         syncScope
	since, newest time.Time
	caughtUp      bool
	lastCatchUp   time.Time
	// linesDue says that the next catch-up reads the list of threads to its
	// end for quiet lines (readThreads): at the start, and when the notice
	// follower may have missed some (askLines). linesAlways, that every
	// catch-up does: the follower has stopped. Both under mu.
	linesDue, linesAlways bool
	// replayDue says that the next catch-up begins with a replay line
	// (dueReplay). Under mu, with linesDue. replaying says that one has, and
	// that no synced line has ended it yet.
	replayDue, replaying bool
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
	// saidWaiting are the senders that a waiting line has named (sayWaiting).
	saidWaiting map[syncWaitingSender]bool
	// saidKeyless: stderr has said that the service names no member's key.
	saidKeyless bool
	// saidLookups has each domain whose failed lookup stderr has named (saysLookup),
	// and whether it was a record that cannot be used.
	saidLookups map[string]bool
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
	// standing is the member standing statement that the clients of the process
	// share (adopt).
	standing sharedStanding
	// membership is the person's membership that the process started with:
	// every act is of this one (sameMembership). otherPerson is the refusal of
	// an act that is not, which ends the process.
	membership  *syncMembership
	otherPerson error
	// grantEnded is the end of the grant that the sync reads under, which
	// ends the sync (endForGrant).
	grantEnded error
	// seat, when set, gives the client of the grant seat that reads for the
	// person, in place of the person's own custody.
	seat func(context.Context) (messaging, error)
	// reader, when set, is the connection of `aweb mail serve` that this sync
	// answers.
	reader  *mailReader
	stateMu sync.Mutex
	// recent, when set, is how many of each thread's newest mails the first
	// catch-up prints, in place of all.
	recent *int
	// localDrafts: also print the drafts of `mail draft --local`.
	localDrafts bool
}

// syncMembership is what an act of the process must have in common with its
// start: the team, its service, the two registries and the person's
// certificate.
type syncMembership struct {
	team, base, registry, identityRegistry, certificateID, grantID string
}

func membershipOf(m messaging) syncMembership {
	membership := syncMembership{
		team: m.Service.Team, base: m.Service.Base, registry: m.Service.Registry,
		identityRegistry: m.Service.IdentityRegistry,
	}
	if m.standing != nil {
		// A person's own client: their certificate of the team.
		membership.certificateID = m.standing.signed.Certificate.CertificateID
	} else if m.Client != nil && !m.renewable {
		// A grant seat: its grant. A renewable one is checked when it is
		// renewed (mailReader.renew).
		membership.grantID = m.GrantID()
	}
	return membership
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
	held, err := heldMailOf(cmd)
	if err != nil {
		return err
	}
	person, err := actingPerson(cmd)
	if err != nil {
		return err
	}
	var seat func(context.Context) (messaging, error)
	if person == nil {
		// A grant seat whose subject is a person reads as that person
		// (docs/identity.md, "A grant held by a service").
		home, homeErr := selectedMessagingHome(cmd)
		if homeErr != nil || home.State != standinghome.StateGrantSeat {
			return usage("aweb mail sync is a person's: name them with --human and --human-domain, or sign in on this machine")
		}
		seat = seatOfHome(home, selectedTeam(cmd))
	} else {
		retainSelection(person)
		// A signal ends the process in run, which answers the sends first.
		person.endsItself = true
	}
	ctx, stop := signal.NotifyContext(commandContext(cmd), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	transport := awid.NewSSETransport()
	defer transport.CloseIdleConnections()
	s := newMailSync(ctx, cancel, cmd.OutOrStdout(), transport)
	s.person, s.seat, s.team, s.operation, s.errOut = person, seat, selectedTeam(cmd), cmd.CommandPath(), cmd.ErrOrStderr()
	s.localDrafts, _ = cmd.Flags().GetBool("local-drafts")
	if s.service = held; held != nil {
		s.team = held.team
		return s.runHeld(ctx, cmd.InOrStdin(), since, keepalive)
	}
	return s.run(ctx, cmd.InOrStdin(), since, keepalive)
}

// newMailSync is a sync that prints to out, whose requests go through
// transport, and that cancel ends. Its caller sets whom it reads for.
func newMailSync(ctx context.Context, cancel context.CancelFunc, out io.Writer, transport http.RoundTripper) *mailSync {
	return &mailSync{
		lines: &eventOutput{out: out, enc: json.NewEncoder(out)}, errOut: io.Discard,
		api: &http.Client{Timeout: awid.APITimeout(), Transport: transport}, sse: &http.Client{Transport: transport},
		cancel: cancel, done: ctx.Done(),
		arrived: make(chan syncArrival, 256), asked: make(chan struct{}, 1),
		threads: map[string]awid.ConversationItem{}, seen: map[string]struct{}{},
		expected: map[string]struct{}{},
		held:     map[string]syncArrival{}, heldMore: make(chan struct{}, 1), titles: map[string]syncTitle{},
		linesDue: true,
	}
}

// seatOfHome gives the messaging client of home's grant seat, which must be a
// person's.
func seatOfHome(home standinghome.Home, team string) func(context.Context) (messaging, error) {
	return func(ctx context.Context) (messaging, error) {
		c, seat, err := grantSeat(ctx, home, team)
		if err != nil {
			return messaging{}, err
		}
		if !seatOfPerson(seat) {
			return messaging{}, usage("aweb mail sync is a person's: the grant seat %s is an agent's", filepath.ToSlash(home.Root))
		}
		return seatMessaging(c, seat, home), nil
	}
}

// retainSelection keeps the machine's selected person in p, when that is who p
// names: every act of the process opens this custody, and is refused when
// another is selected (openPersonCustody). Of a p that is not selected, run
// says what is missing.
func retainSelection(p *personSelection) {
	selected, err := personlocal.Selected()
	if err == nil && personlocal.CheckSelection(selected, strings.TrimSpace(p.ID), awconfig.NormalizeDomain(p.Domain)) == nil {
		p.retained = &selected
	}
}

func (s *mailSync) run(ctx context.Context, in io.Reader, since string, keepalive bool) error {
	m, err := s.open(ctx)
	if err != nil {
		return err
	}
	if s.seat == nil && (m.person == nil || m.person.release == nil) {
		m.Close()
		return usage("aweb mail sync needs a person who is signed in on this machine: a key that asks for its passphrase would ask at every read")
	}
	started := membershipOf(m)
	s.team, s.membership = started.team, &started
	if s.seat != nil {
		// A seat names the person by ID alone; its cursor is the seat's.
		s.scope = syncCursorScope(m.StableID(), "", s.team, started.base)
	} else {
		s.scope = syncCursorScope(s.person.ID, s.person.Domain, s.team, started.base)
	}
	s.startFrom(since)
	if !s.emit(syncReadyLine{Type: "ready", V: mailSyncVersion, Team: s.team}) {
		m.Close()
		return s.failed()
	}
	// Before anything runs beside the loop: `aweb mail serve` has no command's
	// scope, and all that this connection runs shares one.
	ctx = awid.WithSenderFailures(ctx)
	if s.localDrafts {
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
		s.answerSends(ctx, sends)
	}()
	// Each send that the process took has its line before it ends.
	defer func() {
		s.cancel()
		<-answered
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
	// The loop asks outside registries for a moment only. Whose does not answer in
	// it, their mail is held, and asked about beside the loop (askHeld).
	quick := awid.WithQuickSenders(ctx)
	first := s.catchUp(quick, m)
	m.Close()
	close(firstDone)

	// Live, after the first catch-up, done or failed: a catch-up that keeps
	// failing does not keep a mail that comes in from the program.
	streamEnded := make(chan error, 1)
	go func() {
		defer close(streamEnded)
		for {
			err := followEvents(ctx, eventsFollow{
				source: s.events(), lines: s.lines, asJSON: true, keepalive: keepalive,
				out: s.lines.out, errOut: s.errOut, name: "aweb mail sync", printed: s.eventPrinted,
				line: syncEventLine,
			})
			// A stream that ended with a grant that was replaced opens again
			// under the one that the reader has now.
			if end := grantEndOf(err); end.reason == "" || s.reader.holds(end.grantID) || !sleepUntil(ctx, mailSyncRetryInitial) {
				streamEnded <- err
				return
			}
		}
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
		after(s.catchUp(quick, m))
		// A held notice that the catch-up printed: its thread's state.
		s.heldNoticeStates(ctx, personNotices{s})
	}
	after(first)
	// The held mails are read again after mailSyncRetryInitial, and after
	// twice the last wait each time that a retry printed none, up to
	// mailSyncRetryMax.
	// A mail that was left out for want of time does not wait for the end of a
	// long wait.
	var heldDue <-chan time.Time
	var heldAt time.Time
	heldWait := mailSyncRetryInitial
	retryIn := func(wait time.Duration) {
		heldWait, heldAt, heldDue = wait, time.Now().Add(wait), time.After(wait)
	}
	// asking has the answers about the senders of the next turn, which are asked
	// for beside the loop, and nil when nobody is asked.
	type answers struct {
		ctx   context.Context
		m     messaging
		batch []syncArrival
	}
	var asking chan answers
	defer func() {
		if asking != nil {
			s.cancel()
			(<-asking).m.Close()
		}
	}()
	askHeld := func() {
		heldDue = nil
		m, err := s.open(ctx)
		if err != nil {
			s.readError(err)
			retryIn(nextHeldWait(heldWait, false))
			return
		}
		batch, answered := s.nextTurn(), make(chan answers, 1)
		asking = answered
		go func() { answered <- answers{s.askHeld(ctx, m, batch), m, batch} }()
	}
	retryHeld := func(got answers) {
		asking = nil
		got.m.Close()
		progress, err := s.readAsked(got.ctx, got.batch)
		if err != nil {
			s.readError(err)
		} else {
			s.sayWaiting()
		}
		// A held notice whose line is printed now: its thread's state.
		s.heldNoticeStates(ctx, personNotices{s})
		if s.holding() {
			retryIn(nextHeldWait(heldWait, progress))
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
			s.endForOtherPerson(err)
			s.endForGrant(err)
			if failed := s.failed(); failed != nil {
				return failed
			}
			return err
		case arrival := <-s.arrived:
			s.fetch(quick, arrival)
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
			if asking != nil {
				continue // The next wait begins when these are read.
			}
			if heldDue == nil || s.anyLeftOut() && time.Until(heldAt) > mailSyncRetryInitial {
				retryIn(mailSyncRetryInitial)
			}
		case <-heldDue:
			askHeld()
		case got := <-asking:
			retryHeld(got)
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

// open is the person's mail client for one act of the process, of the person
// and the membership that the process started with. The caller closes it.
func (s *mailSync) open(ctx context.Context) (messaging, error) {
	m, err := s.client(ctx)
	if err == nil {
		if err = s.adopt(m); err != nil {
			m.Close()
		}
	}
	if err != nil {
		s.endForOtherPerson(err)
		return messaging{}, err
	}
	if m.person != nil {
		// A selected custody shows no signature; the process says nothing of
		// its own on stderr for each act.
		m.person.told = true
	}
	return m.namingHeldPersons(s.errOut, "aweb mail sync: "), nil
}

// client is the mail client of one act: the person's own, signed through
// their custody, or the client of the grant seat that reads for them.
func (s *mailSync) client(ctx context.Context) (messaging, error) {
	if s.seat == nil {
		return personMessaging(ctx, s.person, s.team, s.operation)
	}
	return s.seat(ctx)
}

// adopt makes m, the client of an act or of a stream, one of the process: of
// the membership that it started with, on its connections, and with the one
// member standing statement that they share for its lifetime.
func (s *mailSync) adopt(m messaging) error {
	if err := s.sameMembership(m); err != nil {
		return err
	}
	s.shareConnections(m.Client.Client)
	// A grant seat carries no standing statement: its grant is its standing.
	if m.standing != nil {
		m.standing.shared = &s.standing
	}
	return nil
}

// sameMembership refuses a client of another membership than the one that the
// process started with: what the program holds is of that one, so a read from
// another service would mix two mailboxes, and a send would go to the other.
func (s *mailSync) sameMembership(m messaging) error {
	if s.membership != nil && *s.membership != membershipOf(m) {
		return refuse(otherPersonCode, "the selected membership or its service changed since this sync started; start it again")
	}
	return nil
}

// endForOtherPerson ends the process when err says that the selected person
// or the membership is not the one of its start: no later act can be either.
// It prints the error line that says so, one time, whichever act met it first.
func (s *mailSync) endForOtherPerson(err error) {
	if !isOtherPerson(err) {
		return
	}
	s.mu.Lock()
	first := s.otherPerson == nil
	if first {
		// Not a refusal of the command, which has a line of its own on
		// stdout: the program reads this error line.
		s.otherPerson = withErrorCode(otherPersonCode, errors.New(err.Error()))
	}
	s.mu.Unlock()
	if first {
		s.endLine(syncErrorLine{Type: "error", Code: syncReadFailed, Reason: otherPersonCode, Message: syncErrorText(err)})
	}
	s.cancel()
}

// endForGrant ends a sync that reads under a grant when err says that this
// grant ended: no later act can go under it. It prints the error line that says
// so (endLine), with the server's word for the end as its reason.
// The end of a grant that the reader was given another for ends nothing.
func (s *mailSync) endForGrant(err error) bool {
	end := grantEndOf(err)
	if end.reason == "" || s.seat == nil || !s.reader.holds(end.grantID) {
		return false
	}
	s.mu.Lock()
	if s.grantEnded == nil {
		s.grantEnded = withErrorCode(end.reason, errors.New(syncErrorText(err)))
	}
	s.mu.Unlock()
	s.endLine(syncErrorLine{Type: "error", Code: syncReadFailed, Reason: end.reason, Message: syncErrorText(err)})
	s.cancel()
	return true
}

// endLine prints v as the line that says the sync's end: a catch-up or a stream
// that still runs in another goroutine prints nothing after it. Only the
// answers of the sends that the sync took come after it.
func (s *mailSync) endLine(v any) {
	if err := s.lines.end(v); err != nil {
		s.mu.Lock()
		if s.outErr == nil {
			s.outErr = err
		}
		s.mu.Unlock()
	}
}

// grantEnd is how a grant ended, and which.
type grantEnd struct{ reason, grantID string }

// grantEndOf is the end of a grant that err says, with no reason when it says
// none: the client's own check, the server's refusal of a request, or the event
// with which it closed a stream.
func grantEndOf(err error) grantEnd {
	if reason := awid.GrantRefusalCode(err); reason != "" {
		var refused *awid.APIError
		errors.As(err, &refused)
		return grantEnd{reason, refused.GrantID}
	}
	var closed *awid.AgentEventStreamClosedError
	if errors.As(err, &closed) && strings.HasPrefix(closed.Event, "grant_") {
		return grantEnd{closed.Event, closed.GrantID}
	}
	var seat *seatGrantError
	var coded *codedError
	if errors.As(err, &seat) && errors.As(err, &coded) && coded.code == "grant_expired" {
		return grantEnd{coded.code, seat.grantID}
	}
	return grantEnd{}
}

// otherPersonCode is the code of an act that is refused because the selected
// person or the membership is another one than the command started with.
const otherPersonCode = "selected_person_mismatch"

// isOtherPerson says whether err is that refusal, by any of the packages that
// check a selection.
func isOtherPerson(err error) bool {
	var command *refusal
	var selection *personlocal.SelectionError
	var custody *founderauth.Error
	var ended *codedError
	return errors.As(err, &command) && command.code == otherPersonCode ||
		errors.As(err, &selection) && selection.Code == otherPersonCode ||
		errors.As(err, &custody) && custody.Code == otherPersonCode ||
		errors.As(err, &ended) && ended.code == otherPersonCode
}

func (s *mailSync) shareConnections(c *awid.Client) {
	c.SetHTTPClient(s.api)
	c.SetSSEClient(s.sse)
}

// emit prints v as one line. An output that fails ends the process: nobody
// reads it any more.
func (s *mailSync) emit(v any) bool {
	print := s.lines.line
	switch line := v.(type) {
	case syncSentLine:
		print = s.lines.answer
	case syncErrorLine:
		if line.ID != "" {
			print = s.lines.answer
		}
	}
	err := print(v)
	if err == nil {
		return true
	}
	if errors.Is(err, errOutputEnded) {
		return false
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
	if s.otherPerson != nil {
		return s.otherPerson
	}
	if s.grantEnded != nil {
		return s.grantEnded
	}
	return s.lines.failed()
}

// readError prints the error line of a read that failed. A read that the end
// of the process cut is no failure.
func (s *mailSync) readError(err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	if isOtherPerson(err) {
		s.endForOtherPerson(err)
		return
	}
	if s.endForGrant(err) {
		return
	}
	if s.seat != nil && grantEndOf(err).reason != "" {
		// An act of a grant that was replaced, which the next one makes good.
		s.ask()
		return
	}
	s.emit(syncErrorLine{Type: "error", Code: syncReadFailed, Reason: syncErrorReason(err), Message: syncErrorText(err)})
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
	events := &personEvents{
		person: s.person, team: s.team, operation: s.operation, startedBy: os.Getppid(),
		opened: true, adopt: s.adopt, noCursor: true,
	}
	if s.seat != nil {
		events.client = s.client
	}
	return &syncEvents{sync: s, personEvents: events}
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
		if want.conversationID == "" {
			// A legacy mail in no conversation has no thread to be a row of.
			return nil
		}
		mail = rowOfThread(mail, want.conversationID)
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
// line then. When a replay is due, its line comes first; a replay whose read
// fails goes on in the next catch-up, with no second line, also when another
// one is due by then.
func (s *mailSync) catchUp(ctx context.Context, r syncReader) error {
	s.lastCatchUp = time.Now()
	replay, lines := s.takeDue()
	if replay && !s.replaying {
		s.replaying = true
		if !s.emit(syncReplayLine{Type: "replay"}) {
			return s.failed()
		}
	}
	err := s.readThreads(ctx, r, lines)
	if err != nil {
		s.readError(err)
		return err
	}
	s.caughtUp, s.replaying = true, false
	if !s.synced() {
		return s.failed()
	}
	return nil
}

// dueReplay has the next catch-up begin with a replay line, and look for quiet
// lines: a catch-up never takes one without the other. The line comes with the
// catch-up, so that the next synced line, which ends the replay for the
// program, is the one of that catch-up.
func (s *mailSync) dueReplay() {
	s.mu.Lock()
	s.replayDue, s.linesDue = true, true
	s.mu.Unlock()
}

// askReplay asks for a catch-up that is a replay.
func (s *mailSync) askReplay() {
	s.dueReplay()
	s.ask()
}

// takeDue is what the catch-up that begins now has to do beside its reads:
// print a replay line, and look for quiet lines (readThreads).
func (s *mailSync) takeDue() (replay, lines bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	replay, lines = s.replayDue, s.linesDue || s.linesAlways
	s.replayDue, s.linesDue = false, false
	return replay, lines
}

// Why a mail waits: something about its sender could not be read, which is
// tried again; or this client's own saved keys of the sender leave it open.
const (
	waitsUnread    = "evidence_unread"
	waitsUnsettled = "saved_key_unsettled"
)

// waitingSender is who a mail that is held claims to be from, and why it waits.
func waitingSender(mail awid.InboxMessage) syncWaitingSender {
	waits := syncWaitingSender{ClaimedFrom: firstNonEmpty(mail.FromAddress, mail.FromAlias, mail.FromStableID, mail.FromDID), Reason: waitsUnread}
	if mail.SenderUnsettled() {
		waits.Reason = waitsUnsettled
	}
	return waits
}

// sayWaiting says which senders' mails the process holds, in a line and on
// stderr: before the synced line of a catch-up, and when a retry still holds
// one. It says it again only for a sender that it has not named.
func (s *mailSync) sayWaiting() bool {
	s.mu.Lock()
	senders := map[syncWaitingSender]bool{}
	news := false
	for _, held := range s.held {
		senders[held.waits] = true
		news = news || !s.saidWaiting[held.waits]
	}
	line := syncWaitingLine{Type: "waiting", Count: len(s.held), Senders: slices.SortedFunc(maps.Keys(senders), func(a, b syncWaitingSender) int {
		return cmp.Or(strings.Compare(a.ClaimedFrom, b.ClaimedFrom), strings.Compare(a.Reason, b.Reason))
	})}
	if news {
		s.saidWaiting = senders
	}
	s.mu.Unlock()
	if !news {
		return true
	}
	line.Senders = line.Senders[:min(len(line.Senders), mailSyncWaitingNamed)]
	said := make([]string, 0, len(line.Senders))
	for _, sender := range line.Senders {
		name := []rune(sender.ClaimedFrom)
		if len(name) > mailSyncWaitingName {
			name = append(name[:mailSyncWaitingName:mailSyncWaitingName], '…')
		}
		said = append(said, termtext.Line(string(name))+" ("+sender.Reason+")")
	}
	fmt.Fprintf(s.errOut, "aweb mail sync: %d mails wait, since their sender cannot be confirmed now; they claim to be from: %s\n", line.Count, strings.Join(said, ", "))
	return s.emit(line)
}

// synced prints a synced line (syncedCursor), after the one of the mails that
// it does not pass.
func (s *mailSync) synced() bool {
	if !s.sayWaiting() {
		return false
	}
	s.cursor = s.syncedCursor()
	if !s.stateLine() {
		return false
	}
	if !s.emit(syncSyncedLine{Type: "synced", Cursor: s.cursor}) {
		return false
	}
	s.reader.goLive()
	return true
}

// stateLine prints what the reader remembers of senders when it learned
// something since the last such line (mailReader.state).
func (s *mailSync) stateLine() bool {
	// Taken and printed as one: the last such line is the newest state, and
	// whoever finds no news knows that what it learned is printed.
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	state, news, err := s.reader.state()
	if err != nil {
		s.readError(err)
		return true
	}
	return !news || s.emit(syncStateLine{Type: "state", State: state})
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
//
// Mail comes in while the catch-up reads, and it loses none:
//   - a thread of a later page that gets a mail moves to the top of the list,
//     above the page to come. So after a list of several pages the top is read
//     again, down to where it was, for the threads that no page gave, until
//     none can have moved;
//   - a thread that was read already can get a mail that is older than one in
//     a thread that is read later. So the next cursor is the newest activity
//     of the first page, and what came after it is read by the next catch-up.
func (s *mailSync) readThreads(ctx context.Context, r syncReader, lines bool) (err error) {
	defer func() {
		if err != nil && lines {
			s.dueLines()
		}
	}()
	// The cursor of a catch-up is the newest one that this process printed,
	// or else the program's.
	list := syncListRead{lines: lines, listed: map[string]bool{}}
	if !s.newest.IsZero() {
		list.floor = s.newest.Add(-mailSyncOverlap)
	}
	first, err := s.readList(ctx, r, list)
	if err != nil {
		return err
	}
	for last := first; last.pages > 1; {
		list.lines, list.end = false, last.top.Add(-mailSyncOverlap)
		again, err := s.readList(ctx, r, list)
		if err != nil {
			return err
		}
		if again.threads == 0 && again.top.Equal(last.top) {
			break
		}
		last = again
	}
	if first.top.After(s.newest) {
		s.newest = first.top
	}
	s.beforeLines = false
	return nil
}

// syncListRead is one read of the list of threads in a catch-up.
type syncListRead struct {
	// floor is the time that the program holds everything up to, zero for
	// nothing: only newer mails are read.
	floor time.Time
	// lines has the list read to its end for quiet lines.
	lines bool
	// listed are the threads whose row the catch-up has had. The mail that
	// one gets after it is the next catch-up's.
	listed map[string]bool
	// end, when set, is where the list read again ends: at the first row that
	// is older.
	end time.Time
}

// syncListEnd is what a read of the list came to.
type syncListEnd struct {
	// top is the time of the newest activity or quiet line on the first page:
	// every mail that is not older than it was stored then, or comes later.
	top time.Time
	// pages and threads are how many pages it read, and how many threads that
	// the catch-up had not had.
	pages, threads int
}

// readList reads the list from its top, and prints what list asks for.
func (s *mailSync) readList(ctx context.Context, r syncReader, list syncListRead) (syncListEnd, error) {
	var done syncListEnd
	floor, cursor, older := list.floor, "", false
	for {
		// past says that an earlier page came to a row older than the floor:
		// this page is read only for its lines.
		past := older
		page, err := r.ListConversationsWithParams(ctx, awid.ConversationListParams{Limit: mailSyncListPage, Cursor: cursor, ConversationType: "mail"})
		if err != nil {
			return done, err
		}
		done.pages++
		for _, thread := range page.Conversations {
			activity := syncTime(thread.LastMessageAt)
			if !list.end.IsZero() && !activity.IsZero() && activity.Before(list.end) {
				return done, nil
			}
			if done.pages == 1 {
				for _, at := range []time.Time{activity, syncTime(thread.NewestLineAt)} {
					if at.After(done.top) {
						done.top = at
					}
				}
			}
			conversationID := strings.TrimSpace(thread.ConversationID)
			if conversationID == "" || list.listed[conversationID] {
				// A legacy mail in no conversation is no thread.
				continue
			}
			list.listed[conversationID] = true
			done.threads++
			// A client that did not know quiet lines printed none of this
			// thread, whatever its cursor says: the thread is read whole.
			from := floor
			if s.beforeLines && thread.NewestLineAt != "" {
				from = time.Time{}
			}
			if !floor.IsZero() && !activity.IsZero() && activity.Before(floor) {
				older = true
				if !from.IsZero() && (!list.lines || !lineNews(thread, floor)) {
					// Its mails are not read: its title is the one that the
					// process checked, or none.
					if !past && !s.threadLine(thread) {
						return done, s.failed()
					}
					continue
				}
			}
			if err := s.readThread(ctx, r, thread, from); err != nil {
				return done, err
			}
		}
		cursor = strings.TrimSpace(page.NextCursor)
		if cursor == "" || older && !(list.lines && page.QuietLinesExcluded) {
			return done, nil
		}
	}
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
// of them, or with a floor those that are not older than it. The title of the
// thread line is checked against the mails that it read first (checkTitle).
func (s *mailSync) readThread(ctx context.Context, r syncReader, thread awid.ConversationItem, floor time.Time) error {
	conversationID := strings.TrimSpace(thread.ConversationID)
	show := func(mail awid.InboxMessage) bool { return s.deliver(rowOfThread(mail, conversationID)) }
	lined, hasMore := false, false
	line := func(read []awid.InboxMessage) bool {
		if lined {
			return true
		}
		lined = true
		s.checkTitle(ctx, r, thread, read)
		return s.emit(syncThreadLine{Type: "thread", Thread: s.lineRow(thread), HasMore: hasMore})
	}
	// window is how many of the thread's newest mails to print, zero for no
	// such limit: a first catch-up that is asked for a few of each thread.
	window := 0
	if s.recent != nil && !s.caughtUp && floor.IsZero() {
		if window = *s.recent; window == 0 {
			hasMore = strings.TrimSpace(thread.FirstMessageID) != ""
			if !line(nil) {
				return s.failed()
			}
			return nil
		}
	}
	params := awid.MailConversationParams{ConversationID: conversationID, Limit: mailSyncThreadPage, Order: "asc", KeepUndecryptable: true}
	if !floor.IsZero() {
		params.Limit, params.Order = mailSyncNewPage, "desc"
	} else if window > 0 {
		params.Limit, params.Order = window, "desc"
	}
	whole := floor.IsZero() && window == 0
	// newer are the mails to print, of a read with a floor; read, every mail
	// that such a read gave, for the title. A whole read gives the first page
	// for the title, and keeps no mail.
	var newer, read []awid.InboxMessage
	for {
		page, err := r.MailConversationWithParams(ctx, params)
		if err != nil {
			return err
		}
		if !whole {
			read = append(read, page.Messages...)
		}
		if whole && !line(page.Messages) {
			// Oldest first: the first page holds the first mail.
			return s.failed()
		}
		reached := false
		for _, mail := range page.Messages {
			if whole {
				if !show(mail) {
					return s.failed()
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
		if window > 0 && len(newer) == window && page.HasMore {
			reached, hasMore = true, true
		}
		if reached || !page.HasMore || params.Cursor == "" {
			break
		}
	}
	if !line(read) {
		return s.failed()
	}
	for i := len(newer) - 1; i >= 0; i-- {
		if !show(newer[i]) {
			return s.failed()
		}
	}
	return nil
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
			learn(rowOfThread(mail, conversationID))
			return
		}
	}
	if resp, err := r.Message(ctx, first); err == nil && resp != nil && len(resp.Messages) == 1 {
		learn(resp.Messages[0])
	}
}

// syncEventKeys are the keys of the raw event that an actionable_mail line of
// the sync keeps: none of them is the mail's content, or says who sent it but
// from_alias.
var syncEventKeys = map[string]bool{
	"type": true, "message_id": true, "conversation_id": true, "from_alias": true, "priority": true,
	"content_mode": true, "message_version": true, "encrypted": true, "unread_count": true,
	"wake_mode": true, "channel": true, "created_at": true,
}

// syncEventLine is the line of an event of the sync's stream. An
// actionable_mail line leaves out the subject and the sender's address and
// identity, which the service says and nobody checked, and keeps of the raw
// event only syncEventKeys: the mail's own line, checked, follows. Its
// from_alias stays, unchecked, as a hint of who wakes, which a program never
// draws.
func syncEventLine(ev *awid.AgentEvent) *awid.AgentEvent {
	if ev.Type != awid.AgentEventActionableMail {
		return ev
	}
	line := *ev
	line.Subject, line.FromAddress, line.FromDID, line.FromStableID, line.Raw = "", "", "", "", nil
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

// rowOfThread is mail as a row of the thread conversationID, which the service
// gave it in. The client checked the mail against the thread that its row
// names, or against none when the row names none
// (awid.SignedPayloadConversationStatus). So a row that names another thread
// is not verified in this one, and one that names none is signed for none: the
// two codes of syncWithheldCode for such a mail.
func rowOfThread(mail awid.InboxMessage, conversationID string) awid.InboxMessage {
	switch row := strings.TrimSpace(mail.ConversationID); {
	case row == conversationID:
	case row != "":
		mail.VerificationStatus = awid.Failed
	case mail.VerificationStatus == awid.Verified || mail.VerificationStatus == awid.VerifiedCustodial:
		mail.VerificationStatus = awid.VerifiedLegacy
	}
	mail.ConversationID = conversationID
	return mail
}

// syncWithheldCode says how a mail that was read is printed. code is empty
// for a mail that the client verified, which has its mail line; else it is
// the code of the mail's withheld line: the decryption error of a mail that
// this client cannot decrypt (awid.DecryptionError's code), or the
// verification status of a mail that is not verified. stale is a mail whose evidence could not be
// read for now (InboxMessage.AwaitsEvidence): it has no line yet, and is read
// again.
func syncWithheldCode(mail awid.InboxMessage) (code string, stale bool) {
	switch {
	case mail.DecryptError != "":
		return mail.DecryptError, false
	case mail.VerificationStatus == awid.Verified || mail.VerificationStatus == awid.VerifiedCustodial:
		return "", false
	case mail.AwaitsEvidence():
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
	// Before the mail that the reader learned it from; in a catch-up, before
	// the synced line that covers them (synced).
	if s.reader.live() && !s.stateLine() {
		return false
	}
	s.remember(mail)
	if code != "" {
		line := syncWithheldLine{Type: "withheld", MessageID: mail.MessageID, ConversationID: mail.ConversationID, CreatedAt: mail.CreatedAt, Code: code}
		if mail.RegistryForked() {
			line.Reason = registryFork
		}
		return s.emit(line)
	}
	line := syncMailLine{Type: "mail", ThreadAct: checkedAct(mail)}
	switch signed, source := typedThreadLine(mail); source {
	case lineTyped:
		line.ThreadLine = new(&signed.ThreadLine)
	case lineNone:
		line.ThreadLine = new(*awid.ThreadLine)
	}
	// The line leaves out what repeats the mail for a verifier: the signed
	// payload, the signature and the encrypted envelope.
	mail.SignedPayload, mail.Signature, mail.Encrypted = "", "", nil
	line.Mail = mail
	return s.emit(line)
}

// remember remembers that the process printed the line of mail, and holds it
// no more.
func (s *mailSync) remember(mail awid.InboxMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.saidLookups, s.held[mail.MessageID].lookup) // It answered, so a new failure is news.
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

// saysLookup reports whether stderr is to name failed: a domain is named once,
// however many lookups of it fail and in whatever words, until a mail that waited
// for it has its line or is gone, or its record is there and cannot be used. The
// caller holds mu.
func (s *mailSync) saysLookup(failed *awid.DomainLookupError) bool {
	if failed == nil {
		return false
	}
	if unusable, said := s.saidLookups[failed.Domain]; said && unusable == failed.Unusable {
		return false
	}
	if s.saidLookups == nil {
		s.saidLookups = map[string]bool{}
	}
	s.saidLookups[failed.Domain] = failed.Unusable
	return true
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
	keyless := !s.saidKeyless && senderKeyNotSent(mail)
	s.saidKeyless = s.saidKeyless || keyless
	// A look at which no lookup failed leaves the domain that the mail waited for:
	// it stays named until the mail has its line.
	lookup, waitsFor := mail.WaitsFor(), s.held[mail.MessageID].lookup
	if lookup != nil {
		waitsFor = lookup.Domain
	}
	saysLookup := s.saysLookup(lookup)
	full := !already && len(s.held) >= mailSyncSeenLimit
	if !full {
		held := s.held[mail.MessageID]
		s.held[mail.MessageID] = syncArrival{messageID: mail.MessageID, conversationID: mail.ConversationID, createdAt: mail.CreatedAt, tried: held.tried,
			sender: awid.MailSender(mail), leftOut: mail.LeftOut(), waits: waitingSender(mail), lookup: waitsFor}
	}
	s.mu.Unlock()
	if keyless {
		fmt.Fprintln(s.errOut, "aweb mail sync: this server does not say whose key signed a mail, so mail of senders with no permanent ID waits; upgrade the server")
	}
	if saysLookup {
		fmt.Fprintf(s.errOut, "aweb mail sync: mail of senders at %s waits: %s\n", termtext.Line(lookup.Domain), termtext.Line(lookup.Error()))
	}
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

// senderKeyNotSent says whether mail waits because the service holds its sender
// as an active member and does not send the member's key.
func senderKeyNotSent(mail awid.InboxMessage) bool {
	member := mail.SenderMembership
	return member != nil && member.State == "active" && member.MemberDIDAW == "" && member.MemberDIDKey == ""
}

// holding says whether a mail is held.
func (s *mailSync) holding() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.held) > 0
}

// heldTurn is the held mails that the next retry reads, at most
// mailSyncHeldBatch: first those that were left out for want of time, then the
// ones that the fewest retries read, and of these the oldest. Each sender has one
// before any has two, so that whoever writes much keeps nobody back.
func heldTurn(held []syncArrival) []syncArrival {
	slices.SortFunc(held, func(a, b syncArrival) int {
		if a.leftOut != b.leftOut {
			if a.leftOut {
				return -1
			}
			return 1
		}
		return cmp.Or(a.tried-b.tried, syncTime(a.createdAt).Compare(syncTime(b.createdAt)), strings.Compare(a.messageID, b.messageID))
	})
	var first, more []syncArrival
	seen := map[string]bool{}
	for _, one := range held {
		if who := cmp.Or(one.sender.StableID, one.sender.DID, one.messageID); !seen[who] {
			seen[who] = true
			first = append(first, one)
		} else {
			more = append(more, one)
		}
	}
	turn := append(first, more...)
	return turn[:min(len(turn), mailSyncHeldBatch)]
}

// anyLeftOut says whether a held mail was left out for want of time.
func (s *mailSync) anyLeftOut() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, held := range s.held {
		if held.leftOut {
			return true
		}
	}
	return false
}

// retryHeld reads held mails again (heldTurn), and prints the
// line of each whose evidence it reads now (printMail). A read that fails ends the
// retry, because the service may not answer at all; the next one starts with
// the others, so no mail that keeps failing, or waiting, keeps them back. A
// mail that the service no longer gives is held no more, with a word on stderr.
// progress says whether a mail left the held ones. When one did, and a
// catch-up has run, it prints a synced line whose cursor has moved, but not
// in a replay, which ends with its own.
func (s *mailSync) retryHeld(ctx context.Context, r syncReader) (progress bool, err error) {
	batch := s.nextTurn()
	return s.readHeld(s.askHeld(ctx, r, batch), r, batch)
}

// nextTurn is the held mails that the next retry reads.
func (s *mailSync) nextTurn() []syncArrival {
	s.mu.Lock()
	batch := make([]syncArrival, 0, len(s.held))
	for _, held := range s.held {
		batch = append(batch, held)
	}
	s.mu.Unlock()
	return heldTurn(batch)
}

// askHeld asks about the senders of batch, all at once and with the full time. It
// prints nothing, so it runs beside the loop.
func (s *mailSync) askHeld(ctx context.Context, r syncReader, batch []syncArrival) context.Context {
	if asker, ok := r.(senderAsker); ok {
		senders := make([]awid.ReceivedSender, 0, len(batch))
		for _, held := range batch {
			senders = append(senders, held.sender)
		}
		return asker.AskSenders(ctx, senders)
	}
	return ctx
}

// readAsked is readHeld by a client that is opened now: what the loop learnt while
// batch's senders were asked about is in it. The answers are in ctx.
func (s *mailSync) readAsked(ctx context.Context, batch []syncArrival) (progress bool, err error) {
	m, err := s.open(ctx)
	if err != nil {
		return false, err
	}
	defer m.Close()
	return s.readHeld(ctx, m, batch)
}

// readHeld is retryHeld when batch's senders were asked about.
func (s *mailSync) readHeld(ctx context.Context, r syncReader, batch []syncArrival) (progress bool, err error) {
	for _, held := range batch {
		if !s.triesHeld(held.messageID) {
			// Another act printed it meanwhile.
			continue
		}
		err = s.printMail(ctx, r, held)
		if errors.Is(err, errSyncMailGone) {
			s.mu.Lock()
			delete(s.saidLookups, s.held[held.messageID].lookup) // Its wait ended, so a new failure is news.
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
	if progress && s.caughtUp && !s.replaying && s.syncedCursor() != s.cursor && !s.synced() {
		return progress, s.failed()
	}
	return progress, err
}

// triesHeld counts one more read of a held mail, and is false for one that is
// held no more.
func (s *mailSync) triesHeld(messageID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, still := s.held[messageID]
	if still {
		held.tried++
		held.leftOut = false // It has its turn now; hold says it again when it is left out anew.
		s.held[messageID] = held
	}
	return still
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
	if s.reader.takes(line) {
		if err := s.reader.renew(line); err != nil {
			s.emit(syncErrorLine{Type: "error", Code: codeBadSeat, Message: syncErrorText(err)})
		}
		return
	}
	var op syncOp
	bad := func(format string, args ...any) {
		id := op.ID
		if len(id) > mailSyncMaxID {
			id = ""
		}
		s.emit(syncErrorLine{Type: "error", ID: id, Code: syncBadLine, Message: fmt.Sprintf(format, args...)})
	}
	// A field that this client does not know may be a misspelled one, for
	// example the message_id that a second try of a send goes by.
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&op); err != nil || decoder.Decode(new(any)) != io.EOF || !uniqueExportMembers(line) {
		bad("a line in is not one JSON object with the fields of an op, each at most one time")
		return
	}
	switch op.Op {
	case "sync":
		if op != (syncOp{Op: "sync"}) {
			bad("a sync op has no other field")
			return
		}
		s.ask()
	case "send":
		newThread := strings.TrimSpace(op.To) != ""
		switch {
		case strings.TrimSpace(op.ID) == "" || len(op.ID) > mailSyncMaxID:
			bad("a send needs an id of at most %d bytes", mailSyncMaxID)
		case op.Body == "":
			bad("a send needs a body")
		case newThread == (strings.TrimSpace(op.ConversationID) != ""):
			bad("a send names a recipient with to, or a thread with conversation_id, and not both")
		case !newThread && !conversationUUID.MatchString(strings.TrimSpace(op.ConversationID)):
			bad("a send's conversation_id is a lowercase UUID, as aweb prints one")
		case newThread && strings.TrimSpace(op.Subject) == "":
			bad("a new thread needs a subject")
		case !newThread && op.Subject != "":
			bad("a thread's title is fixed: a send with conversation_id has no subject")
		case op.MessageID != "" && !conversationUUID.MatchString(op.MessageID):
			bad("a send's message_id is a lowercase UUID, as aweb prints one")
		case op.TeamID != "" && op.TeamID != s.team:
			bad("a send's team_id is the team of this process, %s", s.team)
		default:
			select {
			case sends <- op:
			case <-ctx.Done():
				s.send(ctx, op)
			}
		}
	default:
		bad("the op %q is not one of this process", awid.SanitizeErrorText(op.Op))
	}
}

// answerSends sends the mails that readLines took, one after the other, until
// stdin has closed or the process ends. At the end it answers those that wait.
func (s *mailSync) answerSends(ctx context.Context, sends <-chan syncOp) {
	for {
		select {
		case op, more := <-sends:
			if !more {
				return
			}
			s.send(ctx, op)
		case <-ctx.Done():
			if len(sends) == 0 {
				return
			}
		}
	}
}

// errSyncEnded is a send that the end of the process came before.
var errSyncEnded = errors.New("the sync ended before it sent the mail; nothing was sent")

// outlive is ctx for an act that ctx's end does not cut at once: it goes on for
// wait longer.
func outlive(ctx context.Context, wait time.Duration) (context.Context, context.CancelFunc) {
	longer, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(wait, cancel) })
	return longer, func() {
		stop()
		cancel()
	}
}

// send sends one mail and prints its sent line, or its error line. Then it
// prints the line of the mail as the service holds it, after the line of its
// thread when the thread is new. When the process ends, a mail that did not go
// to the service yet is not sent, and one that did has mailSyncSendWait for
// its answer.
func (s *mailSync) send(ctx context.Context, op syncOp) {
	failed := func(code string, err error) {
		if code == syncNotSent && errors.Is(err, context.Canceled) {
			err = errSyncEnded
		}
		s.emit(syncErrorLine{Type: "error", ID: op.ID, Code: code, Reason: syncErrorReason(err), Message: syncErrorText(err)})
	}
	if s.service != nil {
		failed(syncNotSent, errNeedsBrowser)
		return
	}
	if err := ctx.Err(); err != nil {
		failed(syncNotSent, err)
		return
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
		if err = s.continueThread(ctx, m, req); err == nil && op.TeamID != "" {
			err = threadInTeam(ctx, m, req.ConversationID, op.TeamID)
		}
	} else {
		if err = startNewThread(req); err == nil {
			// A stable ID takes the strict path of `mail send --to-did`.
			byStableTeamID := kind == "did" && strings.HasPrefix(value, "did:aw:")
			kind, value, err = nameMailRecipient(ctx, m, req, kind, value, true, byStableTeamID)
		}
	}
	if err == nil && req.EncryptE2EE {
		if err = m.prepareToContinue(ctx, req.E2EEInherited); errors.Is(err, errPersonNeedsKey) {
			err = errSyncNeedsKey
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		failed(syncNotSent, err)
		return
	}
	sending, stop := outlive(ctx, mailSyncSendWait)
	defer stop()
	var resp *awid.SendMessageResponse
	if kind == "alias" {
		resp, err = m.SendMessage(sending, req)
	} else {
		resp, err = m.SendMessageByIdentity(sending, req)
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

// errSyncNeedsKey is a send into an encrypted thread from a person who has no
// published encryption key.
var errSyncNeedsKey = refuse(encryptedNeedsKeyCode, "this conversation is end-to-end encrypted, and you have no published encryption key; no mail was sent")

// errSyncNotTold is a send into a thread whose encryption the service does
// not say: it is sent neither way.
var errSyncNotTold = errors.New("whether the conversation is encrypted could not be verified; no mail was sent")

// syncErrorReason is the reason of the error line of err, empty for one that
// only the message says.
func syncErrorReason(err error) string {
	switch {
	case errors.Is(err, errSyncNeedsKey):
		return encryptedNeedsKeyCode
	case isOtherPerson(err):
		return otherPersonCode
	case errors.Is(err, errReadingSeat):
		return codeSendNeedsOwnClient
	case errors.Is(err, errNeedsBrowser):
		return codeNeedsBrowser
	case errors.Is(err, errThreadInOtherTeam):
		return codeThreadInOtherTeam
	}
	return awid.DescribeError(err).Reason
}

// codeThreadInOtherTeam is why a send that names its team is not sent into a
// thread of another one.
const codeThreadInOtherTeam = "thread_in_other_team"

var errThreadInOtherTeam = refuse(codeThreadInOtherTeam, "this thread is in another of your teams; no mail was sent")

// threadInTeam refuses a mail in team into a thread that the service says is
// in another team. A thread of no team of the person's, or whose team the
// service does not say, takes it.
func threadInTeam(ctx context.Context, m messaging, conversationID, team string) error {
	thread, err := m.GetConversation(ctx, conversationID, false)
	if err != nil {
		return err
	}
	if in := thread.TeamID.Named(); in != "" && in != team {
		return errThreadInOtherTeam
	}
	return nil
}

// continueThread makes req, a mail into an existing thread, encrypted as the
// thread is, which the service says, and names whom a plaintext one goes to. A
// thread whose encryption the service does not say is refused. A thread that the
// process has listed says who it is with, and any other is asked for it beside
// the question of its encryption, as a plaintext thread, which most are: the
// send asks again for an encrypted one, whose reader it names in another way.
func (s *mailSync) continueThread(ctx context.Context, c syncThreadReader, req *awid.SendMessageRequest) error {
	var reading awid.ConversationEncryptionReading
	read := make(chan error, 1)
	conversationID := req.ConversationID
	go func() {
		var err error
		reading, err = c.MailConversationEncryption(ctx, conversationID)
		read <- err
	}()
	plain, addressed := *req, false
	var addressErr error
	if thread, listed := s.thread(conversationID); listed {
		addressed, addressErr = c.AddressMailConversationFrom(&plain, thread)
	}
	if addressErr == nil && !addressed {
		addressErr = c.AddressMailConversation(ctx, &plain)
	}
	if err := <-read; err != nil {
		return err
	}
	switch reading.State {
	case awid.ConversationPlaintext:
		if addressErr == nil {
			*req = plain
		}
		return addressErr
	case awid.ConversationEncrypted:
		req.EncryptE2EE, req.E2EEInherited = true, true
		return nil
	}
	if reading.Unanswered != nil {
		return fmt.Errorf("%w: %w", errSyncNotTold, reading.Unanswered)
	}
	return errSyncNotTold
}

// syncSendFailure is the code of a send that the client gave to the service
// and that failed. Only a refusal of the service says that nothing was sent: a
// failure of the service, or of what stands before it, can come after the mail
// is stored.
func syncSendFailure(err error) string {
	// Whom the mail goes to, and the member's standing, are read before it
	// goes.
	var unresolved *awid.RecipientResolutionError
	var standing *awid.MemberStandingError
	var registry *awid.RegistryError
	if errors.As(err, &unresolved) || errors.As(err, &standing) || errors.As(err, &registry) || errors.Is(err, errReadingSeat) {
		return syncNotSent
	}
	if awid.RecipientRegistryUnavailable(err) {
		return syncNotSent
	}
	if status, answered := awid.HTTPStatusCode(err); answered && status >= http.StatusBadRequest && status < http.StatusInternalServerError {
		return syncRefused
	}
	return syncUnknownOutcome
}

// A cursor is "s4.", the scope, ".", and a time: the microseconds since 1970
// of the newest activity that a catch-up printed, in base 36. The scope is 16
// hexadecimal digits of the SHA-256 of the person's ID, their domain, the team
// and its service, so a cursor is used only for the copy that it was made for.
//
// Two older forms are taken too, whose scope does not name the service: "s3.",
// and "s1." of a client that did not know quiet thread lines: everything up to
// its time is in the copy but such lines (cursorBeforeLines). "s2." is a
// position in the change stream, of another sync, and is not taken.
const (
	syncCursorForm            = "s4"
	syncCursorFormNoService   = "s3"
	syncCursorFormBeforeLines = "s1"
)

// startFrom starts the process from the program's cursor since. With none, or
// with one that it does not take, it starts from nothing. That is a replay, and
// so is a start with the cursor of nothing (syncedCursor), and one with a
// cursor of before quiet lines, which reads the threads that have one whole.
func (s *mailSync) startFrom(since string) {
	since = strings.TrimSpace(since)
	taken := s.takeCursor(since)
	if s.newest.IsZero() || s.beforeLines {
		s.dueReplay()
	}
	if !taken && since != "" {
		fmt.Fprintln(s.errOut, "aweb mail sync: --since is not a cursor of this person, team and service; catching up on everything")
	}
}

// takeCursor starts the process from the program's cursor since. It returns
// false for one that is not of this person, team and service, and starts from
// nothing.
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

// syncScope is what a cursor is for, as its form names it: older is without
// the service.
type syncScope struct{ current, older string }

func syncCursorScope(personID, personDomain, team, service string) syncScope {
	names := []string{strings.TrimSpace(personID), strings.TrimSpace(personDomain), strings.TrimSpace(team), strings.TrimSpace(service)}
	hash := func(names []string) string {
		sum := sha256.Sum256([]byte(strings.Join(names, "\x00")))
		return hex.EncodeToString(sum[:8])
	}
	return syncScope{current: hash(names), older: hash(names[:3])}
}

// of is the scope that a cursor of this form names, empty for a form that is
// not taken.
func (s syncScope) of(form string) string {
	switch form {
	case syncCursorForm:
		return s.current
	case syncCursorFormNoService, syncCursorFormBeforeLines:
		return s.older
	}
	return ""
}

func syncCursor(scope syncScope, newest time.Time) string {
	micros := int64(0)
	if !newest.IsZero() {
		micros = newest.UnixMicro()
	}
	return syncCursorForm + "." + scope.current + "." + strconv.FormatInt(micros, 36)
}

// parseSyncCursor is the time of cursor, for scope. A cursor of another
// scope, or one that this process did not make, is no cursor: ok is false,
// and the catch-up is of everything.
func parseSyncCursor(cursor string, scope syncScope) (at time.Time, ok bool) {
	if len(cursor) > mailSyncMaxCursor {
		return time.Time{}, false
	}
	parts := strings.Split(cursor, ".")
	if len(parts) != 3 || parts[1] == "" || parts[1] != scope.of(parts[0]) {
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
