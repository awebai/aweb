package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/spf13/cobra"
)

const (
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
	// Status is the HTTP status of a changes_refused line; Reason, the event
	// with which the service closed the stream when it has no status.
	Status int    `json:"status,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Notice says that a withheld line's row has the act and the words of a
	// resolve or reopen notice, and that its check found no contradiction
	// (mailSyncWithheldNotice): no message, so a program draws no row for it.
	Notice bool `json:"notice,omitempty"`
	// Older says, on a thread_read line, that a read of the newest mail left
	// older mail of the thread unread.
	Older *bool `json:"older,omitempty"`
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
	// Newest is a read's number of newest mails, 1 to mailSyncReadMost.
	Newest mailSyncNewest `json:"newest,omitzero"`
}

// mailSyncNewest is the newest field of an op line, and whether the line has
// it at all: a null is there too, and is no number.
type mailSyncNewest struct {
	Set bool
	N   int
}

func (n mailSyncNewest) MarshalJSON() ([]byte, error) {
	return json.Marshal(n.N)
}

func (n *mailSyncNewest) UnmarshalJSON(data []byte) error {
	n.Set = true
	if string(data) == "null" {
		return nil
	}
	return json.Unmarshal(data, &n.N)
}

// valid says whether the field is absent, or a number of newest mails (a
// null leaves N at 0).
func (n mailSyncNewest) valid() bool {
	return !n.Set || (n.N >= 1 && n.N <= mailSyncReadMost)
}

// mailSyncReadMost is the most mails that a read of the newest gives: the
// service's page of a thread's mail.
const mailSyncReadMost = 500

func newMailSyncCmd() *cobra.Command {
	var human, humanDomain, since string
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Stream a selected person's verified mail to a program",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMailSync(cmd, since)
		},
	}
	addPersonFlags(cmd, &human, &humanDomain, "Sync")
	cmd.Flags().StringVar(&since, "since", "", "Resume from an earlier synced cursor for this person, team and service")
	cmd.Flags().Bool("keepalive", false, "Print {\"type\":\"keepalive\"} when the server is heard and no line was printed for "+eventsKeepaliveEvery.String())
	return cmd
}

type mailSync struct {
	person     *personSelection
	selected   *humanParent
	membership personMembership
	operation  string
	// Serialize custody access between the watch signer and one stdin send.
	custody sync.Mutex
	output  sync.Mutex
	encoder *json.Encoder
	outErr  error
	// ended is set when the process wrote its last line: nothing after it
	// prints, so a program's last line is the process's last word.
	ended bool
	// errOut is stderr, for what a program need not read: a thread's state
	// after a resolve or reopen that could not be read (noticeState).
	errOut io.Writer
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
	// stateOwed are the threads of a resolve or reopen whose state line the
	// process could not print (noticeState): the next catch-up reads them.
	stateOwed map[string]time.Time
	// held is the newest cursor that the process did not print while a state
	// was owed: a program that resumes from an earlier cursor gets the notice
	// again, and its state with it. The catch-up that reads the last owed
	// state prints it.
	held string
	// replaying is set from the replay line to the watch's next synced
	// line (replay). Listing guards it.
	replaying bool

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
}

func runMailSync(cmd *cobra.Command, since string) error {
	if asJSON, _ := cmd.Flags().GetBool("json"); !asJSON {
		return usage("aweb mail sync prints JSON lines for a program: add --json")
	}
	person, err := actingPerson(cmd)
	if err != nil {
		return err
	}
	if person == nil {
		return usage("mail sync needs a selected person; use --human and --human-domain for the person signed in here")
	}
	retained, err := personlocal.Selected()
	if err != nil {
		return refuse("selected_person_mismatch", "select the signed-in person before starting mail sync")
	}
	domain := awconfig.NormalizeDomain(person.Domain)
	if err := personlocal.CheckSelection(retained, strings.TrimSpace(person.ID), domain); err != nil {
		return err
	}
	person.retained = &retained
	ctx, stop := signal.NotifyContext(commandContext(cmd), os.Interrupt, syscall.SIGTERM)
	defer stop()

	selected, err := loadHumanParent(domain, retained.ID)
	if err != nil {
		return err
	}
	member, err := readPersonMembership(selected, selectedTeam(cmd))
	if err != nil {
		return err
	}
	if member.awebURL == "" {
		return usage("connect the selected person's membership of %s before starting mail sync", member.teamID)
	}
	s := &mailSync{
		person: person, selected: selected, membership: member,
		operation: cmd.CommandPath(), encoder: json.NewEncoder(cmd.OutOrStdout()), errOut: cmd.ErrOrStderr(),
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
}

func (s *mailSync) checkBinding() error {
	if err := personlocal.CheckSelection(*s.person.retained, s.person.ID, s.selected.record.Domain); err != nil {
		return err
	}
	if err := personUnchanged(s.selected.record.Domain, s.selected); err != nil {
		return err
	}
	member, err := readPersonMembership(s.selected, s.membership.teamID)
	if err != nil {
		return err
	}
	if !s.membership.same(member) {
		return refuse("selected_person_mismatch", "the selected membership or service changed; start mail sync again")
	}
	return nil
}

func (s *mailSync) run(ctx context.Context, input io.Reader, since string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if input, ok := input.(io.Closer); ok {
		defer input.Close()
	}

	bindingFailed := make(chan error, 1)
	check := func() error {
		err := s.checkBinding()
		if err != nil {
			select {
			case bindingFailed <- err:
			default:
			}
			cancel()
		}
		return err
	}
	watch, err := personMailClient(s.selected, s.membership, func(payload []byte, description string) (string, []byte, error) {
		s.custody.Lock()
		defer s.custody.Unlock()
		if err := ctx.Err(); err != nil {
			return "", nil, err
		}
		if err := check(); err != nil {
			return "", nil, err
		}
		custody, err := openPersonCustody(ctx, s.person)
		if err != nil {
			return "", nil, err
		}
		defer custody.close()
		if custody.selected.DIDKey != s.selected.record.DIDKey || filepath.Clean(custody.selected.RecordDir) != filepath.Clean(s.selected.dir) {
			return "", nil, refuse("selected_person_mismatch", "the selected custody disagrees with the current person record")
		}
		key, signature, err := custody.selected.Sign(payload, description)
		if err != nil {
			return "", nil, err
		}
		if err := check(); err != nil {
			return "", nil, err
		}
		return key, signature, nil
	})
	if err != nil {
		return err
	}

	scope := mailSyncCursorScope(s.person.ID, s.person.Domain, s.membership.teamID, s.membership.awebURL)
	after := parseMailSyncCursor(since, scope)
	if err := s.emit(mailSyncLine{Type: "ready", V: 1, Team: s.membership.teamID}); err != nil {
		return err
	}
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
		watchDone <- watch.Client.Client.WatchMailChangesWith(ctx, after, func(_ context.Context, row awid.InboxMessage) error {
			if err := check(); err != nil {
				return err
			}
			if row.ConversationID == "" {
				return nil
			}
			line, notice := mailSyncRowLine(row)
			if err := s.beforeMail(ctx, watch.Client.Client, row, line.Type == "mail"); err != nil {
				return err
			}
			// An agent's resolve or reopen is one of these mails: after its
			// line, its thread's line with the state (noticeState).
			if err := s.emit(line); err != nil || !notice {
				return err
			}
			return s.noticeState(ctx, row.ConversationID)
		}, func(cursor string, incomplete bool) error {
			if incomplete {
				return nil
			}
			if err := check(); err != nil {
				return err
			}
			return s.synced(ctx, mailSyncCursor(scope, cursor))
		}, awid.MailWatchHooks{Replay: s.replay, Heard: heard})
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
				switch op.Op {
				case "sync":
					act = s.catchUp
				case "read":
					act = s.readThread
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
	// Whatever ends the process, a line that the stdin reader writes after
	// this one is not printed.
	defer func() { s.ended = true }()
	if s.outErr != nil {
		return s.outErr
	}
	if ctx.Err() != nil {
		return nil
	}
	if line, refused := mailSyncChangesRefused(watchErr); refused {
		// Without the change stream the process would be blind to mail: it
		// ends, and says so in a way a program tells from a crash.
		if err := s.write(line); err != nil {
			return err
		}
		return &retainedResult{exit: exitChangesRefused, message: line.Message}
	}
	return watchErr
}

// errMailSyncEnded refuses a line after the process's last line.
var errMailSyncEnded = errors.New("mail sync has ended")

// exitChangesRefused is the exit code of a sync whose change stream the
// service refused for good: sysexits' EX_NOPERM, beside the EX_TEMPFAIL of
// exitUnknownOutcome. A program does not start it again as it is.
const exitChangesRefused = 77

// mailSyncChangesRefused is the last line of a sync whose change stream the
// service refused for good, the refusals on which WatchMailChanges stops
// rather than retries: 401, 403 or 404, or a stream that the service closed
// for the person's authority.
func mailSyncChangesRefused(err error) (mailSyncLine, bool) {
	line := mailSyncLine{Type: "error", Code: "changes_refused"}
	var api *awid.APIError
	var closed *awid.AgentEventStreamClosedError
	switch {
	case errors.As(err, &api) && (api.StatusCode == http.StatusUnauthorized || api.StatusCode == http.StatusForbidden || api.StatusCode == http.StatusNotFound):
		line.Status = api.StatusCode
	case errors.As(err, &closed) && !closed.Retryable():
		line.Reason = closed.Event
	default:
		return mailSyncLine{}, false
	}
	line.Message = awid.SanitizeErrorText(err.Error())
	return line, true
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

// threadLine prints the line of a thread and remembers its row (lineRow).
// The caller holds listing.
func (s *mailSync) threadLine(thread awid.ConversationItem) error {
	s.threads[thread.ConversationID] = thread
	thread = s.lineRow(thread)
	return s.emit(mailSyncLine{Type: "thread", Thread: &thread})
}

// lineRow is a thread's row as a thread line has it. The line leaves out what
// the service says of the thread's mails and nobody checked (its preview, its
// last sender, its subject and its title), and it has a title only when this
// process holds the thread's first mail verified: with none, a program keeps
// the title that it has. The caller holds listing.
func (s *mailSync) lineRow(thread awid.ConversationItem) awid.ConversationItem {
	thread.LastMessagePreview, thread.LastMessageFrom, thread.Subject, thread.Title = "", "", "", ""
	if title := s.titles[thread.ConversationID]; title.firstMessageID != "" && title.firstMessageID == thread.FirstMessageID {
		thread.Title = title.subject
	}
	return thread
}

// beforeMail prints what a program needs of a mail's thread before the mail's
// own line: the thread's line when the process has printed none, and its line
// again, with its title, when the mail is the thread's first and verified. A
// thread list that cannot be read is an error line, and the mail's line
// follows all the same: the thread's line comes with the next list.
func (s *mailSync) beforeMail(ctx context.Context, r mailSyncThreadLister, row awid.InboxMessage, verified bool) error {
	s.listing.Lock()
	defer s.listing.Unlock()
	return s.beforeMailLocked(ctx, r, row, verified)
}

// beforeMailLocked is beforeMail for a caller that holds listing.
func (s *mailSync) beforeMailLocked(ctx context.Context, r mailSyncThreadLister, row awid.InboxMessage, verified bool) error {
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

// replay prints the replay line: the service could not serve the cursor,
// and the whole history comes again. The watch's next synced line ends the
// replay, and until then a catch-up prints no synced line, which a program
// would take for that end.
func (s *mailSync) replay() error {
	s.listing.Lock()
	defer s.listing.Unlock()
	s.replaying = true
	return s.emit(mailSyncLine{Type: "replay"})
}

// synced prints a synced line and remembers its cursor, after the state
// lines of the owed states that it reads now (payOwedLocked). While a state
// is still owed it holds the cursor and prints the line with no cursor: the
// program has the mail, and keeps the cursor that it has. It holds listing
// from the reads to the last line, so a catch-up comes before or after all
// of it.
func (s *mailSync) synced(ctx context.Context, cursor string) error {
	s.listing.Lock()
	defer s.listing.Unlock()
	s.replaying = false
	paid := s.payOwedLocked(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	owed := len(s.stateOwed) > 0
	if owed {
		s.held = cursor
	} else {
		s.held = ""
	}
	s.output.Lock()
	defer s.output.Unlock()
	for _, item := range paid {
		if err := s.write(mailSyncThreadStateLine{Type: "thread", Thread: item}); err != nil {
			return err
		}
	}
	if owed {
		return s.write(mailSyncLine{Type: "synced"})
	}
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
	var paid []mailThreadItem
	err := s.checkBinding()
	if err == nil {
		var m messaging
		if m, err = s.open(ctx); err == nil {
			err = s.listThreadsLocked(ctx, m)
			if err == nil {
				paid = s.owedStatesLocked(ctx, m)
			}
			m.Close()
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return s.readFailed(err)
	}
	s.giveUpOwedLocked()
	owed := len(s.stateOwed) > 0
	released := ""
	if !owed && !s.replaying {
		released, s.held = s.held, ""
	}
	s.output.Lock()
	defer s.output.Unlock()
	for _, item := range paid {
		if err := s.write(mailSyncThreadStateLine{Type: "thread", Thread: item}); err != nil {
			return err
		}
	}
	if s.replaying {
		// The replay's synced line comes when the watch has the whole
		// history: it answers this catch-up too.
		return s.outErr
	}
	if owed {
		return s.write(mailSyncLine{Type: "synced"})
	}
	if released != "" {
		s.cursor = released
	}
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

// mailSyncRowLine is the line of one row of the person's mail, the watch's
// and a read's alike: a mail line without what nobody checked, or a withheld
// line. It also says whether the mail is a verified resolve or reopen notice.
func mailSyncRowLine(row awid.InboxMessage) (mailSyncLine, bool) {
	if reason := mailSyncWithheldReason(row); reason != "" {
		// A mail that cannot be verified or read is reported without its
		// content, and the sync goes on past it (aweb-aegm.13). Its time is
		// the service's, so a program can place the row in its thread.
		return mailSyncLine{Type: "withheld", MessageID: row.MessageID, ConversationID: row.ConversationID, CreatedAt: row.CreatedAt, Code: reason,
			Notice: mailSyncWithheldNotice(row, reason)}, false
	}
	// The notice and the thread line are read from the signed mail, before
	// what nobody checked is taken out.
	notice := isThreadStateNotice(row, row.ConversationID)
	line := mailSyncLine{Type: "mail", ThreadLine: syncedThreadLine(row)}
	row.Signature, row.SignedPayload, row.Encrypted = "", "", nil
	line.Mail = &row
	return line, notice
}

// readThread answers {"op":"read"}: the mail of one thread again, by the
// watch's reads and checks and in its lines, oldest first, every mail or the
// newest ones; then a thread_read line with the thread, which says whether
// older mail was left unread. It is one act with the binding check of a
// send. A read that fails, or a mail whose check cannot finish now, is an
// error line read_failed with the thread, and no thread_read line.
func (s *mailSync) readThread(ctx context.Context, op mailSyncOp) error {
	s.listing.Lock()
	defer s.listing.Unlock()
	s.custody.Lock()
	defer s.custody.Unlock()
	failed := func(err error) error {
		return s.emit(mailSyncLine{Type: "error", Code: "read_failed", ConversationID: op.ConversationID, Message: awid.SanitizeErrorText(err.Error())})
	}
	if err := s.checkBinding(); err != nil {
		return failed(err)
	}
	m, err := s.open(ctx)
	if err != nil {
		return failed(err)
	}
	defer m.Close()
	newest := 0
	if op.Newest.Set {
		newest = op.Newest.N
	}
	older, incomplete, err := m.Client.Client.ReadMailThread(ctx, op.ConversationID, newest, func(ctx context.Context, row awid.InboxMessage) error {
		line, _ := mailSyncRowLine(row)
		if err := s.beforeMailLocked(ctx, m, row, line.Type == "mail"); err != nil {
			return err
		}
		return s.emit(line)
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil && incomplete {
		err = errors.New("a mail of the thread could not be checked now")
	}
	if err != nil {
		if errors.Is(err, errMailSyncEnded) {
			return err
		}
		return failed(err)
	}
	return s.emit(mailSyncLine{Type: "thread_read", ConversationID: op.ConversationID, Older: &older})
}

// readFailed prints the error line of a read of the person's threads that
// failed. It has no id: it answers no line in.
func (s *mailSync) readFailed(err error) error {
	return s.emit(mailSyncLine{Type: "error", Code: "read_failed", Message: awid.SanitizeErrorText(err.Error())})
}

func (s *mailSync) emit(line any) error {
	s.output.Lock()
	defer s.output.Unlock()
	return s.write(line)
}

func (s *mailSync) write(line any) error {
	if s.ended {
		return errMailSyncEnded
	}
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
	if op.Op == "read" {
		return conversationUUID.MatchString(op.ConversationID) &&
			op == mailSyncOp{Op: "read", ConversationID: op.ConversationID, Newest: op.Newest} &&
			op.Newest.valid()
	}
	newThread := strings.TrimSpace(op.To) != ""
	return op.Op == "send" && !op.Newest.Set && strings.TrimSpace(op.ID) != "" && len(op.ID) <= mailSyncMaxID && op.Body != "" &&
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
		if err != nil {
			return err
		}
		req.ToStableID, req.ToDID = target, key
		return nil
	}
	if kind != "alias" {
		applyMailRecipientTarget(req, kind, target)
		return nil
	}
	confirmed, err := confirmTeamAlias(ctx, c, target, true)
	if err != nil {
		return err
	}
	req.ToAlias = target
	switch confirmed.source {
	case teamAliasFromAgentList:
		req.ConfirmedRecipient = confirmed.recipient
	case teamAliasFromLiveRoster:
		req.ToAlias = ""
		kind, target = confirmed.live.identityTarget()
		applyMailRecipientTarget(req, kind, target)
		req.ToDID = strings.TrimSpace(confirmed.live.DIDKey)
	}
	return nil
}

func mailSyncCursorScope(person, domain, team, service string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{person, domain, team, service}, "\x00")))
	return fmt.Sprintf("%x", sum[:8])
}

func mailSyncCursor(scope, cursor string) string {
	return "s2." + scope + "." + cursor
}

func parseMailSyncCursor(cursor, scope string) string {
	const maxCursorLength = 8192 + len("s2..") + 16
	if len(cursor) > maxCursorLength {
		return ""
	}
	remainder, _ := strings.CutPrefix(cursor, "s2."+scope+".")
	if remainder == cursor {
		return ""
	}
	return remainder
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
