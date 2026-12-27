package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	streampolicy "github.com/awebai/aw/aweb/run"
)

// The notice follower of `aweb mail sync`. An agent's `aweb mail resolve` and
// `aweb mail reopen` send a signed thread-state notice: a mail that is never
// unread, so the service makes no actionable_mail event for it, and the event
// stream that the sync follows never says it. The person's participant stream
// (/v1/messages/changes) has a hint for every mail of the person's threads,
// notices too. The follower reads that stream, and for a resolve or reopen
// notice prints the notice's mail line and then its thread's line with the
// thread's state (`thread`, as `aweb mail threads --state --json` prints it),
// so that a program's copy shows the new state at once.
//
// A quiet thread line (docs/mail-and-chat.md, "Thread lines") is the same: an
// agent's state, points, title or thinking, sent with the signed field
// thread_line, makes no event on a service that has thread lines. The
// follower prints its mail line, the line that the event stream brings on a
// service that has none. There the event says the mail first, and the
// follower drops the hint.
//
// No event says the person's own mail either, when they sent it with another
// program. The follower prints its line too (arrivedMail), as of any mail that
// the process does not know.
//
// It asks the service little:
//   - a hint for a mail that the process printed, or that the event stream
//     said waits, or that the process sent, is dropped with no read;
//   - a hint for any other mail is held for mailSyncNoticeHold first: an
//     ordinary mail comes on the event stream at almost the same moment, and
//     its hint is dropped when it does. The hold counts from the hint's
//     arrival, so hints that come together wait once, and not one after the
//     other. Only a mail that is still unknown after the hold is read, and
//     only a resolve or reopen notice is read further: the newest threads, to
//     find its row, and the whole thread, for its state. Its event, when one
//     comes later, reads nothing.
//
// It loses no such mail, and no hint stops it:
//   - its first stream opens before the first catch-up, which waits for its
//     first position up to mailSyncNoticeFirstWait, and its hints are
//     handled after that catch-up: a notice stored between the catch-up's
//     read of its thread and the stream's first position is a hint. A first
//     position that comes after the catch-up began (a slow open, or a first
//     open that failed) asks for one more catch-up (firstPosition);
//   - a stream that skipped changes (a reset after a cursor) asks for a
//     catch-up, which begins with a replay line (askReplay). Each catch-up
//     that the follower asks for looks for quiet lines in the whole list
//     (askLines);
//   - a notice whose evidence cannot be read for now is held as every such
//     mail (mailSync.hold), and when its line is printed, its thread's line
//     with the state follows (heldNoticeStates);
//   - a hint whose read fails is read again, by a new stream from the cursor
//     before it, mailSyncNoticeTries times in a row; then the follower goes
//     past it (noticeTried).
//
// It fails alone: the event stream and the catch-up go on as before. A stream
// that fails opens again as every stream of the client does, not all at once
// (streampolicy.StreamTransientDelay); a stream that ended by itself sooner than
// mailSyncRetryInitial after it opened is renewed only then. Only a refusal
// that holds (401, 403, 404, or a stream that the service closed for the
// person's authority) stops it, with one error line that has no id
// (syncNoticesStopped).

var (
	// mailSyncNoticeHold is the longest that a hint for a mail that the
	// process does not know waits for the event stream before the mail is
	// read.
	mailSyncNoticeHold = 300 * time.Millisecond
	// mailSyncNoticeLook is how often a held hint looks again.
	mailSyncNoticeLook = 10 * time.Millisecond
	// mailSyncNoticeLifetime is how long one stream lives before it is
	// renewed: the deadline that it asks the service for.
	mailSyncNoticeLifetime = 300 * time.Second
	// mailSyncNoticeTries is how many times in a row the read of one hint
	// may fail before the follower goes past it.
	mailSyncNoticeTries = 3
	// mailSyncNoticeFirstWait is the longest that the first catch-up waits
	// for the follower's first position.
	mailSyncNoticeFirstWait = 500 * time.Millisecond
)

// syncNoticesStopped is the code of the error line, with no id, of a notice
// follower that stopped for good. Its words have no "cursor": a program may
// take such an error as a cursor that it must drop.
const syncNoticesStopped = "notices_stopped"

// mailSyncChangeCursorMax is the longest cursor of the participant stream
// that the follower takes.
const mailSyncChangeCursorMax = 8192

// syncNoticeSource is what the notice follower reads with.
type syncNoticeSource interface {
	// changes opens the person's participant stream after the cursor after;
	// the service ends it at deadline.
	changes(ctx context.Context, deadline time.Time, after string) (*awid.SSEStream, error)
	// message reads one mail by its ID.
	message(ctx context.Context, messageID string) (awid.InboxMessage, error)
	// thread reads a thread's row and its state; found is false when the
	// process can find no row for it.
	thread(ctx context.Context, conversationID string) (item mailThreadItem, found bool, err error)
	// row prints the line of the thread of mail (mailSync.printThread).
	row(ctx context.Context, mail awid.InboxMessage) error
}

// syncThreadStateLine is the line of a thread with its state, which only the
// notice follower prints.
type syncThreadStateLine struct {
	Type   string         `json:"type"`
	Thread mailThreadItem `json:"thread"`
}

// errSyncNoticeGone is a mail that the service no longer gives.
var errSyncNoticeGone = errors.New("the service did not give the mail")

// noticeFollow is where the follower stands, from one stream to the next.
type noticeFollow struct {
	// after is the cursor after the last frame that it handled.
	after string
	// failing is the mail whose hint failed last, and tries how many times
	// in a row it failed.
	failing string
	tries   int
	// handles is when it began to handle hints, after the first catch-up.
	handles time.Time
}

// arrivedFrame is a frame of the participant stream and when it arrived, or
// the error that ended the stream.
type arrivedFrame struct {
	event *awid.SSEEvent
	at    time.Time
	err   error
}

// readNoticeFrames reads the frames of changes as they arrive, so that a
// hint's hold counts from its arrival also when the hints before it are still
// handled. It ends with the stream or its context.
func readNoticeFrames(ctx context.Context, changes *awid.SSEStream) <-chan arrivedFrame {
	frames := make(chan arrivedFrame, 256)
	go func() {
		defer close(frames)
		for {
			event, err := changes.Next()
			select {
			case frames <- arrivedFrame{event: event, at: time.Now(), err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return frames
}

// followNotices follows the person's participant stream until ctx ends, or
// until a refusal that holds.
func (s *mailSync) followNotices(ctx context.Context, src syncNoticeSource) {
	f := &noticeFollow{}
	var delay streampolicy.StreamTransientDelay
	for ctx.Err() == nil {
		began := time.Now()
		opened, moved, err := s.noticeStream(ctx, src, f)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			// A stream that ended as streams do, at its deadline: the next
			// one opens at once. One that ended sooner than
			// mailSyncRetryInitial after it began opens again only then,
			// so a service or a proxy that ends each stream at once makes
			// no loop of requests.
			delay.Reset()
			if !noticeWait(ctx, mailSyncRetryInitial-time.Since(began)) {
				return
			}
			continue
		}
		if s.seat != nil && grantEndOf(err).reason != "" {
			if s.endForGrant(err) {
				return
			}
			// Of a grant that was replaced: the stream opens again under the
			// one that the reader has now.
			s.dueLines()
			if !noticeWait(ctx, mailSyncRetryInitial) {
				return
			}
			continue
		}
		if syncNoticesRefused(err) {
			s.mu.Lock()
			s.linesAlways = true
			s.mu.Unlock()
			s.emit(noticesStoppedLine(err))
			return
		}
		if opened && moved {
			delay.Reset()
		}
		wait := delay.Next(err, time.Now(), rand.Float64())
		// Until it opens again nobody hears of a quiet line. A catch-up that
		// comes meanwhile looks for them itself: its cursor goes past them,
		// and the process may end before the stream says them.
		s.dueLines()
		fmt.Fprintf(s.errOut, "aweb mail sync: the stream of resolves and reopens failed, and opens again in %s: %s\n", wait.Round(time.Millisecond), syncErrorText(err))
		if !noticeWait(ctx, wait) {
			return
		}
	}
}

// noticesStoppedLine is the error line of the refusal err, with its facts for
// a program: the HTTP status, or as the reason the word with which the service
// closed the stream.
func noticesStoppedLine(err error) syncErrorLine {
	line := syncErrorLine{Type: "error", Code: syncNoticesStopped,
		Message: "an agent's resolve, reopen and quiet lines, and the person's own mail from another program, come only with a catch-up now: " + syncErrorText(err)}
	var api *awid.APIError
	var closed *awid.AgentEventStreamClosedError
	switch {
	case errors.As(err, &closed):
		line.Reason = closed.Event
	case errors.As(err, &api):
		line.Status = api.StatusCode
	}
	return line
}

// noticeWait waits for d, and says false when ctx ended first.
func noticeWait(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// beginFirstCatchUp waits for the follower's first position, up to
// mailSyncNoticeFirstWait, and then says that the first catch-up begins: a
// first position after this asks for a catch-up (firstPosition).
func (s *mailSync) beginFirstCatchUp(ctx context.Context) {
	timer := time.NewTimer(mailSyncNoticeFirstWait)
	defer timer.Stop()
	select {
	case <-s.positioned:
	case <-timer.C:
	case <-ctx.Done():
	}
	s.mu.Lock()
	s.catchUpBegan = true
	s.mu.Unlock()
}

// firstPosition is the follower's first position: a reset with no cursor.
// When the first catch-up began before it, a notice stored in between is in
// neither, and a catch-up is asked for.
func (s *mailSync) firstPosition() {
	s.mu.Lock()
	began := s.catchUpBegan
	if s.positioned != nil {
		select {
		case <-s.positioned:
		default:
			close(s.positioned)
		}
	}
	s.mu.Unlock()
	if began {
		fmt.Fprintln(s.errOut, "aweb mail sync: the stream of resolves and reopens took its first position after the catch-up began; a catch-up reads what came between")
		s.askLines()
	}
}

// afterFirstCatchUp waits until the process's first catch-up has run, done
// or failed: the follower's first stream opens before it, and a hint is
// handled only after it, so that a mail that it printed is known.
func (s *mailSync) afterFirstCatchUp(ctx context.Context) error {
	if s.firstCatchUp == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.firstCatchUp:
		return nil
	}
}

// syncNoticesRefused is a refusal of the participant stream that holds.
func syncNoticesRefused(err error) bool {
	var read *syncNoticeReadError
	if errors.As(err, &read) {
		// A read of one mail or thread failed: the stream itself is fine.
		return false
	}
	var closed *awid.AgentEventStreamClosedError
	if errors.As(err, &closed) {
		// The team's read budget for checking the person is spent for now.
		return closed.Event != "verification_unavailable"
	}
	var api *awid.APIError
	if errors.As(err, &api) {
		return api.StatusCode == http.StatusUnauthorized || api.StatusCode == http.StatusForbidden || api.StatusCode == http.StatusNotFound
	}
	return false
}

// syncNoticeReadError is a read for one hint that failed: the stream opens
// again after the last hint that was handled, so this one comes again. mail
// is the notice, read and checked, when only its thread's state failed.
type syncNoticeReadError struct {
	error
	mail *awid.InboxMessage
}

func (e *syncNoticeReadError) Unwrap() error { return e.error }

// noticeStream follows one stream from the cursor f.after, which it moves
// past each frame that it handled. It returns nil when the stream ended as
// streams do: the service closed it, or its deadline came. opened says that
// the stream opened; moved, that the cursor moved.
func (s *mailSync) noticeStream(ctx context.Context, src syncNoticeSource, f *noticeFollow) (opened, moved bool, err error) {
	after := &f.after
	deadline := time.Now().Add(mailSyncNoticeLifetime)
	stream, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	defer func() {
		if opened && ctx.Err() == nil && (errors.Is(err, io.EOF) || errors.Is(stream.Err(), context.DeadlineExceeded)) {
			err = nil
		}
	}()
	changes, err := src.changes(stream, deadline, *after)
	if err != nil {
		return false, false, err
	}
	defer changes.Close()
	first, err := changes.Next()
	if err != nil {
		return false, false, err
	}
	if awid.IsAuthorityTerminalEvent(first.Event) {
		return false, false, &awid.AgentEventStreamClosedError{Event: first.Event, Detail: first.Event, GrantID: changes.GrantID}
	}
	if first.Event != "ready" || strings.TrimSpace(first.Data) != "{}" {
		return false, false, errors.New("the participant stream opened without its ready frame")
	}
	opened = true
	frames := readNoticeFrames(stream, changes)
	for {
		next, more := <-frames
		if !more {
			return opened, moved, stream.Err()
		}
		if next.err != nil {
			return opened, moved, next.err
		}
		frame := next.event
		if awid.IsAuthorityTerminalEvent(frame.Event) {
			return opened, moved, &awid.AgentEventStreamClosedError{Event: frame.Event, Detail: frame.Event, GrantID: changes.GrantID}
		}
		var cursor string
		switch frame.Event {
		case "reset", "cursor":
			// The follower reads no history: the catch-up does. A reset is
			// where the stream stands now. With no cursor that is the
			// position before the first catch-up; after one, the stream
			// skipped the changes after it (a gap, or a cursor older than
			// the service keeps), and a catch-up reads what they were.
			var position struct {
				Cursor string `json:"cursor"`
			}
			if err := parseSyncChangeFrame(frame.Data, &position); err != nil {
				return opened, moved, err
			}
			cursor = position.Cursor
			switch {
			case frame.Event == "reset" && *after == "":
				s.firstPosition()
			case frame.Event == "reset":
				fmt.Fprintln(s.errOut, "aweb mail sync: the stream of resolves and reopens skipped changes; a catch-up reads them")
				s.askReplay()
			}
		case "mail_change":
			var hint awid.MailChange
			if err := parseSyncChangeFrame(frame.Data, &hint); err != nil ||
				!conversationUUID.MatchString(hint.MessageID) || !conversationUUID.MatchString(hint.ConversationID) ||
				!strings.HasPrefix(hint.RecipientKey, "did:") || hint.Seq < 1 {
				return opened, moved, errors.New("the participant stream sent a mail change that is not one")
			}
			cursor = hint.Cursor
			if err := s.afterFirstCatchUp(stream); err != nil {
				return opened, moved, err
			}
			if f.handles.IsZero() {
				f.handles = time.Now()
			}
			arrived := next.at
			if arrived.Before(f.handles) {
				// It came during the first catch-up, and the event stream
				// opens after that.
				arrived = f.handles
			}
			if err := s.noticeTried(stream, src, f, hint, arrived); err != nil {
				return opened, moved, err
			}
		default:
			return opened, moved, fmt.Errorf("the participant stream sent the frame %q", awid.SanitizeErrorText(frame.Event))
		}
		if cursor == "" || len(cursor) > mailSyncChangeCursorMax {
			return opened, moved, errors.New("the participant stream sent a cursor that is not one")
		}
		if cursor != *after {
			moved = true
		}
		*after = cursor
	}
}

// parseSyncChangeFrame reads a frame's data: one JSON object with only the
// fields of out.
func parseSyncChangeFrame(data string, out any) error {
	decoder := json.NewDecoder(strings.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("the participant stream sent a frame that is not one")
	}
	return nil
}

// noticeTried handles one hint (notice). When its read fails
// mailSyncNoticeTries times in a row, the follower goes past it: a notice
// whose thread's state was not read prints its mail line alone (a program
// reads the state of a thread act's thread itself); any other mail is left to
// a catch-up, which it asks for.
func (s *mailSync) noticeTried(ctx context.Context, src syncNoticeSource, f *noticeFollow, hint awid.MailChange, arrived time.Time) error {
	err := s.notice(ctx, src, hint, arrived)
	var read *syncNoticeReadError
	if !errors.As(err, &read) {
		if err == nil && f.failing == hint.MessageID {
			f.failing, f.tries = "", 0
		}
		return err
	}
	if f.failing != hint.MessageID {
		f.failing, f.tries = hint.MessageID, 0
	}
	if f.tries++; f.tries < mailSyncNoticeTries {
		return err
	}
	f.failing, f.tries = "", 0
	if read.mail != nil {
		fmt.Fprintf(s.errOut, "aweb mail sync: the state of the thread %s was not read %d times; its resolve or reopen prints without it: %s\n", hint.ConversationID, mailSyncNoticeTries, syncErrorText(read.error))
		if !s.deliver(*read.mail) {
			return s.failed()
		}
		return nil
	}
	fmt.Fprintf(s.errOut, "aweb mail sync: the mail %s was not read %d times; a catch-up reads it: %s\n", hint.MessageID, mailSyncNoticeTries, syncErrorText(read.error))
	s.askLines()
	return nil
}

// notice handles the hint of one mail, which arrived at arrived: it prints
// nothing for a mail that the process knows, and the line of any other
// (arrivedMail). For a verified resolve or reopen notice, it reads the thread,
// and then prints the notice's mail line and the thread's line with its state,
// in that order: a program takes a thread's state for the mails that it holds.
// A notice whose evidence cannot be read for now is held (holdNotice).
func (s *mailSync) notice(ctx context.Context, src syncNoticeSource, hint awid.MailChange, arrived time.Time) error {
	if s.known(hint.MessageID) {
		return nil
	}
	hold := time.NewTimer(mailSyncNoticeHold - time.Since(arrived))
	defer hold.Stop()
	look := time.NewTicker(mailSyncNoticeLook)
	defer look.Stop()
	for waiting := true; waiting; {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-hold.C:
			waiting = false
		case <-look.C:
		}
		if s.known(hint.MessageID) {
			return nil
		}
	}
	mail, err := src.message(ctx, hint.MessageID)
	var undecryptable *awid.DecryptionError
	switch {
	case errors.Is(err, errSyncNoticeGone):
		return nil
	case errors.As(err, &undecryptable):
		// End-to-end encrypted to a key that this client does not have. The
		// hint says no time for its withheld line: a catch-up reads the mail in
		// its thread, and prints it.
		s.ask()
		return nil
	case err != nil:
		return &syncNoticeReadError{error: err}
	}
	if mail.ConversationID != hint.ConversationID || s.known(hint.MessageID) {
		return nil
	}
	if mail.AwaitsEvidence() && looksLikeThreadStateNotice(mail, hint.ConversationID) {
		s.holdNotice(mail)
		return nil
	}
	if !isThreadStateNotice(mail, hint.ConversationID) {
		return s.arrivedMail(ctx, src, mail)
	}
	item, found, err := src.thread(ctx, hint.ConversationID)
	if err != nil {
		return &syncNoticeReadError{error: err, mail: &mail}
	}
	if !s.deliver(mail) {
		return s.failed()
	}
	if !s.threadStateLine(hint.ConversationID, item, found) {
		return s.failed()
	}
	return nil
}

// arrivedMail prints the line of a mail that no event said, as the event
// stream's arrival does (printMail): after the line of its thread when the
// process has not printed that thread, and as a withheld line or a held mail
// by its check (deliver). It is a quiet line of an agent, or a mail that the
// person sent with another program; and an ordinary mail whose event is late,
// which prints nothing then (fetch).
func (s *mailSync) arrivedMail(ctx context.Context, src syncNoticeSource, mail awid.InboxMessage) error {
	if _, listed := s.thread(mail.ConversationID); !listed {
		if err := src.row(ctx, mail); err != nil {
			return &syncNoticeReadError{error: err}
		}
	}
	if !s.deliver(mail) {
		return s.failed()
	}
	return nil
}

// threadStateLine prints the line of a thread with its state, item, when the
// process found its row; else it says on stderr that the next catch-up brings
// it. It returns false when the output failed.
func (s *mailSync) threadStateLine(conversationID string, item mailThreadItem, found bool) bool {
	if !found {
		fmt.Fprintf(s.errOut, "aweb mail sync: the thread %s of a resolve or reopen is not among the newest %d; its line comes with the next catch-up\n", conversationID, mailSyncLookupPage)
		return true
	}
	// The row as every thread line has it: no preview, sender or subject,
	// and a title only when the client checked it (lineRow).
	item.ConversationItem = s.lineRow(item.ConversationItem)
	return s.emit(syncThreadStateLine{Type: "thread", Thread: item})
}

// holdNotice holds a notice whose evidence could not be read for now, as
// every such mail (mailSync.hold): it is read again, and the cursor of a
// synced line does not pass it. It is also remembered as a notice, so that
// when its line is printed, its thread's line with the state follows
// (heldNoticeStates).
func (s *mailSync) holdNotice(mail awid.InboxMessage) {
	s.hold(mail)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, held := s.held[mail.MessageID]; !held {
		// Printed before, or past the limit of the held mails.
		return
	}
	if s.heldNotices == nil {
		s.heldNotices = map[string]string{}
	}
	if len(s.heldNotices) < mailSyncSeenLimit {
		s.heldNotices[mail.MessageID] = mail.ConversationID
	}
}

// heldNoticeStates prints, for each held notice whose line is printed now (a
// retry of the held mails, or a catch-up, printed it), its thread's line with
// the state, once for each thread; and it forgets every held notice that is
// held no more. A state that it cannot read now is said on stderr: the
// program has the notice's mail line, and reads the state itself.
func (s *mailSync) heldNoticeStates(ctx context.Context, src syncNoticeSource) {
	s.mu.Lock()
	var threads []string
	for messageID, conversationID := range s.heldNotices {
		if _, held := s.held[messageID]; held {
			continue
		}
		delete(s.heldNotices, messageID)
		if _, printed := s.seen[messageID]; printed && !slices.Contains(threads, conversationID) {
			threads = append(threads, conversationID)
		}
	}
	s.mu.Unlock()
	slices.Sort(threads)
	for _, conversationID := range threads {
		item, found, err := src.thread(ctx, conversationID)
		if err != nil {
			fmt.Fprintf(s.errOut, "aweb mail sync: the state of the thread %s of a resolve or reopen that waited for its evidence was not read: %s\n", conversationID, syncErrorText(err))
			continue
		}
		if !s.threadStateLine(conversationID, item, found) {
			// The output failed, and the process ends.
			return
		}
	}
}

// isThreadStateNotice says whether mail is a resolve or reopen notice of the
// thread conversationID: a verified mail whose sender signed the act, with
// the body that makes it a notice for the service (thread_notices.py).
func isThreadStateNotice(mail awid.InboxMessage, conversationID string) bool {
	return (mail.VerificationStatus == awid.Verified || mail.VerificationStatus == awid.VerifiedCustodial) &&
		looksLikeThreadStateNotice(mail, conversationID)
}

// looksLikeThreadStateNotice is isThreadStateNotice before the check: the
// act and the body of a notice of the thread conversationID, whatever its
// verification says.
func looksLikeThreadStateNotice(mail awid.InboxMessage, conversationID string) bool {
	if mail.ConversationID != conversationID {
		return false
	}
	act := mail.ThreadAct()
	if act == nil {
		return false
	}
	switch act.Act {
	case awid.ThreadResolve:
		return mail.Body == "Resolved."
	case awid.ThreadReopen:
		return mail.Body == "Reopened."
	}
	return false
}

// personNotices is the notice follower's source for the person of the
// process: each act opens the person's custody and closes it after, as the
// rest of the process does (mailSync.open).
type personNotices struct{ s *mailSync }

func (p personNotices) changes(ctx context.Context, deadline time.Time, after string) (*awid.SSEStream, error) {
	m, err := p.s.open(ctx)
	if err != nil {
		return nil, err
	}
	defer m.Close()
	return m.Client.Client.OpenMailChanges(ctx, deadline, after)
}

func (p personNotices) message(ctx context.Context, messageID string) (awid.InboxMessage, error) {
	m, err := p.s.open(ctx)
	if err != nil {
		return awid.InboxMessage{}, err
	}
	defer m.Close()
	resp, err := m.Message(ctx, messageID)
	if code, ok := awid.HTTPStatusCode(err); ok && code == http.StatusNotFound {
		return awid.InboxMessage{}, fmt.Errorf("%w %s: %w", errSyncNoticeGone, messageID, err)
	}
	if err != nil {
		return awid.InboxMessage{}, err
	}
	if resp == nil || len(resp.Messages) != 1 || resp.Messages[0].MessageID != messageID {
		return awid.InboxMessage{}, fmt.Errorf("%w %s", errSyncNoticeGone, messageID)
	}
	return resp.Messages[0], nil
}

func (p personNotices) row(ctx context.Context, mail awid.InboxMessage) error {
	m, err := p.s.open(ctx)
	if err != nil {
		return err
	}
	defer m.Close()
	return p.s.printThread(ctx, m, mail)
}

// thread reads the newest threads for the row of conversationID, which just
// had a mail, or takes the row that the process printed; then the thread's
// state, by the fold of `aweb mail threads --state` (readThreads).
func (p personNotices) thread(ctx context.Context, conversationID string) (mailThreadItem, bool, error) {
	m, err := p.s.open(ctx)
	if err != nil {
		return mailThreadItem{}, false, err
	}
	defer m.Close()
	page, err := m.ListConversationsWithParams(ctx, awid.ConversationListParams{Limit: mailSyncLookupPage, ConversationType: "mail"})
	if err != nil {
		return mailThreadItem{}, false, err
	}
	row, found := awid.ConversationItem{}, false
	for _, thread := range page.Conversations {
		if strings.TrimSpace(thread.ConversationID) == conversationID {
			row, found = thread, true
			break
		}
	}
	if !found {
		row, found = p.s.thread(conversationID)
	}
	if !found {
		return mailThreadItem{}, false, nil
	}
	answer, err := readThreads(ctx, m, &awid.ConversationsResponse{Conversations: []awid.ConversationItem{row}})
	if err != nil {
		return mailThreadItem{}, false, err
	}
	if len(answer.Conversations) != 1 {
		return mailThreadItem{}, false, fmt.Errorf("the state of the thread %s was not read", conversationID)
	}
	item := answer.Conversations[0]
	if item.Thread.Unknown != "" {
		return mailThreadItem{}, false, errors.New(item.Thread.Unknown)
	}
	// The title, as for every thread line: the subject of the first mail,
	// when the client verified it (checkTitle; one read, once in a process).
	p.s.checkTitle(ctx, m, row, nil)
	return item, true, nil
}
