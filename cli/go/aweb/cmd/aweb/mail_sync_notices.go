package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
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
// It asks the service little:
//   - a hint for a mail that the process printed, or that the event stream
//     said waits, or that the process sent, is dropped with no read;
//   - a hint for any other mail is held for mailSyncNoticeHold first: an
//     ordinary mail comes on the event stream at almost the same moment, and
//     its hint is dropped when it does. Only a mail that is still unknown
//     after the hold is read, and only a resolve or reopen notice is read
//     further: the newest threads, to find its row, and the whole thread, for
//     its state.
//
// It fails alone: the event stream and the catch-up go on as before. A stream
// that fails opens again after mailSyncRetryInitial, twice as long each time,
// up to mailSyncRetryMax. Only a refusal that holds (401, 403, 404, or a
// stream that the service closed for the person's authority) stops it, with
// one error line that has no id (syncNoticesStopped).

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
)

// syncNoticesStopped is the code of the error line, with no id, of a notice
// follower that stopped for good. Its words have no "cursor": a program may
// take such an error as a cursor that it must drop.
const syncNoticesStopped = "notices_stopped"

// mailSyncChangeCursorMax is the longest cursor of the participant stream
// that the follower takes, as awid.WatchMailChanges.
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
}

// syncThreadStateLine is the line of a thread with its state, which only the
// notice follower prints.
type syncThreadStateLine struct {
	Type   string         `json:"type"`
	Thread mailThreadItem `json:"thread"`
}

// errSyncNoticeGone is a mail that the service no longer gives.
var errSyncNoticeGone = errors.New("the service did not give the mail")

// followNotices follows the person's participant stream until ctx ends, or
// until a refusal that holds.
func (s *mailSync) followNotices(ctx context.Context, src syncNoticeSource) {
	after, wait := "", mailSyncRetryInitial
	for ctx.Err() == nil {
		opened, moved, err := s.noticeStream(ctx, src, &after)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			// A stream that ended as streams do, at its deadline: the next
			// one opens at once.
			wait = mailSyncRetryInitial
			continue
		}
		if syncNoticesRefused(err) {
			s.emit(syncErrorLine{Type: "error", Code: syncNoticesStopped,
				Message: "an agent's resolve and reopen come only with a catch-up now: " + syncErrorText(err)})
			return
		}
		if opened && moved {
			wait = mailSyncRetryInitial
		}
		fmt.Fprintf(s.errOut, "aweb mail sync: the stream of resolves and reopens failed, and opens again in %s: %s\n", wait, syncErrorText(err))
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		wait = min(wait*2, mailSyncRetryMax)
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
// again after the last hint that was handled, so this one comes again.
type syncNoticeReadError struct{ error }

func (e *syncNoticeReadError) Unwrap() error { return e.error }

// noticeStream follows one stream from the cursor after, which it moves past
// each frame that it handled. It returns nil when the stream ended as streams
// do: the service closed it, or its deadline came. opened says that the
// stream opened; moved, that the cursor moved.
func (s *mailSync) noticeStream(ctx context.Context, src syncNoticeSource, after *string) (opened, moved bool, err error) {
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
		return false, false, &awid.AgentEventStreamClosedError{Event: first.Event, Detail: first.Event}
	}
	if first.Event != "ready" || strings.TrimSpace(first.Data) != "{}" {
		return false, false, errors.New("the participant stream opened without its ready frame")
	}
	opened = true
	for {
		frame, err := changes.Next()
		if err != nil {
			return opened, moved, err
		}
		if awid.IsAuthorityTerminalEvent(frame.Event) {
			return opened, moved, &awid.AgentEventStreamClosedError{Event: frame.Event, Detail: frame.Event}
		}
		var cursor string
		switch frame.Event {
		case "reset", "cursor":
			// The follower reads no history: the catch-up does. A reset is
			// only where the stream stands now.
			var position struct {
				Cursor string `json:"cursor"`
			}
			if err := parseSyncChangeFrame(frame.Data, &position); err != nil {
				return opened, moved, err
			}
			cursor = position.Cursor
		case "mail_change":
			var hint awid.MailChange
			if err := parseSyncChangeFrame(frame.Data, &hint); err != nil ||
				!conversationUUID.MatchString(hint.MessageID) || !conversationUUID.MatchString(hint.ConversationID) ||
				!strings.HasPrefix(hint.RecipientKey, "did:") || hint.Seq < 1 {
				return opened, moved, errors.New("the participant stream sent a mail change that is not one")
			}
			cursor = hint.Cursor
			if err := s.notice(stream, src, hint); err != nil {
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

// notice handles the hint of one mail: it prints nothing for a mail that the
// process knows, or that is no resolve or reopen notice. For a notice, it
// reads the thread, and then prints the notice's mail line and the thread's
// line with its state, in that order: a program takes a thread's state for
// the mails that it holds.
func (s *mailSync) notice(ctx context.Context, src syncNoticeSource, hint awid.MailChange) error {
	if s.known(hint.MessageID) {
		return nil
	}
	hold := time.NewTimer(mailSyncNoticeHold)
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
	if errors.Is(err, errSyncNoticeGone) {
		return nil
	}
	if err != nil {
		return &syncNoticeReadError{err}
	}
	if !isThreadStateNotice(mail, hint.ConversationID) || s.known(hint.MessageID) {
		return nil
	}
	item, found, err := src.thread(ctx, hint.ConversationID)
	if err != nil {
		return &syncNoticeReadError{err}
	}
	if !s.deliver(mail) {
		return s.failed()
	}
	if !found {
		fmt.Fprintf(s.errOut, "aweb mail sync: the thread %s of a resolve or reopen is not among the newest %d; its line comes with the next catch-up\n", hint.ConversationID, mailSyncLookupPage)
		return nil
	}
	// The row as every thread line has it: no preview, sender or subject,
	// and a title only when the client checked it (lineRow).
	item.ConversationItem = s.lineRow(item.ConversationItem)
	if !s.emit(syncThreadStateLine{Type: "thread", Thread: item}) {
		return s.failed()
	}
	return nil
}

// isThreadStateNotice says whether mail is a resolve or reopen notice of the
// thread conversationID: a verified mail whose sender signed the act, with
// the body that makes it a notice for the service (thread_notices.py). Any
// other mail that the person gets comes on the event stream.
func isThreadStateNotice(mail awid.InboxMessage, conversationID string) bool {
	if mail.ConversationID != conversationID || (mail.VerificationStatus != awid.Verified && mail.VerificationStatus != awid.VerifiedCustodial) {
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
