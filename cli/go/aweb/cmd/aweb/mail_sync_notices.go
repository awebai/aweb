package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// An agent's `aweb mail resolve` and `aweb mail reopen` send a signed
// thread-state notice: a mail that is never unread. It comes on the person's
// stream of mail changes as every mail of their threads does, and `aweb mail
// sync` prints its mail line. A thread's line carries no state, so after a
// verified resolve or reopen notice the process prints its thread's line
// once more, with the thread's state (`thread`, as `aweb mail threads
// --state --json` prints it): a program's copy shows the new state at once.
// The rest of the process does not wait on more than this one thread.

// mailSyncOwedFor is how long the process holds its cursor for a state that
// it cannot read: then it goes on without it. A variable only so that tests
// can shorten it.
var mailSyncOwedFor = 10 * time.Minute

const (
	// mailSyncLookupPage is how many of the newest threads are read for the
	// row of a resolve or reopen's thread, which just had a mail.
	mailSyncLookupPage = 20
	// mailSyncNoticeTries is how many times in a row the state of a resolve
	// or reopen's thread may fail to be read before the process goes on with
	// the notice's mail line alone.
	mailSyncNoticeTries = 3
)

// mailSyncThreadStateLine is a thread's line with the thread's state.
type mailSyncThreadStateLine struct {
	Type   string         `json:"type"`
	Thread mailThreadItem `json:"thread"`
}

// noticeState prints the line of the thread conversationID with its state,
// after the line of a verified resolve or reopen notice of it. A state that
// it cannot read, or a thread that it cannot find, is said on stderr and is
// owed: the program has the notice's mail line, and the next catch-up reads
// the thread's state again (owedStatesLocked).
func (s *mailSync) noticeState(ctx context.Context, conversationID string) error {
	var (
		item  mailThreadItem
		found bool
		err   error
	)
	for try := 0; try < mailSyncNoticeTries; try++ {
		if item, found, err = s.noticeThread(ctx, conversationID); err == nil || ctx.Err() != nil {
			break
		}
	}
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		s.owe(conversationID)
		fmt.Fprintf(s.errOut, "aweb mail sync: the state of the thread %s of a resolve or reopen was not read: %s; it is owed\n", conversationID, awid.SanitizeErrorText(err.Error()))
		return nil
	case !found:
		s.owe(conversationID)
		fmt.Fprintf(s.errOut, "aweb mail sync: the thread %s of a resolve or reopen is not among the newest %d; its state is owed\n", conversationID, mailSyncLookupPage)
		return nil
	}
	return s.emit(mailSyncThreadStateLine{Type: "thread", Thread: item})
}

// owe remembers that the state line of the thread conversationID is owed,
// since when it was first.
func (s *mailSync) owe(conversationID string) {
	s.listing.Lock()
	defer s.listing.Unlock()
	if s.stateOwed == nil {
		s.stateOwed = map[string]time.Time{}
	}
	if _, owed := s.stateOwed[conversationID]; !owed {
		s.stateOwed[conversationID] = time.Now()
	}
}

// payOwed reads the owed states again, before the watch's checkpoint cursor
// is printed, as one act of the process with the binding check of a send,
// and gives up those owed for longer than mailSyncOwedFor. While a state is
// still owed it holds cursor, under the same lock as the owed states, and
// says so. A read that cannot start keeps them owed.
func (s *mailSync) payOwed(ctx context.Context, cursor string) (bool, error) {
	s.listing.Lock()
	defer s.listing.Unlock()
	if len(s.stateOwed) == 0 {
		s.held = ""
		return false, nil
	}
	s.custody.Lock()
	err := s.checkBinding()
	var m messaging
	if err == nil {
		m, err = s.open(ctx)
	}
	var printErr error
	if err == nil {
		// Its reads say their failures on stderr; what it returns is the
		// failure of a line.
		printErr = s.owedStatesLocked(ctx, m)
		m.Close()
	}
	s.custody.Unlock()
	if ctx.Err() != nil {
		return true, ctx.Err()
	}
	if printErr != nil {
		return true, printErr
	}
	s.giveUpOwedLocked()
	owed := len(s.stateOwed) > 0
	if owed {
		s.held = cursor
	} else {
		s.held = ""
	}
	return owed, nil
}

// giveUpOwedLocked forgets each state owed for longer than mailSyncOwedFor,
// and says so on stderr. The caller holds listing.
func (s *mailSync) giveUpOwedLocked() {
	for conversationID, since := range s.stateOwed {
		if time.Since(since) < mailSyncOwedFor {
			continue
		}
		delete(s.stateOwed, conversationID)
		fmt.Fprintf(s.errOut, "aweb mail sync: the state of the thread %s of a resolve or reopen was not read for %s; the process goes on without it, and the thread's line comes with the next list\n", conversationID, mailSyncOwedFor)
	}
}

// owedStatesLocked prints the state line of each thread whose state a
// resolve or reopen could not print, and forgets each that it printed. One
// that it cannot read now stays owed, and is said on stderr. The caller holds
// listing and custody, and m is the act's client.
func (s *mailSync) owedStatesLocked(ctx context.Context, m messaging) error {
	owed := make([]string, 0, len(s.stateOwed))
	for conversationID := range s.stateOwed {
		owed = append(owed, conversationID)
	}
	slices.Sort(owed)
	for _, conversationID := range owed {
		item, found, err := s.noticeThreadLocked(ctx, m, conversationID)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil || !found {
			reason := fmt.Sprintf("it is not among the newest %d", mailSyncLookupPage)
			if err != nil {
				reason = awid.SanitizeErrorText(err.Error())
			}
			fmt.Fprintf(s.errOut, "aweb mail sync: the state of the thread %s of a resolve or reopen was not read: %s; it is owed\n", conversationID, reason)
			continue
		}
		delete(s.stateOwed, conversationID)
		if err := s.emit(mailSyncThreadStateLine{Type: "thread", Thread: item}); err != nil {
			return err
		}
	}
	return nil
}

// noticeThread reads the newest threads for the row of conversationID, or
// takes the row that the process printed; then the thread's state, by the
// fold of `aweb mail threads --state` (readThreads). It is one act of the
// process, with the binding check of a send. It remembers the row, and gives
// it as every thread line has it (lineRow).
func (s *mailSync) noticeThread(ctx context.Context, conversationID string) (mailThreadItem, bool, error) {
	s.listing.Lock()
	defer s.listing.Unlock()
	s.custody.Lock()
	defer s.custody.Unlock()
	if err := s.checkBinding(); err != nil {
		return mailThreadItem{}, false, err
	}
	m, err := s.open(ctx)
	if err != nil {
		return mailThreadItem{}, false, err
	}
	defer m.Close()
	item, found, err := s.noticeThreadLocked(ctx, m, conversationID)
	if err == nil && found {
		delete(s.stateOwed, conversationID)
	}
	return item, found, err
}

// noticeThreadLocked is noticeThread's read with the client m. The caller
// holds listing and custody.
func (s *mailSync) noticeThreadLocked(ctx context.Context, m messaging, conversationID string) (mailThreadItem, bool, error) {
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
		row, found = s.threads[conversationID]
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
	s.threads[conversationID] = row
	item.ConversationItem = s.lineRow(item.ConversationItem)
	return item, true, nil
}

// mailSyncWithheldNotice says whether a withheld row, withheld for code, is
// a resolve or reopen notice whose check found no contradiction: its
// evidence could not be confirmed (unverified, verified_legacy), and it has
// the act and the words of a notice. A row whose signature fails (failed) or
// whose signer is not the sender it names (identity_mismatch) is what a
// forgery looks like, and a program draws it as every withheld row; a row
// that cannot be decrypted has no words to tell.
func mailSyncWithheldNotice(row awid.InboxMessage, code string) bool {
	switch awid.VerificationStatus(code) {
	case awid.Unverified, awid.VerifiedLegacy:
		return looksLikeThreadStateNotice(row, row.ConversationID)
	}
	return false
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
