package main

import (
	"context"
	"strings"

	"github.com/awebai/aw/aweb/awid"
)

// threadWalkPages bounds the walk of the unread inbox for one page of
// threads: 10 pages of 200 rows. A thread whose unread mail the walk did not
// all see is read whole.
const threadWalkPages = 10

// threadNewestReads is how many threads' newest mails are read at the same
// time (Task task-hermione-86: the expert's yes of 19 December 2026; many
// threads end with a line, such as a points update). Only these reads run
// side by side. They check no sender and write no state of the client
// (TestThreadNewestReadsCheckNoSenderAndWriteNothing); a whole read, which
// checks each mail's sender, stays one at a time.
const threadNewestReads = 8

// adjustVisibleThreadSummaries gives each row of plain `aweb mail threads`
// (without --state) the unread count and the last line that a reader of the
// whole thread sees (applyVisibleThreadSummary): a line (lineCounts) is not
// unread, and never the last line. It reads as little as that needs (Task
// task-hermione-86):
//   - a row needs work when it has unread mail, or its last line looks like
//     a parent line, as before (rowsToAdjust);
//   - its unread lines are counted from one walk of the reader's unread
//     inbox, read as rows (walkUnreadRows), which stops when each row's
//     unread_count is accounted for;
//   - a thread with an unread row or a last line that may be a line has its
//     newest mails read once, threadNewestReads threads at a time, with no
//     identity check (fetchNewestSideBySide);
//   - a last line that looks like a line is replaced from that page, read as
//     rows, newest first;
//   - a row that may be a line (lineClass: candidate) is taken as one only
//     when the reader's checked copy of its mail counts as a line
//     (lineCounts, by the row's pair): the same page, checked after the
//     side-by-side reads, one thread at a time (lineChecks);
//   - a thread is read whole, as before, when the person cannot be known
//     without it, the walk did not see all its unread mail, a mail of it is
//     encrypted (a row cannot be read), its last line is empty, a row read
//     is a line that names neither the person as sender nor as recipient
//     (lineClass: undecided), more than lineChecksPerThread of its newest rows
//     may be lines before its last message, or a check cannot be read. With
//     no person, nothing is a line, and no thread is read.
//
// The rows are read with no identity check, as `inbox --count-only` reads
// them: a row alone decides only that a mail is a message. The counts and
// last lines are those of the whole reads
// (TestThreadSummariesWalkMatchesWholeReads).
func adjustVisibleThreadSummaries(ctx context.Context, c messaging, resp *awid.ConversationsResponse) {
	rows := rowsToAdjust(resp)
	if len(rows) == 0 {
		return
	}
	personID := c.threadPersonID(ctx)
	if personID == "" {
		// With no person, nothing is a line (threadLines): the rows stay as
		// the service gives them.
		return
	}
	checks := newLineChecks(c)
	walked := walkUnreadLines(ctx, c, rows, personID, c.identity(), resp.QuietLinesExcluded)
	// A row that the walk does not settle has its thread read whole below, and
	// needs no other read.
	var settled []*awid.ConversationItem
	for _, row := range rows {
		if walkSettles(row, walked[row.ConversationID]) {
			settled = append(settled, row)
		}
	}
	fetchNewestSideBySide(ctx, checks, settled, walked)
	// The rows of each last line are taken before a check changes their page.
	lasts := make([]newestRead, len(rows))
	for i, row := range rows {
		if fetched := checks.fetched[row.ConversationID]; fetched != nil && fetched.err == nil && threadLineKey(row.LastMessagePreview) != "" {
			lasts[i].rows, lasts[i].ok = lastMessageRowsOf(fetched.page, personID)
		}
	}
	checkUnreadLines(ctx, checks, settled, walked, personID)
	for i, row := range rows {
		if lasts[i].ok && walkSettles(row, walked[row.ConversationID]) {
			lasts[i].last, lasts[i].ok = settleLastMessage(ctx, checks, row, lasts[i].rows, personID)
		}
	}
	var whole []*awid.ConversationItem
	for i, row := range rows {
		counted := walked[row.ConversationID]
		if !walkSettles(row, counted) {
			whole = append(whole, row)
			continue
		}
		var last *lastMessageRows
		if threadLineKey(row.LastMessagePreview) != "" {
			if !lasts[i].ok {
				whole = append(whole, row)
				continue
			}
			last = lasts[i].last
		}
		if counted != nil {
			subtractHiddenUnread(row, counted.hidden)
		}
		if last != nil && last.lastIsLine {
			setLastMessage(row, last.message)
		}
	}
	adjustByWholeReads(ctx, c, whole, resp.QuietLinesExcluded)
}

// walkSettles reports whether what the walk counted of row's unread mail
// settles its unread count. When it does not, the caller reads the thread
// whole.
func walkSettles(row *awid.ConversationItem, counted *unreadLines) bool {
	if row.UnreadCount > 0 {
		if counted == nil || counted.unread < row.UnreadCount || counted.unreadable {
			return false
		}
		if strings.TrimSpace(row.LastMessagePreview) == "" {
			// An encrypted last mail has no preview, and may be a line.
			return false
		}
	}
	return counted == nil || !counted.undecided
}

// newestRead is what one thread's newest page says of its last line: its rows
// (lastMessageRowsOf), and then what their checks settle (settleLastMessage);
// ok is false when they cannot settle it.
type newestRead struct {
	rows []awid.InboxMessage
	last *lastMessageRows
	ok   bool
}

// fetchNewestSideBySide reads, threadNewestReads threads at a time, the newest
// page of each thread of rows that has an unread row or a last line that may
// be a line. It is that thread's one read: its last line is taken from the
// page, and checks checks the same page.
func fetchNewestSideBySide(ctx context.Context, checks *lineChecks, rows []*awid.ConversationItem, walked map[string]*unreadLines) {
	var which []string
	for _, row := range rows {
		counted := walked[row.ConversationID]
		if threadLineKey(row.LastMessagePreview) != "" || (counted != nil && len(counted.candidates) > 0) {
			which = append(which, row.ConversationID)
		}
	}
	pages := make([]fetchedPage, len(which))
	sideBySide(len(which), threadNewestReads, func(i int) {
		pages[i].page, pages[i].err = fetchNewest(ctx, checks.c, which[i])
	})
	for i, conversationID := range which {
		checks.fetched[conversationID] = &pages[i]
	}
}

// rowsToAdjust are the rows of a page that plain `mail threads` adjusts:
// those with unread mail, and those whose last line looks like a parent line.
// A read thread whose last mail is another line keeps that line here, as it
// did before the other lines were hidden (TestThreadSummariesAddNoRead).
func rowsToAdjust(resp *awid.ConversationsResponse) []*awid.ConversationItem {
	var rows []*awid.ConversationItem
	for i := range resp.Conversations {
		thread := &resp.Conversations[i]
		if thread.ConversationID == "" {
			continue
		}
		if _, looksLikeParent := parentLine(thread.LastMessagePreview); !looksLikeParent && thread.UnreadCount == 0 {
			continue
		}
		rows = append(rows, thread)
	}
	return rows
}

// adjustByWholeReads is the whole read of each row's thread, one after
// another: what plain `mail threads` did for each row before the walk, and
// what it still does for a row that the walk cannot settle. It reads the
// mail only (readCheckedConversation), not the thread's state: the row needs no
// parent, and checking who gave one can cost a read of the registry.
func adjustByWholeReads(ctx context.Context, c messaging, rows []*awid.ConversationItem, quietExcluded bool) {
	reader := c.identity()
	for _, row := range rows {
		messages, err := readCheckedConversation(ctx, c, row.ConversationID)
		if err != nil {
			continue
		}
		pair := nativeThreadPair(row, row.ConversationID, reader.id())
		applyVisibleThreadSummary(row, messages, threadLines(c.threadPersonID(ctx), pair, reader), reader, quietExcluded)
	}
}

// subtractHiddenUnread takes hidden unread lines from a row's unread count,
// as applyVisibleThreadSummary does.
func subtractHiddenUnread(row *awid.ConversationItem, hidden int) {
	if hidden <= 0 {
		return
	}
	if row.UnreadCount > hidden {
		row.UnreadCount -= hidden
	} else {
		row.UnreadCount = 0
	}
}

// setLastMessage makes last, or nothing when it is nil, a row's last line,
// as applyVisibleThreadSummary does.
func setLastMessage(row *awid.ConversationItem, last *awid.InboxMessage) {
	if last == nil {
		row.LastMessagePreview = ""
		return
	}
	row.LastMessageAt = last.CreatedAt
	row.LastMessageFrom = firstNonEmpty(last.FromAlias, last.FromAddress, last.FromStableID, last.FromDID)
	row.LastMessagePreview = strings.TrimSpace(last.Body)
}

// unreadLines is what the walk saw of one thread's unread mail.
type unreadLines struct {
	unread, hidden int
	// unreadable: a row of it is encrypted, so the walk cannot tell a line.
	unreadable bool
	// undecided: an unread row of it is a line that its row cannot settle
	// (lineClass), or its checks could not settle.
	undecided bool
	// candidates are its unread rows that may be lines, checked after the
	// walk (checkUnreadLines).
	candidates []awid.InboxMessage
}

// walkUnreadLines counts, for each row with unread mail, its unread mails and
// the lines among them, from one walk of the reader's unread inbox. It stops
// when each row's unread_count is accounted for. A thread that is not in the
// answer, or with fewer unread mails than its row says, was not all seen; on
// an error nothing is. With quietExcluded, the list's quiet_lines_excluded, an
// unread typed line is one that the service counts: it stays counted, as in
// applyVisibleThreadSummary.
func walkUnreadLines(ctx context.Context, c messaging, rows []*awid.ConversationItem, personID string, reader threadIdentity, quietExcluded bool) map[string]*unreadLines {
	want := map[string]int{}
	for _, row := range rows {
		if row.UnreadCount > 0 {
			want[row.ConversationID] = row.UnreadCount
		}
	}
	walked := map[string]*unreadLines{}
	if len(want) == 0 {
		return walked
	}
	left := len(want)
	_, err := walkUnreadRows(ctx, c.Client, threadWalkPages, func(msg awid.InboxMessage) bool {
		need, ok := want[msg.ConversationID]
		if !ok {
			return true
		}
		counted := walked[msg.ConversationID]
		if counted == nil {
			counted = &unreadLines{}
			walked[msg.ConversationID] = counted
		}
		counted.unread++
		if awid.StoredRowEncrypted(msg.ContentMode, msg.MessageVersion, msg.Encrypted) {
			counted.unreadable = true
		} else if msg.ReadAt == nil && !isMessageFrom(msg, reader) {
			switch lineClass(msg, personID) {
			case candidate:
				if _, source := typedThreadLine(msg); quietExcluded && source == lineTyped {
					break
				}
				counted.candidates = append(counted.candidates, msg)
			case undecided:
				counted.undecided = true
			}
		}
		if counted.unread == need {
			left--
		}
		return left > 0
	})
	if err != nil {
		return map[string]*unreadLines{}
	}
	return walked
}

// checkUnreadLines counts, for each thread that the walk saw, the candidates
// whose checked copy counts as a line (countedLines, by the row's pair), one
// thread after another. A thread whose checks cannot be read is undecided: its
// whole read settles it.
func checkUnreadLines(ctx context.Context, checks *lineChecks, rows []*awid.ConversationItem, walked map[string]*unreadLines, personID string) {
	self := checks.c.identity().id()
	for _, row := range rows {
		counted := walked[row.ConversationID]
		if counted == nil || len(counted.candidates) == 0 || counted.undecided || counted.unreadable {
			continue
		}
		pair := nativeThreadPair(row, row.ConversationID, self)
		lines, err := countedLines(ctx, checks, row.ConversationID, counted.candidates, personID, func(awid.InboxMessage) func() [2]string {
			return func() [2]string { return pair }
		})
		if err != nil {
			counted.undecided = true
			continue
		}
		counted.hidden = len(lines)
	}
}

// lastMessageRows is what the newest mails of a thread say of its last line.
type lastMessageRows struct {
	// lastIsLine: the thread's last mail is a line that a reader hides.
	lastIsLine bool
	// message is the newest mail that is no such line; nil when every mail is
	// one.
	message *awid.InboxMessage
}

// lastMessageRowsOf gives the rows of page, a thread's newest mails as the
// service sent them (fetchNewest), newest first, until its newest mail that is
// a message by its row alone (lineClass: shown), that one included. ok is
// false when they cannot settle the last line: a row on the way is encrypted
// or undecided, more than lineChecksPerThread rows on the way would need a
// check, or the page ends before a message while the thread has older mail. It
// checks no sender: settleLastMessage checks the rows that may be lines.
func lastMessageRowsOf(page *awid.InboxResponse, personID string) (rows []awid.InboxMessage, ok bool) {
	checks := 0
	for _, msg := range page.Messages {
		if awid.StoredRowEncrypted(msg.ContentMode, msg.MessageVersion, msg.Encrypted) {
			return nil, false
		}
		rows = append(rows, msg)
		switch lineClass(msg, personID) {
		case undecided:
			return nil, false
		case shown:
			return rows, true
		}
		if checks++; checks > lineChecksPerThread {
			return nil, false
		}
	}
	// Every mail may be a line, or there is none.
	return rows, !page.HasMore
}

// settleLastMessage is what newest, a thread's newest rows
// (readLastMessageRows), say of its last line, once the reader's checked copy
// of each row that may be a line was read (lineChecks): newest first, a row
// is a line while its copy counts (lineCounts, by the row's pair). ok is
// false when the copies cannot be read.
func settleLastMessage(ctx context.Context, checks *lineChecks, row *awid.ConversationItem, newest []awid.InboxMessage, personID string) (*lastMessageRows, bool) {
	reader := checks.c.identity()
	pair := nativeThreadPair(row, row.ConversationID, reader.id())
	var candidates []awid.InboxMessage
	for _, msg := range newest {
		if lineClass(msg, personID) == candidate {
			candidates = append(candidates, msg)
		}
	}
	copies := map[string]awid.InboxMessage{}
	if len(candidates) > 0 {
		var err error
		if copies, err = checks.copies(ctx, row.ConversationID, candidates); err != nil {
			return nil, false
		}
	}
	out := &lastMessageRows{}
	for i, msg := range newest {
		if lineClass(msg, personID) == candidate {
			if copied, found := copies[msg.MessageID]; found && lineCounts(copied, personID, func() [2]string { return pair }, reader) {
				if i == 0 {
					out.lastIsLine = true
				}
				continue
			}
		}
		if i > 0 && out.lastIsLine {
			out.message = &newest[i]
		}
		return out, true
	}
	// Every mail is a line, or there is none: a whole read gives the same.
	return out, true
}
