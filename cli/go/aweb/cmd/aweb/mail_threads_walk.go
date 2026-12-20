package main

import (
	"context"
	"net/url"
	"strings"
	"sync"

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
// whole thread sees (applyVisibleThreadSummary): a line (isThreadLine) is not
// unread, and never the last line. It reads as little as that needs (Task
// task-hermione-86):
//   - a row needs work when it has unread mail, or its last line looks like
//     a parent line, as before (rowsToAdjust);
//   - its unread lines are counted from one walk of the reader's unread
//     inbox, read as rows (walkUnreadRows), which stops when each row's
//     unread_count is accounted for;
//   - a last line that looks like a line is replaced from the thread's
//     newest mails, read as rows, newest first, threadNewestReads threads at
//     a time;
//   - a thread is read whole, as before, when the person cannot be known
//     without it, the walk did not see all its unread mail, a mail of it is
//     encrypted (a row cannot be read), its last line is empty, or a row read
//     is a line that names neither the person as sender nor as recipient
//     (lineClass: a line between two agents).
//
// The rows are read with no identity check, as `inbox --count-only` reads
// them, and decide only what a whole read decides the same way (lineClass).
// The counts and last lines are those of the whole reads
// (TestThreadSummariesWalkMatchesWholeReads).
func adjustVisibleThreadSummaries(ctx context.Context, c messaging, resp *awid.ConversationsResponse) {
	rows := rowsToAdjust(resp)
	if len(rows) == 0 {
		return
	}
	personID := c.threadPersonID(ctx)
	if personID == "" {
		// The person may be named only by a question in the thread.
		adjustByWholeReads(ctx, c, rows)
		return
	}
	walked := walkUnreadLines(ctx, c, rows, personID, c.identity())
	var newest []int
	for i, row := range rows {
		if walkSettles(row, walked[row.ConversationID]) && threadLineKey(row.LastMessagePreview) != "" {
			newest = append(newest, i)
		}
	}
	lasts := readNewestSideBySide(ctx, c, rows, newest, personID)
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
	adjustByWholeReads(ctx, c, whole)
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

// newestRead is one thread's newest mails, read as rows; ok is false when
// they cannot settle its last line (readLastMessageRows).
type newestRead struct {
	last *lastMessageRows
	ok   bool
}

// readNewestSideBySide reads the newest mails of rows[i] for each i in which,
// threadNewestReads threads at a time. Each read writes only its own entry of
// the answer.
func readNewestSideBySide(ctx context.Context, c messaging, rows []*awid.ConversationItem, which []int, personID string) []newestRead {
	reads := make([]newestRead, len(rows))
	slots := make(chan struct{}, threadNewestReads)
	var wg sync.WaitGroup
	for _, i := range which {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() {
				<-slots
				wg.Done()
			}()
			reads[i].last, reads[i].ok = readLastMessageRows(ctx, c, rows[i].ConversationID, personID)
		}()
	}
	wg.Wait()
	return reads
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
// mail only (readConversation), not the thread's state: the row needs no
// parent, and checking who gave one can cost a read of the registry.
func adjustByWholeReads(ctx context.Context, c messaging, rows []*awid.ConversationItem) {
	reader := c.identity()
	for _, row := range rows {
		messages, err := readConversation(ctx, c, row.ConversationID)
		if err != nil {
			continue
		}
		applyVisibleThreadSummary(row, messages, c.threadPersonID(ctx), reader)
	}
}

// lineKind is what a mail, read as a row, is to a reader of its whole thread.
type lineKind int

const (
	// shown: a message, whatever else the thread holds.
	shown lineKind = iota
	// hidden: a line, whatever else the thread holds.
	hidden
	// undecided: a line that names neither the person as sender nor as
	// recipient. A whole read hides it only when the thread holds a mail of
	// the person (personInThread), which its rows need not show.
	undecided
)

// lineClass is what isThreadLine says of msg, read as a row. A row has the
// service's sender and recipient, and no verified signed fields. A whole
// read's signed sender is the row's sender (awid's signedMailFields checks
// it), and its signed recipient can name the person where the row does not,
// never the other way. So a line whose row names the person is hidden for
// both readers, a mail that is no line even in a thread with the person is
// shown for both, and any other line is undecided.
func lineClass(msg awid.InboxMessage, personID string) lineKind {
	switch {
	case isThreadLine(msg, personID, false):
		return hidden
	case isThreadLine(msg, personID, true):
		return undecided
	default:
		return shown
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
	// undecided: an unread row of it is a line that lineClass cannot settle.
	undecided bool
}

// walkUnreadLines counts, for each row with unread mail, its unread mails and
// the lines among them, from one walk of the reader's unread inbox. It stops
// when each row's unread_count is accounted for. A thread that is not in the
// answer, or with fewer unread mails than its row says, was not all seen; on
// an error nothing is.
func walkUnreadLines(ctx context.Context, c messaging, rows []*awid.ConversationItem, personID string, reader threadIdentity) map[string]*unreadLines {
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
			case hidden:
				counted.hidden++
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

// lastMessageRows is what the newest mails of a thread say of its last line.
type lastMessageRows struct {
	// lastIsLine: the thread's last mail is a line that a reader hides.
	lastIsLine bool
	// message is the newest mail that is no such line; nil when every mail is
	// one.
	message *awid.InboxMessage
}

// readLastMessageRows reads a thread's mail as rows, newest first, in pages
// of 50, until its newest mail that a reader does not hide. ok is false when
// it cannot settle the last line that way: the thread cannot be read, or a
// row on the way is encrypted or undecided (lineClass).
func readLastMessageRows(ctx context.Context, c messaging, conversationID, personID string) (*lastMessageRows, bool) {
	cursor := ""
	seen := map[string]bool{}
	out := &lastMessageRows{}
	first := true
	for {
		path := "/v1/messages/conversations/" + url.PathEscape(conversationID) + "?limit=50&order=desc"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		var page awid.InboxResponse
		if err := c.Get(ctx, path, &page); err != nil {
			return nil, false
		}
		for i := range page.Messages {
			msg := page.Messages[i]
			if awid.StoredRowEncrypted(msg.ContentMode, msg.MessageVersion, msg.Encrypted) {
				return nil, false
			}
			switch lineClass(msg, personID) {
			case undecided:
				return nil, false
			case shown:
				if !first {
					out.message = &msg
				}
				return out, true
			}
			if first {
				first = false
				out.lastIsLine = true
			}
		}
		if !page.HasMore {
			// Every mail is a line, or there is none: a whole read gives the
			// same.
			return out, true
		}
		cursor = strings.TrimSpace(page.NextCursor)
		if cursor == "" || seen[cursor] {
			return nil, false
		}
		seen[cursor] = true
	}
}
