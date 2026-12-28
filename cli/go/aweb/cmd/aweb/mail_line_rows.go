package main

import (
	"context"
	"fmt"

	"github.com/awebai/aw/aweb/awid"
)

// Rows that the client reads with no identity check (walkUnreadRows) can only
// look like lines: whether a mail counts as one needs its signature
// (lineCounts). So a count takes a row that looks like a line out only after
// it read the reader's own copy of that mail, with its identity checked, and
// that copy counts. A row whose copy cannot be read is counted: an unchecked
// row is never taken out.

// lineChecksPerThread bounds the rows of one thread that a check reads one by
// one (Client.Message) when the thread's newest checked page does not hold
// them: with more, it reads the thread whole, once, in pages of 500
// (readConversation).
const lineChecksPerThread = 4

// checkedNewestPage is how many of a thread's newest mails one checked read
// gives (readCheckedNewest). The unread rows that may be lines are most often
// among them, so most checks of a thread cost this one request.
const checkedNewestPage = 100

// mayBeLine is what a row, read with no identity check, can be to a reader of
// its whole thread.
type mayBeLine int

const (
	// shown: a message, whatever its copy and its thread say.
	shown mayBeLine = iota
	// candidate: a mail that counts as a line only when its checked copy
	// does: the person's rename, or a line whose row names the person as its
	// recipient.
	candidate
	// undecided: a line whose row names neither the person as sender nor as
	// recipient. A row's sender is its signed sender (awid's signedMailFields
	// checks it), and its signed recipient can name the person where the row
	// does not, never the other way.
	undecided
)

// lineClass is what msg, read as a row, may be (lineCounts): only a candidate
// may count, after its check.
func lineClass(msg awid.InboxMessage, personID string) mayBeLine {
	switch {
	case personID == "" || msg.DecryptError != "" || msg.ThreadAct() != nil || rowLineKey(msg) == "":
		return shown
	case isPersonSender(msg, personID):
		if isPersonRename(msg.Body) {
			return candidate
		}
		return shown
	case isPersonRecipient(msg, personID):
		return candidate
	default:
		return undecided
	}
}

// readCheckedNewest is the newest limit mails of a conversation, newest
// first, read with each mail's identity checked (MailConversationWithParams);
// more says that the conversation has older mail. A test sets it.
var readCheckedNewest = func(ctx context.Context, c messaging, conversationID string, limit int) (messages []awid.InboxMessage, more bool, err error) {
	page, err := c.MailConversationWithParams(ctx, awid.MailConversationParams{ConversationID: conversationID, Limit: limit, Order: "desc", KeepUndecryptable: true})
	if err != nil {
		return nil, false, err
	}
	return page.Messages, page.HasMore, nil
}

// fetchNewest is what readCheckedNewest reads, before its checks: the page as
// the service sent it, which says nothing about who wrote a mail. It writes no
// state of the client, so several can run at one time.
func fetchNewest(ctx context.Context, c messaging, conversationID string) (*awid.InboxResponse, error) {
	return c.UncheckedMailConversation(ctx, awid.MailConversationParams{ConversationID: conversationID, Limit: checkedNewestPage, Order: "desc"})
}

// checkNewest is readCheckedNewest of a page that fetchNewest read: it checks
// each mail's identity and reads no thread again. It can write the client's
// pins, so it runs one at a time, and it changes the page. A test sets it.
var checkNewest = func(ctx context.Context, c messaging, conversationID string, fetched *awid.InboxResponse) (messages []awid.InboxMessage, more bool, err error) {
	page, err := c.CheckMailConversation(ctx, fetched, conversationID, true)
	if err != nil {
		return nil, false, err
	}
	return page.Messages, page.HasMore, nil
}

// readCheckedMessage is the reader's own copy of the mail messageID of
// conversationID, read with its identity checked (Client.Message); found is
// false when the service gives no such mail. A test sets it.
var readCheckedMessage = func(ctx context.Context, c messaging, conversationID, messageID string) (msg awid.InboxMessage, found bool, err error) {
	resp, err := c.Message(ctx, messageID)
	if err != nil {
		return awid.InboxMessage{}, false, err
	}
	for _, m := range resp.Messages {
		if m.MessageID == messageID && m.ConversationID == conversationID {
			return m, true, nil
		}
	}
	return awid.InboxMessage{}, false, nil
}

// readCheckedConversation is the whole mail of a conversation, read with each
// mail's identity checked (readConversation). A test sets it.
var readCheckedConversation = func(ctx context.Context, c messaging, conversationID string) ([]awid.InboxMessage, error) {
	return readConversation(ctx, c, conversationID)
}

// lineChecks reads the reader's checked copies of the mails of one command's
// threads, one thread at a time. It reads each thread's newest checked page
// once for the command, when a row of the thread first needs a check; a page
// that the command already fetched (fetched) is checked, and not read again.
type lineChecks struct {
	c       messaging
	fetched map[string]*fetchedPage
	pages   map[string]*checkedPage
}

// fetchedPage is a thread's newest page as the service sent it (fetchNewest),
// or the error of its read.
type fetchedPage struct {
	page *awid.InboxResponse
	err  error
}

// checkedPage is a thread's newest checked mails by message ID; more says
// that the thread has older mail, and err that the read failed.
type checkedPage struct {
	copies map[string]awid.InboxMessage
	more   bool
	err    error
}

func newLineChecks(c messaging) *lineChecks {
	return &lineChecks{c: c, fetched: map[string]*fetchedPage{}, pages: map[string]*checkedPage{}}
}

// newestChecked is the thread's newest checked page: of the page that the
// command fetched, or else read now.
func (k *lineChecks) newestChecked(ctx context.Context, conversationID string) ([]awid.InboxMessage, bool, error) {
	fetched := k.fetched[conversationID]
	switch {
	case fetched == nil:
		return readCheckedNewest(ctx, k.c, conversationID, checkedNewestPage)
	case fetched.err != nil:
		return nil, false, fetched.err
	default:
		return checkNewest(ctx, k.c, conversationID, fetched.page)
	}
}

// copies is the reader's checked copy of each mail of rows, all of
// conversationID, by message ID: from the thread's newest checked page
// (checkedNewestPage), and for a row that the page does not hold while the
// thread has older mail, by an exact read when at most lineChecksPerThread
// rows are missing, and else by one whole read. A mail that the service does
// not give has no copy. An error says that a read failed.
func (k *lineChecks) copies(ctx context.Context, conversationID string, rows []awid.InboxMessage) (map[string]awid.InboxMessage, error) {
	page := k.pages[conversationID]
	if page == nil {
		messages, more, err := k.newestChecked(ctx, conversationID)
		page = &checkedPage{copies: map[string]awid.InboxMessage{}, more: more, err: err}
		addCopies(page.copies, conversationID, messages)
		k.pages[conversationID] = page
	}
	if page.err != nil {
		return nil, page.err
	}
	out := map[string]awid.InboxMessage{}
	var missing []awid.InboxMessage
	for _, row := range rows {
		if m, ok := page.copies[row.MessageID]; ok {
			out[row.MessageID] = m
		} else {
			missing = append(missing, row)
		}
	}
	if len(missing) == 0 || !page.more {
		return out, nil
	}
	if len(missing) > lineChecksPerThread {
		messages, err := readCheckedConversation(ctx, k.c, conversationID)
		if err != nil {
			return nil, err
		}
		whole := map[string]awid.InboxMessage{}
		addCopies(whole, conversationID, messages)
		for _, row := range missing {
			if m, ok := whole[row.MessageID]; ok {
				out[row.MessageID] = m
			}
		}
		return out, nil
	}
	for _, row := range missing {
		m, found, err := readCheckedMessage(ctx, k.c, conversationID, row.MessageID)
		if err != nil {
			return nil, err
		}
		if found {
			out[row.MessageID] = m
		}
	}
	return out, nil
}

// addCopies adds each mail of messages that is of conversationID to copies,
// by message ID, the first of a repeated one.
func addCopies(copies map[string]awid.InboxMessage, conversationID string, messages []awid.InboxMessage) {
	for _, m := range messages {
		if _, seen := copies[m.MessageID]; !seen && m.ConversationID == conversationID {
			copies[m.MessageID] = m
		}
	}
}

// threadPairs gives each conversation's pair from the conversation index
// (findConversationWithPeer, nativeThreadPair), read only when a line's count
// needs it (lineCounts), and once for each conversation and peer of a
// command: the index is asked for the conversation with the mail's other
// party. A conversation that the index does not give with that peer has no
// pair for that mail: then only the reader's own lines count
// (stateLineFromParty). A third sender's line finds no pair, and leaves the
// pair of the thread's agent to be found by its own lines.
type threadPairs struct {
	c     messaging
	known map[threadPeer][2]string
}

// threadPeer is a conversation and the other party of a mail of it.
type threadPeer struct{ conversation, peer string }

// newThreadPairs is c's lookup of pairs, empty. With known, the test gives
// the pairs itself.
func newThreadPairs(c messaging) *threadPairs {
	return &threadPairs{c: c, known: map[threadPeer][2]string{}}
}

// of is the pair of msg's thread, as lineCounts asks it.
func (p *threadPairs) of(ctx context.Context, msg awid.InboxMessage) func() [2]string {
	return func() [2]string {
		self := p.c.identity().id()
		sender, recipient := signedParentParties(msg)
		peer := sender
		if sender == self {
			peer = recipient
		}
		if peer == "" || peer == self {
			return [2]string{}
		}
		key := threadPeer{msg.ConversationID, peer}
		if pair, ok := p.known[key]; ok {
			return pair
		}
		pair := nativeThreadPair(findConversationWithPeer(ctx, p.c, msg.ConversationID, peer), msg.ConversationID, self)
		p.known[key] = pair
		return pair
	}
}

// countedLines says which of rows, all of conversationID and each a candidate
// (lineClass), count as lines: by the checked copy of each (lineChecks), with
// pair as the thread's pair. An error says that the copies could not be read:
// then no row counts as a line.
func countedLines(ctx context.Context, checks *lineChecks, conversationID string, rows []awid.InboxMessage, person string, pair func(awid.InboxMessage) func() [2]string) (map[string]bool, error) {
	copies, err := checks.copies(ctx, conversationID, rows)
	if err != nil {
		return nil, fmt.Errorf("check the lines of %s: %w", conversationID, err)
	}
	lines := map[string]bool{}
	reader := checks.c.identity()
	for _, row := range rows {
		if m, ok := copies[row.MessageID]; ok && lineCounts(m, person, pair(m), reader) {
			lines[row.MessageID] = true
		}
	}
	return lines, nil
}
