package main

import (
	"context"
	"maps"
	"slices"
	"sort"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// pagingService pages the list as the service does: the rows older than the
// last row of the page before, two a page. When a thread that arrives names is
// read, its mails are stored: they come in while the catch-up reads. When a
// list is read, those of its number are.
type pagingService struct {
	syncReaderFake
	arrives map[string][]awid.InboxMessage
	atList  map[int][]awid.InboxMessage
	lists   int
}

func (f *pagingService) ListConversationsWithParams(_ context.Context, p awid.ConversationListParams) (*awid.ConversationsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rows := map[string]*awid.ConversationItem{}
	for _, mail := range f.mails {
		row := rows[mail.ConversationID]
		if row == nil {
			row = &awid.ConversationItem{ConversationType: "mail", ConversationID: mail.ConversationID, FirstMessageID: mail.MessageID}
			rows[mail.ConversationID] = row
		}
		row.LastMessageAt = max(row.LastMessageAt, mail.CreatedAt)
	}
	var all []awid.ConversationItem
	for _, row := range rows {
		if p.Cursor == "" || row.LastMessageAt < p.Cursor {
			all = append(all, *row)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].LastMessageAt > all[j].LastMessageAt })
	page := &awid.ConversationsResponse{QuietLinesExcluded: true}
	if len(all) > 2 {
		page.NextCursor = all[1].LastMessageAt
		all = all[:2]
	}
	page.Conversations = all
	f.lists++
	f.mails = append(f.mails, f.atList[f.lists]...)
	return page, nil
}

func (f *pagingService) MailConversationWithParams(ctx context.Context, p awid.MailConversationParams) (*awid.InboxResponse, error) {
	resp, err := f.syncReaderFake.MailConversationWithParams(ctx, p)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mails = append(f.mails, f.arrives[p.ConversationID]...)
	delete(f.arrives, p.ConversationID)
	return resp, err
}

// No mail that comes in while a catch-up reads is lost: after the next
// catch-up, each mail of the service has its line. The process reads no more
// of the list than it needs for it.
func TestMailSyncCatchUpLosesNoMailThatComesMeanwhile(t *testing.T) {
	at := func(id, conversationID string, minute int) awid.InboxMessage {
		return syncMailAt(id, conversationID, minute, awid.Verified)
	}
	// Three pages: recent and still, works and waits, more. The top read
	// again takes two, because its two rows fill the first.
	const quietMore = "e5555555-2222-4333-8444-555555555555"
	five := func() []awid.InboxMessage {
		return []awid.InboxMessage{
			at("more-1", quietMore, 0), at("waits-1", quietWaits, 5), at("waits-2", quietWaits, 6),
			at("works-1", quietWorks, 10), at("still-1", quietStill, 30), at("recent-1", quietRecent, 31),
		}
	}
	for name, c := range map[string]struct {
		mails   []awid.InboxMessage
		arrives map[string][]awid.InboxMessage
		atList  map[int][]awid.InboxMessage
		// cursor is the minute of the first catch-up's cursor; lists, how
		// many pages of the list it read, those of the top again among them.
		cursor, lists int
	}{
		"nothing": {mails: five(), cursor: 31, lists: 5},
		"nothing, in one page": {
			mails: []awid.InboxMessage{at("still-1", quietStill, 30), at("recent-1", quietRecent, 31)}, cursor: 31, lists: 1,
		},
		"a mail in a thread of a later page, which moves above the page to come": {
			mails:   five(),
			arrives: map[string][]awid.InboxMessage{quietRecent: {at("waits-3", quietWaits, 32)}},
			cursor:  31, lists: 6,
		},
		"a mail in a thread that was read, and a later one in a thread that is not": {
			mails:   []awid.InboxMessage{at("still-1", quietStill, 30), at("recent-1", quietRecent, 31)},
			arrives: map[string][]awid.InboxMessage{quietRecent: {at("recent-2", quietRecent, 32), at("still-2", quietStill, 36)}},
			cursor:  31, lists: 1,
		},
		"threads that move again while the top is read again": {
			mails:   five(),
			arrives: map[string][]awid.InboxMessage{quietRecent: {at("more-2", quietMore, 32), at("recent-2", quietRecent, 33), at("still-2", quietStill, 34)}},
			// The third list is the first page of the top read again.
			atList: map[int][]awid.InboxMessage{3: {at("more-3", quietMore, 35)}},
			cursor: 31, lists: 8,
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, out, _ := testSync()
			src := &pagingService{syncReaderFake: syncReaderFake{mails: c.mails}, arrives: c.arrives, atList: c.atList}
			s.dueReplay()
			if err := s.catchUp(t.Context(), src); err != nil {
				t.Fatal(err)
			}
			if got, _ := parseSyncCursor(s.cursor, s.scope); !got.Equal(syncTime(syncTestTime(c.cursor))) {
				t.Errorf("the cursor is at %s; want minute %d", got, c.cursor)
			}
			if src.lists != c.lists {
				t.Errorf("the catch-up read %d lists; want %d", src.lists, c.lists)
			}
			if err := s.catchUp(t.Context(), src); err != nil {
				t.Fatal(err)
			}
			printed := mailTexts(out)
			for _, mail := range src.mails {
				if printed[mail.MessageID] == "" {
					t.Errorf("after two catch-ups the mail %s has no line; %v have one", mail.MessageID, slices.Sorted(maps.Keys(printed)))
				}
			}
		})
	}
}
