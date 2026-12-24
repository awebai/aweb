package main

import (
	"context"
	"fmt"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// readThreadsUnder reads the threads under conversationID that the agent is in,
// open or resolved, and what could not be told of them. It is the one way to
// count them (owedIn); a resolve still has its own (openChildrenOf). rows is
// the thread's own mail.
func readThreadsUnder(ctx context.Context, c messaging, conversationID string, rows []awid.InboxMessage) ([]cardThread, []untoldThing) {
	return threadsUnder(conversationID, firstMailTime(rows), func(cursor string) (*awid.ConversationsResponse, error) {
		return listMailThreads(ctx, c, childPageSize, cursor)
	}, func(page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
		return readThreads(ctx, c, page)
	})
}

// threadsUnder is the threads under conversationID, by the walk of a resolve
// (walkChildren), which goes on here to an older thread that was put under it
// later. What may be a thread under it, or an open one, and is not known to be
// is said: a thread that could not be read, one whose parent line could not be
// checked, one under it whose state could not be told whole, and what is past
// the walk's bound.
func threadsUnder(conversationID string, since time.Time, list func(cursor string) (*awid.ConversationsResponse, error), read func(*awid.ConversationsResponse) (mailThreadsAnswer, error)) ([]cardThread, []untoldThing) {
	threads, untold := []cardThread{}, []untoldThing(nil)
	pages, more, unchecked := 0, false, 0
	_, err := walkChildren(conversationID, since, true, func(cursor string) (*awid.ConversationsResponse, error) {
		page, err := list(cursor)
		if err == nil {
			pages, more = pages+1, page.NextCursor != ""
		}
		return page, err
	}, func(page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
		answer, err := read(page)
		if err != nil {
			return answer, err
		}
		for _, item := range answer.Conversations {
			state := item.Thread
			under := state.ParentConversationID == conversationID
			if under {
				threads = append(threads, cardThread{ConversationID: item.ConversationID, Title: item.Title, Resolved: state.Resolved})
			}
			if state.unread || under && state.Unknown != "" || state.ParentCheck != nil && state.ParentCheck.Status == parentCheckUnavailable {
				unchecked++
			}
		}
		return answer, nil
	})
	if err != nil {
		untold = append(untold, untoldThing{Kind: owedThread, Why: oneLineError(err)})
	} else if pages == childPages && more {
		untold = append(untold, untoldThing{Kind: owedThread, Why: fmt.Sprintf("only the %d newest threads were looked at", childPages*childPageSize)})
	}
	if unchecked > 0 {
		untold = append(untold, untoldThing{Kind: owedThread, Why: fmt.Sprintf("%d %s could not be read or checked", unchecked, plural(unchecked, "thread", "threads"))})
	}
	return threads, untold
}
