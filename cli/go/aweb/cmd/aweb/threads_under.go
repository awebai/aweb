package main

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// readThreadsUnder reads the threads of the agent back to when root began, and
// counts each (countedThreadOf): root first, then what was read, whether it is
// under root or not, as a thread that is not can hold root's Task
// (threadTree.holder). It is the one way to count the threads under a thread;
// a resolve where threads do not close by themselves still has its own
// (openChildrenOf), which reads the threads the same way (threadCounts). It
// leaves out a thread that the person is not in, when they are in root's: the
// app sees none of those. newest is the first page of the agent's threads. The
// parents of what was read are the third answer.
func readThreadsUnder(ctx context.Context, c messaging, root *countedThread, person string, withPerson bool, newest func() (*awid.ConversationsResponse, error)) ([]*countedThread, []untoldThing, map[string]string) {
	counts := newThreadCounts(c, person, root.id, root.parent)
	defer counts.save()
	self := c.identity().id()
	threads, untold := threadsUnder(root, counts.noted(func(cursor string) (*awid.ConversationsResponse, error) {
		if cursor != "" {
			return listMailThreads(ctx, c, childPageSize, cursor)
		}
		page, err := newest()
		if err == nil {
			readEncryptedThreadTitles(ctx, c, page)
		}
		return page, err
	}), func(page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
		if withPerson {
			theirs := *page
			theirs.Conversations = slices.DeleteFunc(slices.Clone(page.Conversations), func(row awid.ConversationItem) bool { return withoutPerson(row, person, self) })
			page = &theirs
		}
		return counts.count(ctx, page)
	}, func(item mailThreadItem) *countedThread {
		if withPerson && !item.withPerson {
			return nil
		}
		return item.counted
	})
	for _, thread := range threads[1:] {
		if thread.parent == root.id && counts.loops(ctx, thread.id, root.id) {
			thread.parent = ""
		}
	}
	return threads, untold, counts.parents
}

// threadsUnder is root and the threads that were read around it, by the walk of
// a resolve (walkChildren), which goes on here to an older thread that was put
// under root later. When a thread under root began before root did, the walk is
// made again back to that time: a thread under that one can be older than root
// too. What may be a thread under root, and is not known to be, is said: a
// thread that could not be read, one whose parent line could not be checked,
// and what is past the walk's bound.
func threadsUnder(root *countedThread, list func(cursor string) (*awid.ConversationsResponse, error), read func(*awid.ConversationsResponse) (mailThreadsAnswer, error), count func(mailThreadItem) *countedThread) ([]*countedThread, []untoldThing) {
	threads, untold := []*countedThread{root}, []untoldThing(nil)
	pages, seen, unchecked := map[string]*awid.ConversationsResponse{}, map[string]bool{root.id: true}, 0
	for since := root.began; ; {
		walked, more := 0, false
		_, err := walkChildren(root.id, since, true, func(cursor string) (*awid.ConversationsResponse, error) {
			page := pages[cursor]
			if page == nil {
				var err error
				if page, err = list(cursor); err != nil {
					return nil, err
				}
				pages[cursor] = page
			}
			walked, more = walked+1, page.NextCursor != ""
			return page, nil
		}, func(page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
			fresh := &awid.ConversationsResponse{Conversations: slices.DeleteFunc(slices.Clone(page.Conversations), func(item awid.ConversationItem) bool { return seen[item.ConversationID] })}
			if len(fresh.Conversations) == 0 {
				return mailThreadsAnswer{}, nil
			}
			answer, err := read(fresh)
			if err != nil {
				return answer, err
			}
			for _, item := range answer.Conversations {
				seen[item.ConversationID] = true
				if item.Thread.unread || item.Thread.ParentCheck != nil && item.Thread.ParentCheck.Status == parentCheckUnavailable {
					unchecked++
				}
				if item.Thread.unread {
					continue
				}
				if thread := count(item); thread != nil {
					threads = append(threads, thread)
				}
			}
			return answer, nil
		})
		oldest := oldestUnder(root, threads)
		if err == nil && walked < childPages && !since.IsZero() && oldest.Before(since) {
			since = oldest
			continue
		}
		if err != nil {
			untold = append(untold, untoldThing{Kind: owedThread, Why: untoldWhy(err)})
		} else if walked == childPages && more {
			untold = append(untold, untoldThing{Kind: owedThread, Why: fmt.Sprintf("only the %d newest threads were looked at", childPages*childPageSize)})
		}
		break
	}
	if unchecked > 0 {
		untold = append(untold, untoldThing{Kind: owedThread, Why: fmt.Sprintf("%d %s could not be read or checked", unchecked, plural(unchecked, "thread", "threads"))})
	}
	return threads, untold
}

// oldestUnder is when the oldest of root and the threads under it, at any
// depth, began.
func oldestUnder(root *countedThread, threads []*countedThread) time.Time {
	tree, seen, oldest := threadTree{threads: threads}, map[string]bool{}, root.began
	var visit func(id string)
	visit = func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		for _, child := range tree.under(id) {
			if !child.began.IsZero() && child.began.Before(oldest) {
				oldest = child.began
			}
			visit(child.id)
		}
	}
	visit(root.id)
	return oldest
}
