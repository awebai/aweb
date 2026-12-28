package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// startedThread is a mail thread whose first mail is the reader's own.
type startedThread struct {
	ConversationID string `json:"conversation_id"`
	// Subject is the first mail's: the thread's title when it was started.
	Subject   string `json:"subject"`
	StartedAt string `json:"started_at"`
}

// startedThreads is `mail threads --started`: every one of them, the oldest
// first. An empty list says that the reader started none.
type startedThreads struct {
	Threads []startedThread `json:"threads"`
}

// startedThreadsPage is how many threads each read of the list asks for.
const startedThreadsPage = 100

// listStartedThreads reads every page of the service's list, and the first
// mail of each thread. It gives a whole list or an error, never a part: a
// script that finds no thread opens one, so a thread that could not be read
// must not look like none. A program's seat gets only the threads with its
// person, which are the ones it may send into. It marks nothing read.
func listStartedThreads(ctx context.Context, c messaging) (startedThreads, error) {
	none := startedThreads{}
	program, person := programSeatAt(c.Home.Root) != nil, ""
	if program {
		var err error
		if person, err = programPerson(ctx, c); err != nil {
			return none, err
		}
	}
	started := []startedThread{}
	cursor, seen, cursors := "", map[string]bool{}, map[string]bool{}
	for {
		page, err := listMailThreadRows(ctx, c, startedThreadsPage, cursor)
		if err != nil {
			return none, fmt.Errorf("the list of your threads could not be read, so which you started is not known: %w", err)
		}
		for _, row := range page.Conversations {
			id := strings.TrimSpace(row.ConversationID)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			first, err := startOfThread(ctx, c, id)
			if err != nil {
				return none, fmt.Errorf("the first mail of the thread %s could not be read, so which threads you started is not known: %w", id, err)
			}
			if first == nil || program && !startedWith(*first, person) {
				continue
			}
			started = append(started, startedThread{ConversationID: id, Subject: first.Subject, StartedAt: first.CreatedAt})
		}
		if cursor = strings.TrimSpace(page.NextCursor); cursor == "" {
			break
		}
		if cursors[cursor] {
			return none, fmt.Errorf("the list of your threads could not be read, so which you started is not known: %w", errInvalidContinuation)
		}
		cursors[cursor] = true
	}
	sort.SliceStable(started, func(i, j int) bool {
		a, errA := time.Parse(time.RFC3339Nano, started[i].StartedAt)
		b, errB := time.Parse(time.RFC3339Nano, started[j].StartedAt)
		if errA != nil || errB != nil {
			return started[i].StartedAt < started[j].StartedAt
		}
		return a.Before(b)
	})
	return startedThreads{Threads: started}, nil
}

// startOfThread is the first mail of conversationID when it is the reader's
// own, by its checked signature, or nil when somebody else started the thread.
// A mail that names the reader as its sender and fails that check is an error:
// whether the reader wrote it is not known.
func startOfThread(ctx context.Context, c messaging, conversationID string) (*awid.InboxMessage, error) {
	page, err := c.MailConversationWithParams(ctx, awid.MailConversationParams{
		ConversationID: conversationID, Limit: 1, Order: "asc", KeepUndecryptable: true})
	if err != nil {
		return nil, err
	}
	if len(page.Messages) == 0 {
		return nil, errors.New("the service gave no mail of it")
	}
	first := page.Messages[0]
	if first.ConversationID != conversationID {
		return nil, errors.New("the service gave a mail of another thread")
	}
	if !isMessageFrom(first, c.identity()) {
		return nil, nil
	}
	if first.VerificationStatus != awid.Verified && first.VerificationStatus != awid.VerifiedCustodial {
		return nil, fmt.Errorf("the signature of its first mail could not be checked (%s)", first.VerificationStatus)
	}
	return &first, nil
}

func formatStartedThreads(v any) string {
	threads := v.(startedThreads).Threads
	if len(threads) == 0 {
		return "You started no mail thread.\n"
	}
	var sb strings.Builder
	for _, thread := range threads {
		title := termtext.Line(strings.TrimSpace(thread.Subject))
		if title == "" {
			title = "(untitled)"
		}
		fmt.Fprintf(&sb, "- %s\n  Started: %s\n  Conversation ID: %s\n", title,
			termtext.Line(threadActivityTime(thread.StartedAt)), termtext.Line(thread.ConversationID))
	}
	return sb.String()
}
