package awid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// mailChangeLifetime is how long one generation of the stream lives before it
// is renewed. A variable only so that tests can shorten it.
var mailChangeLifetime = 300 * time.Second

const (
	mailHistoryPage   = 100
	mailChangeBytes   = 1 << 20
	mailRecentIDs     = 10_000
	mailChangeBackoff = time.Minute
)

// MailChange is a passive hint about an exact row. It carries no message
// content or authority to read the row.
type MailChange struct {
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
	RecipientKey   string `json:"recipient_key"`
	Seq            int64  `json:"seq"`
	Cursor         string `json:"cursor"`
}

// OpenMailChanges opens the optional participant stream using this client's
// selected service and standing credential, resuming after an opaque cursor.
func (c *Client) OpenMailChanges(ctx context.Context, deadline time.Time, after string) (*SSEStream, error) {
	return c.openMailChanges(ctx, deadline, after, nil)
}

// openMailChanges is OpenMailChanges with heard called after every read of
// the connection that returned bytes: a change, or the server's heartbeat
// comment, which never becomes an event.
func (c *Client) openMailChanges(ctx context.Context, deadline time.Time, after string, heard func()) (*SSEStream, error) {
	path := "/v1/messages/changes?deadline=" + urlQueryEscape(deadline.UTC().Format(time.RFC3339)) +
		"&after=" + urlQueryEscape(after)
	resp, err := c.openStream(ctx, path)
	if err != nil {
		return nil, err
	}
	return NewSSEStream(struct {
		io.Reader
		io.Closer
	}{io.LimitReader(&observedBody{ReadCloser: resp.Body, onRead: heard}, mailChangeBytes), resp.Body}), nil
}

// WatchMailChanges keeps one selected person's local copy current using the
// participant stream and ordinary verified reads. apply must commit a row
// idempotently by message ID in this service/person/team scope, including
// across process restarts. It must not acknowledge mail. The callbacks run
// serially. Checkpoint receives the new cursor only after its message was
// applied or the server recorded progress with no more visible messages.
// The caller persists the cursor with its local copy and gives it back as
// after when starting a new watch. An incomplete checkpoint cannot advance.
// Replace the watch when the selected membership or credential changes.
//
// apply also receives each row that cannot be trusted for good: a row whose
// VerificationStatus is not Verified or VerifiedCustodial, or that carries a
// DecryptError. Record it as such, by message ID, and never present its
// content as the sender's; the watch then goes on past it, so one such row
// cannot stop the mail after it. A row whose verification is only stale for
// now (VerificationStale: the evidence could not be read) is not applied, and
// the watch retries it, waiting longer after each attempt that moved nothing.
func (c *Client) WatchMailChanges(ctx context.Context, after string, apply func(context.Context, InboxMessage) error, checkpoint func(cursor string, incomplete bool) error) error {
	return c.WatchMailChangesWith(ctx, after, apply, checkpoint, MailWatchHooks{})
}

// MailWatchHooks are the calls of a mail watch beyond its mail and its
// checkpoints. Each is called on the watch's goroutine, and may be nil.
type MailWatchHooks struct {
	// Replay is called before the watch reads the whole mail history again:
	// the service could not serve the cursor (none, too old, or reset), so
	// every mail of the person's threads that this watch has not applied
	// comes through apply, and the next complete checkpoint ends it.
	Replay func() error
	// Heard is called after every read of the stream that returned bytes,
	// the server's heartbeat included: a caller that reports liveness learns
	// from it that the server is there.
	Heard func()
}

// WatchMailChangesWith is WatchMailChanges with hooks.
func (c *Client) WatchMailChangesWith(ctx context.Context, after string, apply func(context.Context, InboxMessage) error, checkpoint func(cursor string, incomplete bool) error, hooks MailWatchHooks) error {
	replay, heard := hooks.Replay, hooks.Heard
	// Keep an overlap cache for this selected scope even across renewals.
	// The caller's idempotent commit remains authoritative after eviction
	// or a process restart.
	recent := make(map[string]struct{}, mailRecentIDs)
	order := make([]string, mailRecentIDs)
	next := 0
	applyRecent := func(ctx context.Context, row InboxMessage) error {
		if _, seen := recent[row.MessageID]; seen {
			return nil
		}
		if err := apply(ctx, row); err != nil {
			return err
		}
		delete(recent, order[next])
		order[next] = row.MessageID
		recent[row.MessageID] = struct{}{}
		next = (next + 1) % len(order)
		return nil
	}
	delay := time.Second
	for ctx.Err() == nil {
		if err := checkpoint(after, true); err != nil {
			return err
		}
		before := after
		opened, planned, err := c.watchMailChangesOnce(ctx, &after, applyRecent, checkpoint, replay, heard)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var authority *AgentEventStreamClosedError
		var api *APIError
		var applyErr *mailChangeApplyError
		if errors.As(err, &applyErr) ||
			(errors.As(err, &authority) && authority.Event != "verification_unavailable") ||
			(errors.As(err, &api) && (api.StatusCode == http.StatusUnauthorized || api.StatusCode == http.StatusForbidden || api.StatusCode == http.StatusNotFound)) {
			return err
		}
		// A generation that moved the cursor, or that ended when its lifetime
		// did, renews after a second; one that keeps failing in place backs
		// off.
		if opened && (after != before || planned) {
			delay = time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		delay = min(delay*2, mailChangeBackoff)
	}
	return ctx.Err()
}

type mailChangeApplyError struct{ error }

func (e *mailChangeApplyError) Unwrap() error { return e.error }

// watchMailChangesOnce runs one generation of the stream. planned reports
// that it ended as generations do: the server closed the stream, or this
// generation reached its own deadline, which is when the server closes it
// too, while ctx goes on.
func (c *Client) watchMailChangesOnce(
	ctx context.Context,
	after *string,
	apply func(context.Context, InboxMessage) error,
	checkpoint func(string, bool) error,
	replay func() error,
	heard func(),
) (opened, planned bool, err error) {
	deadline := time.Now().Add(mailChangeLifetime)
	generation, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	defer func() {
		planned = ctx.Err() == nil && (errors.Is(err, io.EOF) || errors.Is(generation.Err(), context.DeadlineExceeded))
	}()
	opened, err = c.watchMailGeneration(generation, after, apply, checkpoint, replay, heard)
	return opened, false, err
}

func (c *Client) watchMailGeneration(
	generation context.Context,
	after *string,
	apply func(context.Context, InboxMessage) error,
	checkpoint func(string, bool) error,
	replay func() error,
	heard func(),
) (bool, error) {
	deadline, _ := generation.Deadline()
	stream, err := c.openMailChanges(generation, deadline, *after, heard)
	if err != nil {
		return false, err
	}
	defer stream.Close()
	first, err := stream.Next()
	if err != nil {
		return false, err
	}
	if IsAuthorityTerminalEvent(first.Event) {
		return false, &AgentEventStreamClosedError{Event: first.Event}
	}
	if first.Event != "ready" || strings.TrimSpace(first.Data) != "{}" {
		return false, errors.New("aweb: mail changes opened without ready")
	}

	for {
		event, err := stream.Next()
		if err != nil {
			return true, err
		}
		if IsAuthorityTerminalEvent(event.Event) {
			return true, &AgentEventStreamClosedError{Event: event.Event}
		}
		var cursor string
		switch event.Event {
		case "reset", "cursor":
			var position struct {
				Cursor string `json:"cursor"`
			}
			if err := parseMailChangeFrame(event.Data, &position); err != nil {
				return true, err
			}
			cursor = position.Cursor
			if event.Event == "reset" {
				if err := checkpoint(*after, true); err != nil {
					return true, &mailChangeApplyError{err}
				}
				if replay != nil {
					if err := replay(); err != nil {
						return true, &mailChangeApplyError{err}
					}
				}
				incomplete, err := c.scanMailHistory(generation, apply)
				if err != nil {
					return true, err
				}
				if incomplete {
					return true, errors.New("aweb: cannot checkpoint incomplete mail history")
				}
			}
		case "mail_change":
			var hint MailChange
			if err := parseMailChangeFrame(event.Data, &hint); err != nil ||
				!isCanonicalUUID(hint.MessageID) || !isCanonicalUUID(hint.ConversationID) ||
				!strings.HasPrefix(hint.RecipientKey, "did:") || hint.Seq < 1 {
				return true, errors.New("aweb: invalid participant mail change")
			}
			cursor = hint.Cursor
			if cursor == "" || len(cursor) > 8192 {
				return true, errors.New("aweb: invalid participant change cursor")
			}
			incomplete, err := c.applyMailHint(generation, hint, apply)
			if err != nil {
				return true, err
			}
			if incomplete {
				return true, errors.New("aweb: cannot checkpoint unverifiable mail")
			}
		default:
			return true, fmt.Errorf("aweb: unexpected participant mail event %q", event.Event)
		}
		if cursor == "" || len(cursor) > 8192 {
			return true, errors.New("aweb: invalid participant change cursor")
		}
		if err := checkpoint(cursor, false); err != nil {
			return true, &mailChangeApplyError{err}
		}
		*after = cursor
	}
}

func parseMailChangeFrame(data string, out any) error {
	dec := json.NewDecoder(strings.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("aweb: invalid participant mail frame")
	}
	return nil
}

func (c *Client) applyMailHint(ctx context.Context, hint MailChange, apply func(context.Context, InboxMessage) error) (bool, error) {
	page, err := c.Message(ctx, hint.MessageID)
	if err != nil {
		return true, err
	}
	if len(page.Messages) != 1 || page.Messages[0].MessageID != hint.MessageID {
		return true, errors.New("aweb: mail change did not match the exact message")
	}
	return applyVerifiedMail(ctx, hint.ConversationID, page.Messages[0], apply)
}

func (c *Client) scanMailHistory(ctx context.Context, apply func(context.Context, InboxMessage) error) (bool, error) {
	index := ConversationListParams{Limit: mailHistoryPage, ConversationType: "mail"}
	incomplete := false
	for {
		page, err := c.ListConversationsWithParams(ctx, index)
		if err != nil {
			return true, err
		}
		for _, thread := range page.Conversations {
			if thread.ConversationID == "" {
				// Existing standalone mail has an exact message but no thread.
				if thread.LegacyMessageID == "" {
					incomplete = true
					continue
				}
				missed, err := c.applyMailHint(ctx, MailChange{MessageID: thread.LegacyMessageID}, apply)
				if err != nil {
					return true, err
				}
				incomplete = incomplete || missed
				continue
			}
			missed, err := c.scanMailThread(ctx, thread.ConversationID, apply)
			if err != nil {
				return true, err
			}
			incomplete = incomplete || missed
		}
		if page.NextCursor == "" {
			return incomplete, nil
		}
		if page.NextCursor == index.Cursor {
			return true, errors.New("aweb: mail thread index did not advance")
		}
		index.Cursor = page.NextCursor
	}
}

func (c *Client) scanMailThread(ctx context.Context, conversationID string, apply func(context.Context, InboxMessage) error) (bool, error) {
	history := MailConversationParams{ConversationID: conversationID, Limit: mailHistoryPage, KeepUndecryptable: true}
	incomplete := false
	for {
		page, err := c.MailConversationWithParams(ctx, history)
		if err != nil {
			return true, err
		}
		for _, row := range page.Messages {
			missed, err := applyVerifiedMail(ctx, conversationID, row, apply)
			if err != nil {
				return true, err
			}
			incomplete = incomplete || missed
		}
		if !page.HasMore {
			return incomplete, nil
		}
		if page.NextCursor == "" || page.NextCursor == history.Cursor {
			return true, errors.New("aweb: mail history did not advance")
		}
		history.Cursor = page.NextCursor
	}
}

// ReadMailThread reads the mail of one thread again, by the reads and the
// checks of the watch, and gives each row to apply in the thread's order,
// oldest first: every mail, or the newest newest of them when newest is
// above zero. older says that newest left older mail of the thread unread.
// incomplete says that a row's check could not finish now
// (VerificationStale): it was not applied.
func (c *Client) ReadMailThread(ctx context.Context, conversationID string, newest int, apply func(context.Context, InboxMessage) error) (older, incomplete bool, err error) {
	if newest <= 0 {
		incomplete, err = c.scanMailThread(ctx, conversationID, apply)
		return false, incomplete, err
	}
	page, err := c.MailConversationWithParams(ctx, MailConversationParams{ConversationID: conversationID, Limit: newest, Order: "desc", KeepUndecryptable: true})
	if err != nil {
		return false, true, err
	}
	if len(page.Messages) > newest {
		return false, true, errors.New("aweb: mail history gave more than it was asked for")
	}
	for i := len(page.Messages) - 1; i >= 0; i-- {
		missed, err := applyVerifiedMail(ctx, conversationID, page.Messages[i], apply)
		if err != nil {
			return false, true, err
		}
		incomplete = incomplete || missed
	}
	return page.HasMore, incomplete, nil
}

func applyVerifiedMail(ctx context.Context, conversationID string, row InboxMessage, apply func(context.Context, InboxMessage) error) (bool, error) {
	if !isCanonicalUUID(row.MessageID) || row.ConversationID != conversationID {
		return true, errors.New("aweb: verified mail read has the wrong row identity")
	}
	if row.DecryptError == "" && row.VerificationStatus == VerificationStale {
		return true, nil
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if err := apply(ctx, row); err != nil {
		return true, &mailChangeApplyError{err}
	}
	return false, nil
}
