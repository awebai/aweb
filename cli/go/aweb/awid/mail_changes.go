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

const (
	mailChangeLifetime = 300 * time.Second
	mailChangeBuffer   = 128
	mailHistoryPage    = 100
	mailChangeBytes    = 1 << 20
	mailRecentIDs      = 10_000
)

// MailChange is a passive hint about an exact row. It carries no message
// content or authority to read the row.
type MailChange struct {
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
}

// OpenMailChanges opens the optional participant stream using this client's
// selected service and standing credential. It does not resume an old stream.
func (c *Client) OpenMailChanges(ctx context.Context, deadline time.Time) (*SSEStream, error) {
	path := "/v1/messages/changes?deadline=" + urlQueryEscape(deadline.UTC().Format(time.RFC3339))
	resp, err := c.openStream(ctx, path)
	if err != nil {
		return nil, err
	}
	return NewSSEStream(struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, mailChangeBytes), resp.Body}), nil
}

// WatchMailChanges keeps one selected person's local copy current using the
// participant stream and ordinary verified reads. apply must commit a row
// idempotently by message ID in this service/person/team scope, including
// across process restarts. It must not acknowledge mail. The callbacks run
// serially. recovery reports whether the current connection's full authorized
// read is incomplete, not a continuity or snapshot guarantee.
//
// Each ready starts a new pass, including clean expiry and planned renewal.
// A pass that cannot finish on an active connection stays incomplete. Replace
// the watch when the selected membership or credential changes.
func (c *Client) WatchMailChanges(ctx context.Context, apply func(context.Context, InboxMessage) error, recovery func(incomplete bool)) error {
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
		recovery(true)
		opened, err := c.watchMailChangesOnce(ctx, applyRecent, recovery)
		recovery(true)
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
		if opened {
			delay = time.Second
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		delay = min(delay*2, 5*time.Second)
	}
	return ctx.Err()
}

type mailChangeApplyError struct{ error }

func (e *mailChangeApplyError) Unwrap() error { return e.error }

func (c *Client) watchMailChangesOnce(
	ctx context.Context,
	apply func(context.Context, InboxMessage) error,
	recovery func(bool),
) (bool, error) {
	deadline := time.Now().Add(mailChangeLifetime)
	generation, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stream, err := c.OpenMailChanges(generation, deadline)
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

	hints := make(chan MailChange, mailChangeBuffer)
	done := make(chan error, 1)
	go func() {
		done <- readMailChanges(stream, hints)
		cancel()
	}()
	streamError := func(fallback error) error {
		var applyErr *mailChangeApplyError
		if errors.As(fallback, &applyErr) {
			return fallback
		}
		select {
		case err := <-done:
			return err
		default:
			return fallback
		}
	}

	visited := make(map[string]struct{})
	incomplete, err := c.scanMailHistory(generation, visited, apply)
	if err != nil {
		return true, streamError(err)
	}
	consume := func(hint MailChange) (bool, error) {
		// The index can move a thread past a page boundary. A hint for a
		// thread this pass did not visit must also repair its older history.
		missed := false
		if _, seen := visited[hint.ConversationID]; !seen {
			var err error
			missed, err = c.scanMailThread(generation, hint.ConversationID, apply)
			if err != nil {
				return true, err
			}
			visited[hint.ConversationID] = struct{}{}
		}
		unverified, err := c.applyMailHint(generation, hint, apply)
		return missed || unverified, err
	}
	for buffered := len(hints); buffered > 0; buffered-- {
		missed, err := consume(<-hints)
		if err != nil {
			return true, streamError(err)
		}
		incomplete = incomplete || missed
	}
	if generation.Err() != nil {
		return true, streamError(generation.Err())
	}
	recovery(incomplete)

	for {
		select {
		case <-generation.Done():
			return true, streamError(generation.Err())
		case hint := <-hints:
			missed, err := consume(hint)
			if err != nil {
				return true, streamError(err)
			}
			if missed {
				recovery(true)
			}
		}
	}
}

func readMailChanges(stream *SSEStream, hints chan<- MailChange) error {
	for {
		event, err := stream.Next()
		if err != nil {
			return err
		}
		if IsAuthorityTerminalEvent(event.Event) {
			return &AgentEventStreamClosedError{Event: event.Event}
		}
		if event.Event != "mail_change" || event.ID != "" {
			return fmt.Errorf("aweb: unexpected participant mail event %q", event.Event)
		}
		var hint MailChange
		dec := json.NewDecoder(strings.NewReader(event.Data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&hint); err != nil || dec.Decode(new(any)) != io.EOF ||
			!isCanonicalUUID(hint.MessageID) || !isCanonicalUUID(hint.ConversationID) {
			return errors.New("aweb: invalid participant mail change")
		}
		select {
		case hints <- hint:
		default:
			return errors.New("aweb: participant mail change buffer full")
		}
	}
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

func (c *Client) scanMailHistory(ctx context.Context, visited map[string]struct{}, apply func(context.Context, InboxMessage) error) (bool, error) {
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
			visited[thread.ConversationID] = struct{}{}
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

func applyVerifiedMail(ctx context.Context, conversationID string, row InboxMessage, apply func(context.Context, InboxMessage) error) (bool, error) {
	if !isCanonicalUUID(row.MessageID) || row.ConversationID != conversationID {
		return true, errors.New("aweb: verified mail read has the wrong row identity")
	}
	if row.DecryptError != "" || (row.VerificationStatus != Verified && row.VerificationStatus != VerifiedCustodial) {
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
