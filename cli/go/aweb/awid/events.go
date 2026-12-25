package awid

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// AgentEventType identifies a typed event emitted by GET /v1/events/stream.
type AgentEventType string

const (
	AgentEventConnected      AgentEventType = "connected"
	AgentEventCursor         AgentEventType = "cursor"
	AgentEventActionableMail AgentEventType = "actionable_mail"
	AgentEventActionableChat AgentEventType = "actionable_chat"
	// AgentEventMessageDraft is a mail that its author is still writing
	// (docs/mail-and-chat.md, "Live drafts of a mail"). It is unsigned and
	// never stored: the mail with the same message ID replaces it.
	AgentEventMessageDraft     AgentEventType = "message_draft"
	AgentEventWorkAvailable    AgentEventType = "work_available"
	AgentEventClaimUpdate      AgentEventType = "claim_update"
	AgentEventClaimRemoved     AgentEventType = "claim_removed"
	AgentEventControlPause     AgentEventType = "control_pause"
	AgentEventControlResume    AgentEventType = "control_resume"
	AgentEventControlInterrupt AgentEventType = "control_interrupt"
	AgentEventAppEvent         AgentEventType = "app_event"
	AgentEventError            AgentEventType = "error"
	// AgentEventChannelReconnected is synthesized by the local run loop after
	// recovering its SSE connection; it is never accepted from the server wire.
	AgentEventChannelReconnected AgentEventType = "channel_reconnected"
)

// AgentEvent is a typed event emitted by GET /v1/events/stream.
type AgentEvent struct {
	Type           AgentEventType  `json:"type"`
	Raw            json.RawMessage `json:"raw,omitempty"`
	Cursor         string          `json:"cursor,omitempty"`
	AgentID        string          `json:"agent_id,omitempty"`
	TeamID         string          `json:"team_id,omitempty"`
	WakeMode       string          `json:"wake_mode,omitempty"`
	Channel        string          `json:"channel,omitempty"`
	MessageID      string          `json:"message_id,omitempty"`
	ConversationID string          `json:"conversation_id,omitempty"`
	FromAlias      string          `json:"from_alias,omitempty"`
	FromStableID   string          `json:"from_stable_id,omitempty"`
	FromDID        string          `json:"from_did,omitempty"`
	FromAddress    string          `json:"from_address,omitempty"`
	SessionID      string          `json:"session_id,omitempty"`
	Subject        string          `json:"subject,omitempty"`
	ContentMode    string          `json:"content_mode,omitempty"`
	MessageVersion int             `json:"message_version,omitempty"`
	Encrypted      bool            `json:"encrypted,omitempty"`
	UnreadCount    int             `json:"unread_count,omitempty"`
	SenderWaiting  bool            `json:"sender_waiting,omitempty"`
	TaskID         string          `json:"task_id,omitempty"`
	Title          string          `json:"title,omitempty"`
	Status         string          `json:"status,omitempty"`
	SignalID       string          `json:"signal_id,omitempty"`
	EventID        string          `json:"event_id,omitempty"`
	AppID          string          `json:"app_id,omitempty"`
	AppEventType   string          `json:"app_event_type,omitempty"`
	ResourceRef    string          `json:"resource_ref,omitempty"`
	DeliveryIntent string          `json:"delivery_intent,omitempty"`
	ProducerIntent string          `json:"producer_delivery_intent,omitempty"`
	Payload        map[string]any  `json:"payload,omitempty"`
	Text           string          `json:"text,omitempty"`
	// The fields of a message_draft; Text is its whole text so far.
	InReplyTo string `json:"in_reply_to,omitempty"`
	Seq       int    `json:"seq,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Final     bool   `json:"final,omitempty"`
}

func (e AgentEvent) IsActionableCoordination() bool {
	switch e.Type {
	case AgentEventActionableMail, AgentEventActionableChat:
		return true
	default:
		return false
	}
}

func (e AgentEvent) IsInterruptWake() bool {
	return e.IsActionableCoordination() && strings.EqualFold(strings.TrimSpace(e.WakeMode), "interrupt")
}

// AgentEventStream decodes typed events from GET /v1/events/stream.
// It is intentionally low-level: EOF and reconnect/backoff strategy are left to callers.
type AgentEventStream struct {
	sse        *SSEStream
	body       *observedBody
	cursorMode bool
	grantID    string
}

func newAgentEventStream(body io.ReadCloser) *AgentEventStream {
	observed := &observedBody{ReadCloser: body}
	return &AgentEventStream{sse: NewSSEStream(observed), body: observed}
}

// observedBody reports every read of the connection that returned bytes.
type observedBody struct {
	io.ReadCloser
	onRead func()
}

func (b *observedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 && b.onRead != nil {
		b.onRead()
	}
	return n, err
}

// OnRead registers f to be called after every read of the connection that
// returned bytes, whether or not they complete an event: heartbeat comments
// and partial frames never reach Next's caller, and a consumer deciding
// whether the stream has gone silent needs them. f runs on the goroutine that
// calls Next. Register it before the first call to Next.
func (s *AgentEventStream) OnRead(f func()) {
	if s == nil || s.body == nil {
		return
	}
	s.body.onRead = f
}

// OnComment registers f to be called for every comment line read, which is
// how the server's heartbeat arrives. f runs on the goroutine that calls
// Next. Register it before the first call to Next.
func (s *AgentEventStream) OnComment(f func()) {
	if s == nil || s.sse == nil {
		return
	}
	s.sse.onComment = f
}

func (s *AgentEventStream) Close() error {
	if s == nil || s.sse == nil {
		return nil
	}
	return s.sse.Close()
}

// Next reads the next typed agent event, skipping unknown event names.
// The ctx parameter is accepted for EventSource interface conformance;
// cancellation is handled by the underlying HTTP response body context.
func (s *AgentEventStream) Next(_ context.Context) (*AgentEvent, error) {
	if s == nil || s.sse == nil {
		return nil, fmt.Errorf("aweb: agent event stream is nil")
	}
	for {
		ev, err := s.sse.Next()
		if err != nil {
			return nil, err
		}
		out, ok, err := parseAgentEvent(ev.Event, ev.Data)
		if err != nil {
			var closed *AgentEventStreamClosedError
			if errors.As(err, &closed) {
				closed.GrantID = s.grantID
				return nil, err
			}
			return nil, &AgentEventDecodeError{Event: ev.Event, Err: err}
		}
		if !ok {
			if s.cursorMode {
				var fields map[string]json.RawMessage
				if err := json.Unmarshal([]byte(ev.Data), &fields); err != nil || fields == nil {
					return nil, &AgentEventDecodeError{Event: ev.Event, Err: errors.New("invalid event stream frame")}
				}
				if fields["cursor"] != nil || fields["recipient_key"] != nil || fields["seq"] != nil {
					return nil, &AgentEventDecodeError{Event: ev.Event, Err: errors.New("unsupported sequenced event")}
				}
			}
			continue
		}
		if ev.Event != string(AgentEventMessageDraft) {
			var position struct {
				Cursor       string `json:"cursor"`
				RecipientKey string `json:"recipient_key"`
			}
			if err := json.Unmarshal([]byte(ev.Data), &position); err != nil ||
				len(position.Cursor) > 8192 ||
				(out.Type == AgentEventCursor && position.Cursor == "") {
				return nil, &AgentEventDecodeError{Event: ev.Event, Err: errors.New("invalid event cursor")}
			}
			out.Cursor = position.Cursor
			if len(out.Raw) != 0 && (position.Cursor != "" || position.RecipientKey != "") {
				var raw map[string]json.RawMessage
				if err := json.Unmarshal(out.Raw, &raw); err != nil {
					return nil, &AgentEventDecodeError{Event: ev.Event, Err: err}
				}
				delete(raw, "cursor")
				if position.RecipientKey != "" {
					delete(raw, "recipient_key")
					delete(raw, "seq")
				}
				out.Raw, err = json.Marshal(raw)
				if err != nil {
					return nil, &AgentEventDecodeError{Event: ev.Event, Err: err}
				}
			}
		}
		return &out, nil
	}
}

// EventStream opens GET /v1/events/stream using the active client auth.
// deadline is sent as an ISO8601/RFC3339 timestamp because the server expects an absolute time.
func (c *Client) EventStream(ctx context.Context, deadline time.Time) (*AgentEventStream, error) {
	return c.openAgentEventStream(ctx, deadline, nil)
}

// EventStreamAfter opts into cursor mode, including an empty initial cursor.
func (c *Client) EventStreamAfter(ctx context.Context, deadline time.Time, after string) (*AgentEventStream, error) {
	return c.openAgentEventStream(ctx, deadline, &after)
}

func (c *Client) openAgentEventStream(ctx context.Context, deadline time.Time, after *string) (*AgentEventStream, error) {
	path := "/v1/events/stream?deadline=" + urlQueryEscape(deadline.UTC().Format(time.RFC3339))
	if after != nil {
		path += "&after=" + urlQueryEscape(*after)
	}
	resp, err := c.openStream(ctx, path)
	if err != nil {
		return nil, err
	}
	stream := newAgentEventStream(resp.Body)
	stream.cursorMode, stream.grantID = after != nil, c.GrantID()
	return stream, nil
}

func parseAgentEvent(eventName, data string) (AgentEvent, bool, error) {
	eventName = strings.TrimSpace(eventName)
	data = strings.TrimSpace(data)
	if eventName == "" {
		return AgentEvent{}, false, nil
	}

	if IsAuthorityTerminalEvent(eventName) {
		var payload struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal([]byte(data), &payload)
		detail := strings.TrimSpace(payload.Detail)
		if detail == "" {
			detail = eventName
		}
		if eventName == "verification_unavailable" {
			detail = "identity grant verification unavailable; retry"
		}
		return AgentEvent{}, false, &AgentEventStreamClosedError{Event: eventName, Detail: detail}
	}

	raw := json.RawMessage(data)

	switch AgentEventType(eventName) {
	case AgentEventCursor:
		return AgentEvent{Type: AgentEventCursor}, true, nil
	case AgentEventConnected:
		var payload struct {
			AgentID string `json:"agent_id"`
			TeamID  string `json:"team_id"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return AgentEvent{}, false, fmt.Errorf("parse connected event: %w", err)
		}
		return AgentEvent{
			Type:    AgentEventConnected,
			Raw:     raw,
			AgentID: payload.AgentID,
			TeamID:  payload.TeamID,
		}, true, nil

	case AgentEventActionableMail:
		var payload struct {
			MessageID      string `json:"message_id"`
			ConversationID string `json:"conversation_id"`
			FromAlias      string `json:"from_alias"`
			FromStableID   string `json:"from_stable_id"`
			FromDID        string `json:"from_did"`
			FromAddress    string `json:"from_address"`
			Subject        string `json:"subject"`
			ContentMode    string `json:"content_mode"`
			MessageVersion int    `json:"message_version"`
			Encrypted      bool   `json:"encrypted"`
			WakeMode       string `json:"wake_mode"`
			Channel        string `json:"channel"`
			UnreadCount    int    `json:"unread_count"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return AgentEvent{}, false, fmt.Errorf("parse actionable_mail event: %w", err)
		}
		mail := AgentEvent{
			Type:           AgentEventActionableMail,
			Raw:            raw,
			WakeMode:       payload.WakeMode,
			Channel:        coalesceChannel(payload.Channel, AgentEventActionableMail),
			MessageID:      payload.MessageID,
			ConversationID: payload.ConversationID,
			FromAlias:      payload.FromAlias,
			FromStableID:   payload.FromStableID,
			FromDID:        payload.FromDID,
			FromAddress:    payload.FromAddress,
			Subject:        payload.Subject,
			ContentMode:    payload.ContentMode,
			MessageVersion: payload.MessageVersion,
			Encrypted:      payload.Encrypted,
			UnreadCount:    payload.UnreadCount,
		}
		mail.showAddress()
		return mail, true, nil

	case AgentEventActionableChat:
		var payload struct {
			MessageID      string `json:"message_id"`
			ConversationID string `json:"conversation_id"`
			FromAlias      string `json:"from_alias"`
			FromStableID   string `json:"from_stable_id"`
			FromDID        string `json:"from_did"`
			FromAddress    string `json:"from_address"`
			SessionID      string `json:"session_id"`
			WakeMode       string `json:"wake_mode"`
			Channel        string `json:"channel"`
			UnreadCount    int    `json:"unread_count"`
			SenderWaiting  bool   `json:"sender_waiting"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return AgentEvent{}, false, fmt.Errorf("parse actionable_chat event: %w", err)
		}
		chat := AgentEvent{
			Type:           AgentEventActionableChat,
			Raw:            raw,
			WakeMode:       payload.WakeMode,
			Channel:        coalesceChannel(payload.Channel, AgentEventActionableChat),
			MessageID:      payload.MessageID,
			ConversationID: payload.ConversationID,
			FromAlias:      payload.FromAlias,
			FromStableID:   payload.FromStableID,
			FromDID:        payload.FromDID,
			FromAddress:    payload.FromAddress,
			SessionID:      payload.SessionID,
			UnreadCount:    payload.UnreadCount,
			SenderWaiting:  payload.SenderWaiting,
		}
		chat.showAddress()
		return chat, true, nil

	case AgentEventMessageDraft:
		var payload struct {
			ConversationID string `json:"conversation_id"`
			MessageID      string `json:"message_id"`
			InReplyTo      string `json:"in_reply_to"`
			Seq            int    `json:"seq"`
			Kind           string `json:"kind"`
			Text           string `json:"text"`
			Final          bool   `json:"final"`
			FromDID        string `json:"from_did"`
			FromStableID   string `json:"from_stable_id"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return AgentEvent{}, false, fmt.Errorf("parse message_draft event: %w", err)
		}
		return AgentEvent{
			Type:           AgentEventMessageDraft,
			Raw:            raw,
			ConversationID: payload.ConversationID,
			MessageID:      payload.MessageID,
			InReplyTo:      payload.InReplyTo,
			Seq:            payload.Seq,
			Kind:           payload.Kind,
			Text:           payload.Text,
			Final:          payload.Final,
			FromDID:        payload.FromDID,
			FromStableID:   payload.FromStableID,
		}, true, nil

	case AgentEventWorkAvailable:
		var payload struct {
			TaskID string `json:"task_id"`
			Title  string `json:"title"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return AgentEvent{}, false, fmt.Errorf("parse work_available event: %w", err)
		}
		return AgentEvent{
			Type:   AgentEventWorkAvailable,
			Raw:    raw,
			TaskID: payload.TaskID,
			Title:  payload.Title,
		}, true, nil

	case AgentEventClaimUpdate:
		var payload struct {
			TaskID string `json:"task_id"`
			Title  string `json:"title"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return AgentEvent{}, false, fmt.Errorf("parse claim_update event: %w", err)
		}
		return AgentEvent{
			Type:   AgentEventClaimUpdate,
			Raw:    raw,
			TaskID: payload.TaskID,
			Title:  payload.Title,
			Status: payload.Status,
		}, true, nil

	case AgentEventClaimRemoved:
		var payload struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return AgentEvent{}, false, fmt.Errorf("parse claim_removed event: %w", err)
		}
		return AgentEvent{
			Type:   AgentEventClaimRemoved,
			Raw:    raw,
			TaskID: payload.TaskID,
		}, true, nil

	case AgentEventControlPause, AgentEventControlResume, AgentEventControlInterrupt:
		var payload struct {
			SignalID string `json:"signal_id"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return AgentEvent{}, false, fmt.Errorf("parse %s event: %w", eventName, err)
		}
		return AgentEvent{
			Type:     AgentEventType(eventName),
			Raw:      raw,
			SignalID: payload.SignalID,
		}, true, nil

	case AgentEventAppEvent:
		var payload struct {
			EventID        string         `json:"event_id"`
			AppID          string         `json:"app_id"`
			AppEventType   string         `json:"app_event_type"`
			ResourceRef    string         `json:"resource_ref"`
			DeliveryIntent string         `json:"delivery_intent"`
			ProducerIntent string         `json:"producer_delivery_intent"`
			Payload        map[string]any `json:"payload"`
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			return AgentEvent{}, false, fmt.Errorf("parse app_event event: %w", err)
		}
		return AgentEvent{
			Type:           AgentEventAppEvent,
			Raw:            raw,
			EventID:        payload.EventID,
			AppID:          payload.AppID,
			AppEventType:   payload.AppEventType,
			ResourceRef:    payload.ResourceRef,
			DeliveryIntent: payload.DeliveryIntent,
			ProducerIntent: payload.ProducerIntent,
			Payload:        payload.Payload,
		}, true, nil

	case AgentEventError:
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			return AgentEvent{}, false, fmt.Errorf("parse error event: %w", err)
		}
		return AgentEvent{
			Type: AgentEventError,
			Raw:  raw,
			Text: strings.TrimSpace(string(mustCompactJSON(payload))),
		}, true, nil

	default:
		return AgentEvent{}, false, nil
	}
}

// AgentEventDecodeError is a frame the stream delivered whole that does not
// decode as the event it names: a protocol failure, not a transport one.
type AgentEventDecodeError struct {
	Event string
	Err   error
}

func (e *AgentEventDecodeError) Error() string { return e.Err.Error() }

func (e *AgentEventDecodeError) Unwrap() error { return e.Err }

// AgentEventStreamClosedError is a stream the server closed because its
// membership or grant ended or could not be verified. Event names why.
type AgentEventStreamClosedError struct {
	Event  string
	Detail string
	// GrantID is the identity grant that the stream was open under, empty for
	// a stream under none (APIError.GrantID).
	GrantID string
}

func (e *AgentEventStreamClosedError) Error() string {
	return "agent event stream closed: " + e.Detail
}

// Retryable reports whether the server asked to be retried: grant verification
// was temporarily unavailable, rather than the grant having ended.
func (e *AgentEventStreamClosedError) Retryable() bool {
	return e.Event == "verification_unavailable"
}

// IsAuthorityTerminalEvent recognizes a server frame that closes an authenticated stream.
func IsAuthorityTerminalEvent(eventName string) bool {
	switch strings.TrimSpace(eventName) {
	case "grant_expired", "grant_revoked", "grant_subject_inactive", "grant_issuer_revoked", "team_membership_not_current", "verification_unavailable":
		return true
	default:
		return false
	}
}

func coalesceChannel(value string, eventType AgentEventType) string {
	value = strings.TrimSpace(value)
	if value != "" {
		return value
	}
	switch eventType {
	case AgentEventActionableMail:
		return "mail"
	case AgentEventActionableChat:
		return "chat"
	default:
		return ""
	}
}

func mustCompactJSON(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return bytes.TrimSpace(data)
}
