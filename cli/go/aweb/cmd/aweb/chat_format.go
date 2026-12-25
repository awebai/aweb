package main

// The chat send formatters are aw's, copied verbatim from cli/go/cmd/aw
// (format.go, helpers.go and chat.go), as their functions name below.

import (
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/chat"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// formatChatSend is aw's (cli/go/cmd/aw/format.go).
func formatChatSend(v any) string {
	result := v.(*chat.SendResult)
	var sb strings.Builder

	writeChatLine := func(prefix, agent, ts string) {
		timeAgo := ""
		if ts != "" {
			timeAgo = formatTimeAgo(ts)
		}
		if timeAgo != "" {
			sb.WriteString(fmt.Sprintf("%s: %s — %s\n", prefix, termtext.Line(agent), timeAgo))
		} else {
			sb.WriteString(fmt.Sprintf("%s: %s\n", prefix, termtext.Line(agent)))
		}
	}

	// Prefer tags/timestamp from the reply message event, not from auxiliary
	// events like read_receipt (which are typically unsigned and should not
	// influence verification display).
	pickTagEvent := func() *chat.Event {
		// Prefer a message event matching the reply body (when present).
		if strings.TrimSpace(result.Reply) != "" {
			for i := len(result.Events) - 1; i >= 0; i-- {
				ev := &result.Events[i]
				if ev.Type == "message" && strings.TrimSpace(ev.Body) == strings.TrimSpace(result.Reply) {
					return ev
				}
			}
		}
		// Otherwise, use the most recent message event.
		for i := len(result.Events) - 1; i >= 0; i-- {
			ev := &result.Events[i]
			if ev.Type == "message" {
				return ev
			}
		}
		// Fallback: any event, if present.
		if len(result.Events) > 0 {
			return &result.Events[0]
		}
		return nil
	}
	tagEvent := pickTagEvent()
	writePresentedMessages(&sb, result, tagEvent)

	timestamp := ""
	tags := ""
	if tagEvent != nil {
		timestamp = tagEvent.Timestamp
		tags = formatVerificationTag(tagEvent.VerificationStatus, tagEvent.Responsibility) + formatContactTag(tagEvent.IsContact)
	}
	replyFrom := preferredIdentityDisplayLabel(
		func() string {
			if tagEvent == nil {
				return ""
			}
			return firstNonEmpty(tagEvent.SenderName, tagEvent.FromAgent)
		}(),
		func() string {
			if tagEvent == nil {
				return ""
			}
			return tagEvent.FromAddress
		}(),
		func() string {
			if tagEvent == nil {
				return ""
			}
			return tagEvent.FromStableID
		}(),
		func() string {
			if tagEvent == nil {
				return ""
			}
			return tagEvent.FromDID
		}(),
		result.TargetAgent,
	)

	switch result.Status {
	case "replied":
		writeChatLine("Chat from", replyFrom+tags, timestamp)
		sb.WriteString(fmt.Sprintf("Body: %s\n", termtext.Block(result.Reply)))
		return sb.String()

	case "sender_left":
		writeChatLine("Chat from", replyFrom+tags, timestamp)
		sb.WriteString(fmt.Sprintf("Body: %s\n", termtext.Block(result.Reply)))
		sb.WriteString(fmt.Sprintf("Note: %s has left the exchange\n", result.TargetAgent))
		return sb.String()

	case "pending":
		incomingReply := true
		if tagEvent != nil {
			incomingReply = false
			if strings.TrimSpace(result.TargetAgent) == "" {
				incomingReply = true
			}
			if chatEventMatchesDisplayTarget(tagEvent, result.TargetAgent) {
				incomingReply = true
			}
		}

		if incomingReply {
			writeChatLine("Chat from", replyFrom+tags, timestamp)
			if result.SenderWaiting {
				sb.WriteString("Status: WAITING for your reply\n")
			}
			sb.WriteString(fmt.Sprintf("Body: %s\n", termtext.Block(result.Reply)))
			sb.WriteString(fmt.Sprintf("Next: Run \"aweb chat send-and-wait %s \\\"your reply\\\"\"\n", result.TargetAgent))
		} else {
			writeChatLine("Chat to", result.TargetAgent, timestamp)
			sb.WriteString(fmt.Sprintf("Body: %s\n", termtext.Block(result.Reply)))
			sb.WriteString(fmt.Sprintf("Awaiting reply from %s.\n", result.TargetAgent))
		}
		return sb.String()

	case "sent":
		sb.WriteString(fmt.Sprintf("Message sent to %s\n", result.TargetAgent))
		if result.TargetNotConnected {
			sb.WriteString(fmt.Sprintf("Note: %s was not connected.\n", result.TargetAgent))
		}
		return sb.String()

	case "timeout":
		sb.WriteString(fmt.Sprintf("Message sent to %s\n", result.TargetAgent))
		if result.TargetNotConnected {
			sb.WriteString(fmt.Sprintf("Note: %s was not connected.\n", result.TargetAgent))
		}
		sb.WriteString(fmt.Sprintf("Waited %ds — no reply\n", result.WaitedSeconds))
		return sb.String()

	case "targets_left":
		sb.WriteString(fmt.Sprintf("Message sent to %s\n", result.TargetAgent))
		sb.WriteString(fmt.Sprintf("%s previously left the conversation.\n", result.TargetAgent))
		sb.WriteString(fmt.Sprintf("To start a new exchange, run: \"aweb chat send-and-wait %s \\\"message\\\" --start-conversation\"\n", result.TargetAgent))
		return sb.String()
	}

	// Fallback: show message events.
	messageIndex := 0
	for _, event := range result.Events {
		if event.Type != "message" {
			continue
		}
		if messageIndex > 0 {
			sb.WriteString("\n---\n\n")
		}
		tags := formatVerificationTag(event.VerificationStatus, event.Responsibility) + formatContactTag(event.IsContact)
		writeChatLine("Chat from", preferredIdentityDisplayLabel(firstNonEmpty(event.SenderName, event.FromAgent), event.FromAddress, event.FromStableID, event.FromDID, "")+tags, event.Timestamp)
		sb.WriteString(fmt.Sprintf("Body: %s\n", termtext.Block(event.Body)))
		messageIndex++
	}

	if sb.Len() == 0 {
		sb.WriteString("No chat events.\n")
	}

	return sb.String()
}

// writePresentedMessages is aw's (cli/go/cmd/aw/format.go).
func writePresentedMessages(sb *strings.Builder, result *chat.SendResult, shown *chat.Event) {
	showsMessage := result.Status == "replied" || result.Status == "sender_left" || result.Status == "pending"
	var lines []string
	for i := range result.Events {
		ev := &result.Events[i]
		if ev.Type != "message" || (showsMessage && ev == shown) {
			continue
		}
		lines = append(lines, formatChatEventLine(*ev))
	}
	if len(lines) == 0 {
		return
	}
	sb.WriteString("Also received:\n")
	for _, line := range lines {
		sb.WriteString("  " + line)
	}
	sb.WriteString("\n")
}

// formatChatSendMessage is aw's (cli/go/cmd/aw/chat.go).
func formatChatSendMessage(v any) string {
	resp, ok := v.(*awid.ChatSendMessageResponse)
	if !ok || resp == nil {
		return ""
	}
	if resp.MessageID != "" {
		return fmt.Sprintf("Sent chat message %s\n", resp.MessageID)
	}
	return "Sent chat message\n"
}

// chatEventMatchesDisplayTarget is aw's (cli/go/cmd/aw/format.go).
func chatEventMatchesDisplayTarget(ev *chat.Event, target string) bool {
	if ev == nil {
		return false
	}
	targetNames := formatChatTargetNames(target)
	if len(targetNames) == 0 {
		return false
	}
	eventNames := []string{}
	for _, value := range []string{
		ev.FromAgent,
		ev.FromAddress,
		ev.FromDID,
		ev.FromStableID,
	} {
		eventNames = append(eventNames, formatChatTargetNames(value)...)
	}
	return formatChatTargetListsOverlap(targetNames, eventNames)
}

// formatChatTargetListsOverlap is aw's (cli/go/cmd/aw/format.go).
func formatChatTargetListsOverlap(left []string, right []string) bool {
	for _, leftValue := range left {
		for _, rightValue := range right {
			if strings.EqualFold(strings.TrimSpace(leftValue), strings.TrimSpace(rightValue)) {
				return true
			}
		}
	}
	return false
}

// formatChatTargetNames is aw's (cli/go/cmd/aw/format.go).
func formatChatTargetNames(value string) []string {
	names := []string{}
	appendUnique := func(candidate string) {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			return
		}
		for _, existing := range names {
			if strings.EqualFold(existing, candidate) {
				return
			}
		}
		names = append(names, candidate)
	}

	appendUnique(value)
	value = strings.TrimSpace(value)
	if value != "" && strings.HasPrefix(value, "did:aw:") {
		appendUnique(strings.TrimPrefix(value, "did:aw:"))
	}
	if value != "" && !strings.HasPrefix(value, "did:") {
		parts := strings.SplitN(value, "/", 2)
		if len(parts) == 2 {
			appendUnique(parts[1])
		}
	}
	return names
}

// The pending list is aw's formatChatPending (cli/go/cmd/aw/format.go:590-699
// at 5cc818c6db). aw's hint teaches chat open, which aweb does not have; aweb
// teaches its own read of the session, chat history --session-id, and no
// command for a row without a usable session id.

func formatChatPending(v any) string {
	result := v.(*chat.PendingResult)
	if len(result.Pending) == 0 {
		return "No pending conversations\n"
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("CHATS: %d unread conversation(s)\n\n", len(result.Pending)))

	for _, p := range result.Pending {
		undecryptable := ""
		if code := strings.TrimSpace(p.LastDecryptError); code != "" {
			undecryptable = " " + messageText("", code)
		}
		openHint := ""
		displayFrom := preferredIdentityDisplayLabel(p.LastFrom, p.LastFromAddress, p.LastFromStableID, p.LastFromDID, "")
		if sessionID := strings.TrimSpace(p.SessionID); sessionID != "" && termtext.Line(sessionID) == sessionID {
			// The service names no team here, so the name may be an outsider's: an
			// answer goes by the session.
			session := shellQuoteIfNeeded(sessionID)
			openHint = fmt.Sprintf(" — Run \"aweb chat history --session-id %s\"; answer with \"aweb chat send --session-id %s\"", session, session)
		}

		if p.SenderWaiting {
			timeInfo := ""
			if p.TimeRemainingSeconds != nil && *p.TimeRemainingSeconds < 60 && *p.TimeRemainingSeconds > 0 {
				timeInfo = fmt.Sprintf(" (%ds left)", *p.TimeRemainingSeconds)
			}
			sb.WriteString(fmt.Sprintf("  CHAT WAITING: %s%s (unread: %d)%s%s\n", displayFrom, timeInfo, p.UnreadCount, undecryptable, openHint))
		} else {
			sb.WriteString(fmt.Sprintf("  CHAT: %s (unread: %d)%s%s\n", displayFrom, p.UnreadCount, undecryptable, openHint))
		}
	}
	if result.MoreRemain {
		sb.WriteString(fmt.Sprintf("\nMore pending conversations remain than the %d shown.\n", len(result.Pending)))
	}

	return sb.String()
}

// formatChatRead is aw's (cli/go/cmd/aw/chat.go:582-589).
func formatChatRead(v any) string {
	resp, ok := v.(*awid.ChatMarkReadResponse)
	if !ok || resp == nil {
		return ""
	}
	return fmt.Sprintf("Marked %d chat message(s) read\n", resp.MessagesMarked)
}

// formatChatExtendWait is aw's (cli/go/cmd/aw/format.go:760-770).
func formatChatExtendWait(v any) string {
	result := v.(*chat.ExtendWaitResult)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Sent extend-wait to %s\n", result.TargetAgent))
	sb.WriteString(fmt.Sprintf("Message: %s\n", termtext.Block(result.Message)))
	if result.ExtendsWaitSeconds > 0 {
		minutes := result.ExtendsWaitSeconds / 60
		sb.WriteString(fmt.Sprintf("%s's wait extended by %d min\n", result.TargetAgent, minutes))
	}
	return sb.String()
}
