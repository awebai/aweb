package main

import (
	"fmt"
	"strings"

	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/termtext"
)

// The mail text formatters are aw's (cli/go/cmd/aw/format.go:17-88,
// 252-266, 307-343), with the reply hint naming this client.

func formatVerificationTag(status awid.VerificationStatus) string {
	if status.Trusted() {
		return ""
	}
	switch status {
	case awid.Failed:
		return " [VERIFICATION FAILED]"
	case awid.IdentityMismatch:
		return " [IDENTITY MISMATCH]"
	case awid.VerificationStale:
		return " [verification stale]"
	default:
		return " [unverified]"
	}
}

// formatContactTag returns a contact annotation.
// nil means the server didn't report it (no tag); false means not a contact.
func formatContactTag(isContact *bool) string {
	if isContact == nil {
		return ""
	}
	if !*isContact {
		return " [not in contacts]"
	}
	return ""
}

// messageText is a listed message's body, or its undecryptable marker when
// this identity could not decrypt it.
func messageText(body, decryptError string) string {
	if code := strings.TrimSpace(decryptError); code != "" {
		return "[undecryptable: " + termtext.Line(code) + "]"
	}
	return termtext.Block(body)
}

func preferredIdentityDisplayLabel(alias string, address string, stableID string, did string, fallback string) string {
	address = strings.TrimSpace(address)
	if address != "" {
		return address
	}
	stableID = strings.TrimSpace(stableID)
	if stableID != "" {
		return stableID
	}
	did = strings.TrimSpace(did)
	if did != "" {
		return did
	}
	alias = strings.TrimSpace(alias)
	if alias != "" {
		return alias
	}
	return strings.TrimSpace(fallback)
}

func writeMailMessageID(sb *strings.Builder, messageID string) {
	if id := strings.TrimSpace(messageID); id != "" {
		sb.WriteString("  Message ID: " + termtext.Line(id) + "\n")
	}
}

// writeMailReplyHint says once how to reply when any listed message has an id.
func writeMailReplyHint(sb *strings.Builder, messages []awid.InboxMessage) {
	for _, msg := range messages {
		if strings.TrimSpace(msg.MessageID) != "" {
			sb.WriteString("\nTo reply: aweb mail reply <message-id> --body-file <file>\n")
			return
		}
	}
}

func formatMailExactMessage(v any) string {
	return formatMailShowResponse(v.(*awid.InboxResponse), "")
}

func formatMailShowResponse(resp *awid.InboxResponse, notice string) string {
	if len(resp.Messages) == 0 {
		return "No messages.\n"
	}
	var sb strings.Builder
	conversationID := strings.TrimSpace(resp.Messages[0].ConversationID)
	if conversationID != "" {
		sb.WriteString(fmt.Sprintf("Mail conversation %s (%d messages):\n", conversationID, len(resp.Messages)))
	} else {
		sb.WriteString(fmt.Sprintf("Mail conversation (%d messages):\n", len(resp.Messages)))
	}
	if notice != "" {
		sb.WriteString(notice + "\n")
	}
	sb.WriteString("\n")
	for _, msg := range resp.Messages {
		subj := termtext.Line(strings.TrimSpace(msg.Subject))
		if subj != "" {
			subj = " — " + subj
		}
		tags := formatVerificationTag(msg.VerificationStatus) + formatContactTag(msg.IsContact)
		sb.WriteString(fmt.Sprintf("- %s%s%s: %s\n", termtext.Line(preferredIdentityDisplayLabel(msg.FromAlias, msg.FromAddress, msg.FromStableID, msg.FromDID, "")), subj, tags, messageText(msg.Body, msg.DecryptError)))
		for _, attachment := range msg.Attachments {
			sb.WriteString(fmt.Sprintf("  Attachment %s: %s (%s, %d bytes, expires %s)\n", termtext.Line(attachment.ID), termtext.Line(attachment.Filename), termtext.Line(attachment.MediaType), attachment.Size, termtext.Line(attachment.ExpiresAt)))
		}
		if msg.ContentMode == awid.ContentModeEncryptedV2 && !msg.AttachmentsAvailable {
			sb.WriteString("  Attachments unavailable.\n")
		}
		writeMailMessageID(&sb, msg.MessageID)
	}
	writeMailReplyHint(&sb, resp.Messages)
	return sb.String()
}
