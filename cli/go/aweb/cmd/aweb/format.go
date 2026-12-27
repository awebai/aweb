package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/chat"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// The mail text formatters are aw's (cli/go/cmd/aw/format.go:17-88,
// 252-266, 307-343), with the reply hint naming this client.

// formatVerificationTag is what stands beside a sender whom the client does not
// confirm, and beside one whose identity ended after the message came.
func formatVerificationTag(status awid.VerificationStatus, answers *awid.SenderAnswers) string {
	if status.Trusted() {
		if answers != nil && answers.EndedAt != "" {
			return " [this identity has ended since]"
		}
		return ""
	}
	switch status {
	case awid.Failed:
		if answers != nil && answers.Ended() {
			return " [VERIFICATION FAILED: this identity has ended]"
		}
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

// preferredIdentityDisplayLabel is the first of these that is there, safe to print on one line.
func preferredIdentityDisplayLabel(alias string, address string, stableID string, did string, fallback string) string {
	for _, label := range []string{address, stableID, alias, did, fallback} {
		if label = strings.TrimSpace(label); label != "" {
			return termtext.Line(label)
		}
	}
	return ""
}

// senderLabel is who a message is from, for a person reading it: their
// address; without one, the name the service knows them by beside their
// permanent ID; and for a sender with no permanent ID, that name, with their
// team when it is another one. The tag beside it says whether the service or
// the registry confirms them.
func senderLabel(name, address, stableID, did string) string {
	label := preferredIdentityDisplayLabel(name, address, stableID, did, "")
	if name = strings.TrimSpace(name); name == "" || label != strings.TrimSpace(stableID) {
		return label
	}
	return termtext.Line(name) + " (" + label + ")"
}

// writeMailReplyHint says once how to reply when any listed message has an
// id (the first-run analysis, J37): the command to paste, with the id in it
// when one message is listed, and capital placeholders glossed otherwise.
// The command carries the mailbox selection the listing was read with
// (aweb-expert-reviewer's return of PR 565, item 2).
func writeMailReplyHint(sb *strings.Builder, messages []awid.InboxMessage, selection mailSelection) {
	if selection.browser != "" {
		if len(messages) > 0 {
			sb.WriteString(answerInBrowser(selection.browser))
		}
		return
	}
	var ids []string
	for _, msg := range messages {
		if id := strings.TrimSpace(msg.MessageID); id != "" {
			ids = append(ids, id)
		}
	}
	switch len(ids) {
	case 0:
	case 1:
		sb.WriteString("\nTo reply, write your answer in a file and run this, with the file's name in place of FILE:\n\n  aweb mail reply" + selection.flags() + " " + shellQuoteIfNeeded(termtext.Line(ids[0])) + " --body-file FILE\n")
	default:
		sb.WriteString("\nTo reply, write your answer in a file and run this, with the Message ID of the mail you answer in place of MESSAGE_ID and the file's name in place of FILE:\n\n  aweb mail reply" + selection.flags() + " MESSAGE_ID --body-file FILE\n")
	}
}

// writeMailAnswerHint says how to answer the questions with choices among the
// listed messages: by a choice's number. In words they are answered as any
// other mail is (writeMailReplyHint).
func writeMailAnswerHint(sb *strings.Builder, messages []awid.InboxMessage, selection mailSelection) {
	if selection.browser != "" {
		return
	}
	var ids []string
	for _, msg := range messages {
		if msg.VerificationStatus != awid.Verified && msg.VerificationStatus != awid.VerifiedCustodial {
			continue
		}
		if act := msg.ThreadAct(); act != nil && act.Act == awid.ThreadAsk && len(act.Choices) > 0 {
			ids = append(ids, strings.TrimSpace(msg.MessageID))
		}
	}
	switch len(ids) {
	case 0:
	case 1:
		sb.WriteString("\nTo answer the question, run this with the number of your choice in place of N:\n\n  aweb mail answer" + selection.flags() + " " + shellQuoteIfNeeded(termtext.Line(ids[0])) + " N\n")
	default:
		sb.WriteString("\nTo answer a question, run this with its Message ID in place of MESSAGE_ID and the number of your choice in place of N:\n\n  aweb mail answer" + selection.flags() + " MESSAGE_ID N\n")
	}
}

// mailSelection is the mailbox a mail command read, as its flags gave it:
// the commands a listing prints repeat them, so they act on the same mailbox.
type mailSelection struct {
	team, identityHome, human, humanDomain string
	// browser is the origin of the service that holds the person's key: they
	// answer and mark read there, and no command here does.
	browser string
}

// answerInBrowser ends what a person whose key their service holds reads.
func answerInBrowser(origin string) string {
	return "\nYour key is at the service, so you answer in your browser, at " + termtext.Line(origin) + ". What you read here stays unread there.\n"
}

// mailSelectionOf is cmd's mailbox selection flags, as given.
func mailSelectionOf(cmd *cobra.Command) mailSelection {
	var s mailSelection
	if flag := cmd.Flag("team"); flag != nil {
		s.team = flag.Value.String()
	}
	if flag := cmd.Flag("identity-home"); flag != nil {
		s.identityHome = flag.Value.String()
	}
	if personRequested(cmd) {
		s.human, s.humanDomain = cmd.Flag("human").Value.String(), cmd.Flag("human-domain").Value.String()
	}
	return s
}

// flags is the selection as command-line flags, each shell-quoted, with a
// leading space, or "" when nothing was selected. A value is repeated byte
// for byte, as the resolvers read it: a home whose path ends in a space is
// another directory than the one without it (aweb-expert-reviewer's second
// return of PR 565, item 1).
func (s mailSelection) flags() string {
	var b strings.Builder
	for _, selection := range []struct{ name, value string }{
		{"team", s.team}, {"identity-home", s.identityHome}, {"human", s.human}, {"human-domain", s.humanDomain},
	} {
		if selection.value != "" {
			b.WriteString(" --" + selection.name + " " + shellQuoteIfNeeded(selection.value))
		}
	}
	return b.String()
}

// inboxContinuation is what aw's inbox continuation line repeats: the
// selection flags as given, --show-all, and a non-default --limit.
type inboxContinuation struct {
	mailSelection
	showAll bool
	limit   int
}

// formatMailInbox is aw's (cli/go/cmd/aw/format.go:193-248), naming this
// client and the selection flags it has.
func formatMailInbox(resp *awid.InboxResponse, continuation inboxContinuation) string {
	if len(resp.Messages) == 0 {
		if continuation.showAll {
			return "No messages.\n"
		}
		if continuation.browser != "" {
			return "No new messages. Your threads, with the mail you have already read, are listed with:\n\n  aweb mail threads" + continuation.flags() + "\n"
		}
		// The unread inbox marks mail read as it shows it: say where read
		// mail is (the first-run analysis, J36).
		return "No new messages. Mail you have already read is listed with:\n\n  aweb mail inbox" + continuation.flags() + " --show-all\n"
	}
	var sb strings.Builder
	// The first-run analysis, J37: how many, in words.
	count := fmt.Sprintf("%d messages", len(resp.Messages))
	if len(resp.Messages) == 1 {
		count = "1 message"
	}
	if !continuation.showAll {
		count = strings.Replace(count, " message", " new message", 1)
	}
	sb.WriteString(count + ":\n\n")
	seenConversations := map[string]bool{}
	for _, msg := range resp.Messages {
		conversationID := strings.TrimSpace(msg.ConversationID)
		if conversationID != "" && !seenConversations[conversationID] {
			sb.WriteString(fmt.Sprintf("Conversation %s:\n", conversationID))
			seenConversations[conversationID] = true
		}
		subj := termtext.Line(strings.TrimSpace(msg.Subject))
		if subj != "" {
			subj = " — " + subj
		}
		tags := formatVerificationTag(msg.VerificationStatus, msg.Responsibility) + formatContactTag(msg.IsContact)
		sb.WriteString(fmt.Sprintf("- %s%s%s: %s\n", senderLabel(msg.SenderName(), msg.FromAddress, msg.FromStableID, msg.FromDID), subj, tags, messageText(msg.Body, msg.DecryptError)))
		for _, attachment := range msg.Attachments {
			sb.WriteString(fmt.Sprintf("  Attachment %s: %s (%s, %d bytes, expires %s)\n", termtext.Line(attachment.ID), termtext.Line(attachment.Filename), termtext.Line(attachment.MediaType), attachment.Size, termtext.Line(attachment.ExpiresAt)))
		}
		if msg.ContentMode == awid.ContentModeEncryptedV2 && !msg.AttachmentsAvailable {
			sb.WriteString("  Attachments unavailable.\n")
		}
		if lookup := msg.WaitsFor(); lookup != nil {
			sb.WriteString("  Its sender cannot be checked now: " + termtext.Line(lookup.Error()) + "\n")
		}
		writeMailMessageID(&sb, msg.MessageID)
	}
	writeMailAnswerHint(&sb, resp.Messages, continuation.mailSelection)
	writeMailReplyHint(&sb, resp.Messages, continuation.mailSelection)
	if resp.HasMore {
		sb.WriteString("\nMore messages are not shown on this page.\n")
		if cursor := strings.TrimSpace(resp.NextCursor); cursor != "" {
			sb.WriteString("Continue with: aweb mail inbox" + continuation.flags())
			if continuation.showAll {
				sb.WriteString(" --show-all")
			}
			if continuation.limit != 50 {
				sb.WriteString(fmt.Sprintf(" --limit %d", continuation.limit))
			}
			sb.WriteString(" --cursor " + shellQuoteIfNeeded(cursor) + "\n")
		}
	}
	return sb.String()
}

// shellQuoteIfNeeded is aw's teamUpShellQuoteIfNeeded and teamUpShellQuote
// (cli/go/cmd/aw/team_up.go:891-917): a value left as it is when every rune
// is shell-safe, single-quoted otherwise.
func shellQuoteIfNeeded(s string) string {
	if s == "" {
		return "''"
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("_@%+=:,./-", r) {
			continue
		}
		return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
	}
	return s
}

func writeMailMessageID(sb *strings.Builder, messageID string) {
	if id := strings.TrimSpace(messageID); id != "" {
		sb.WriteString("  Message ID: " + termtext.Line(id) + "\n")
	}
}

func formatMailShowResponse(resp *awid.InboxResponse, notice string, selection mailSelection) string {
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
		tags := formatVerificationTag(msg.VerificationStatus, msg.Responsibility) + formatContactTag(msg.IsContact)
		sb.WriteString(fmt.Sprintf("- %s%s%s: %s\n", senderLabel(msg.SenderName(), msg.FromAddress, msg.FromStableID, msg.FromDID), subj, tags, messageText(msg.Body, msg.DecryptError)))
		for _, attachment := range msg.Attachments {
			sb.WriteString(fmt.Sprintf("  Attachment %s: %s (%s, %d bytes, expires %s)\n", termtext.Line(attachment.ID), termtext.Line(attachment.Filename), termtext.Line(attachment.MediaType), attachment.Size, termtext.Line(attachment.ExpiresAt)))
		}
		if msg.ContentMode == awid.ContentModeEncryptedV2 && !msg.AttachmentsAvailable {
			sb.WriteString("  Attachments unavailable.\n")
		}
		if lookup := msg.WaitsFor(); lookup != nil {
			sb.WriteString("  Its sender cannot be checked now: " + termtext.Line(lookup.Error()) + "\n")
		}
		writeMailMessageID(&sb, msg.MessageID)
	}
	writeMailReplyHint(&sb, resp.Messages, selection)
	return sb.String()
}

// The chat history formatters are aw's (cli/go/cmd/aw/format.go:59-68, 744-758).

func formatChatEventLine(m chat.Event) string {
	tags := formatVerificationTag(m.VerificationStatus, m.Responsibility) + formatContactTag(m.IsContact)
	from := senderLabel(firstNonEmpty(m.SenderName, m.FromAgent), m.FromAddress, m.FromStableID, m.FromDID)
	ts := ""
	if m.Timestamp != "" {
		if t, err := time.Parse(time.RFC3339, m.Timestamp); err == nil {
			ts = t.Format("15:04:05")
		}
	}
	if ts != "" {
		return fmt.Sprintf("[%s] %s%s: %s\n", ts, from, tags, messageText(m.Body, m.DecryptError))
	}
	return fmt.Sprintf("%s%s: %s\n", from, tags, messageText(m.Body, m.DecryptError))
}

func formatChatHistory(v any) string {
	result := v.(*chat.HistoryResult)
	if len(result.Messages) == 0 {
		return "No messages in conversation\n"
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Conversation history (%d messages):\n\n", len(result.Messages)))

	for _, m := range result.Messages {
		sb.WriteString(formatChatEventLine(m))
	}

	return sb.String()
}
