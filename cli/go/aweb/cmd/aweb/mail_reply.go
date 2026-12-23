package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// mailTitleFixedText refuses a subject on a continuation: a conversation's
// title is its first message's subject (aw's, cli/go/cmd/aw/mail.go:28).
const mailTitleFixedText = "A conversation's title is fixed. To change the subject, start a new thread: aweb mail send --to <recipient> --subject <subject>"

// draftsWerePlaintext refuses an encrypted reply that would replace live
// drafts: drafts exist only in a plaintext conversation, so the server has
// already read their text (docs/mail-and-chat.md, "Live drafts of a mail").
// It is refused before anything is sent, so a caller can send the reply again
// without the drafts' message ID.
const draftsWerePlaintext = "Live drafts are plaintext: the server has read their text, so a reply that replaces them is not encrypted, and this reply is (by --e2ee, or because its conversation is end-to-end encrypted). Send it without --draft-message-id; nothing was sent"

// maxBodyFileBytes bounds --body-file, as aw does (cli/go/cmd/aw/plugin.go:950).
const maxBodyFileBytes int64 = 10 << 20

// newMailReplyCmd is aw's `mail reply` (cli/go/cmd/aw/mail.go:338-490): the
// reply continues the source's conversation as "Re: <title>", encrypted when
// the source is and this home can encrypt, and the source is acknowledged.
// The client is the team client; aw's identity-only fallback for a rotated
// global key, and its local communication logs, are not in this client.
func newMailReplyCmd() *cobra.Command {
	var subject, body, bodyFile, priority, human, humanDomain, draftMessageID, chosenID string
	var e2ee, plaintext bool
	cmd := &cobra.Command{
		Use:   "reply <message-id>",
		Short: "Reply to an existing mail conversation",
		Long: "Reply to an existing mail conversation.\n\n" +
			"An agent's body that is a waiting line (state: waiting) must name what the thread\n" +
			"waits for, as aweb mail state waiting --on does, or it is refused and nothing is sent.\n" +
			"An agent's body whose first line is a task line (task: ), a parent line (parent: ),\n" +
			"state: working or state: read is refused, and nothing is sent: --task and --parent send\n" +
			"the first two, aweb mail state working the third, and the stream bridge alone the last.",
		Args: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("subject") {
				return errors.New(mailTitleFixedText)
			}
			if len(args) != 1 {
				return errors.New("usage: aweb mail reply <message-id>")
			}
			if strings.TrimSpace(args[0]) == "" {
				return errors.New("message-id is required")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("e2ee") && plaintext {
				return errors.New("--e2ee and --plaintext are mutually exclusive")
			}
			draftMessageID = strings.TrimSpace(draftMessageID)
			if cmd.Flags().Changed("draft-message-id") && !awid.IsUUID(draftMessageID) {
				return errors.New("--draft-message-id takes the message ID of the live drafts that this reply replaces")
			}
			if draftMessageID != "" && e2ee {
				return errors.New(draftsWerePlaintext)
			}
			messageIDChosen, err := chosenMessageID(cmd, chosenID)
			if err != nil {
				return err
			}
			if messageIDChosen != "" && draftMessageID != "" && messageIDChosen != draftMessageID {
				return usage("--message-id and --draft-message-id name one mail: give the same ID, or one of them; nothing was sent")
			}
			text, err := resolveMailBody(body, bodyFile)
			if err != nil {
				return err
			}
			messageID := strings.TrimSpace(args[0])
			choice := e2eeFlagChoice(cmd, e2ee, plaintext)
			ctx := commandContext(cmd)
			use := keysForReading
			if choice == awid.E2EERequired {
				use = keysForSending
			}
			c, err := newContinuationClient(ctx, cmd, use)
			if err != nil {
				return err
			}
			defer c.Close()
			c.describeMail("reply source "+messageID, "read source to determine reply subject", text)
			inbox, err := c.Inbox(ctx, awid.InboxParams{Limit: 1, MessageID: messageID})
			if err != nil {
				return fmt.Errorf("read mail %s: %w", messageID, err)
			}
			if len(inbox.Messages) == 0 {
				return mailReplySourceMissingError(ctx, c.Client, messageID)
			}
			source := inbox.Messages[0]
			conversationID := strings.TrimSpace(source.ConversationID)
			if conversationID == "" {
				return fmt.Errorf("message %s is legacy mail without a conversation; send a new message instead", messageID)
			}
			if err := checkHandLine(ctx, c, text, conversationID); err != nil {
				return err
			}
			if err := checkMailStateLine(ctx, c, text, conversationID); err != nil {
				return err
			}
			req := &awid.SendMessageRequest{
				ConversationID: conversationID,
				Subject:        replySubject("", source.Subject),
				Body:           text,
				Priority:       awid.MessagePriority(priority),
				// The mail that replaces its live drafts has their message ID.
				MessageID: draftMessageID,
			}
			// A reply takes its encryption from its conversation, as mail send
			// --conversation-id does: a plaintext mail in a conversation that
			// holds an encrypted one is answered encrypted.
			// An encrypted source says it by itself, with no read.
			var decision awid.ContinuationDecision
			if awid.StoredRowEncrypted(source.ContentMode, source.MessageVersion, source.Encrypted) {
				decision, err = mailContinuation(cmd, c.Client, awid.ConversationEncryptionReading{State: awid.ConversationEncrypted}, choice)
			} else {
				decision.Encrypt, decision.Inherited, err = continueMailConversation(ctx, cmd, c, req, choice)
			}
			if err != nil {
				return err
			}
			if draftMessageID != "" && decision.Encrypt {
				return errors.New(draftsWerePlaintext)
			}
			if decision.Encrypt {
				if err := c.prepareToEncrypt(ctx); err != nil {
					return err
				}
			}
			req.EncryptE2EE, req.E2EEInherited = decision.Encrypt, decision.Inherited
			chooseMessageID(req, messageIDChosen)
			if !decision.Encrypt && c.SignsThreadLines() {
				req.ThreadLine = readReceipt(text, source.MessageID)
			}
			if decision.Encrypt && source.Encrypted != nil {
				if source.MessageID != messageID {
					return fmt.Errorf("reply source does not match requested message %s", messageID)
				}
				recipient, err := c.MailReplyRecipient(ctx, source)
				if err != nil {
					return err
				}
				req.ReplyToMessageID = source.MessageID
				req.E2EERecipient = &recipient
				req.ToDID = recipient.DID
				req.ToStableID = recipient.StableID
			}
			resp, err := c.SendMessageByIdentity(ctx, req)
			if err != nil {
				return chosenSendError(err)
			}
			// As in aw, a failed acknowledgement does not fail a sent reply.
			_, _ = c.AckMessage(ctx, messageID)
			warnBodyNotCompared(cmd, resp)
			return printOutput(cmd, resp, func(any) string {
				if line := sentBeforeLine(resp); line != "" {
					return line
				}
				return fmt.Sprintf("Sent mail in conversation %s (message_id=%s)\n", conversationID, resp.MessageID)
			})
		},
	}
	// Kept only to refuse it in words: a conversation's title is fixed.
	cmd.Flags().StringVar(&subject, "subject", "", "Refused: a conversation's title is fixed")
	_ = cmd.Flags().MarkHidden("subject")
	cmd.Flags().StringVar(&body, "body", "", "Body (inline; prefer --body-file)")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "Read the message body from this file")
	cmd.Flags().StringVar(&priority, "priority", "normal", "Priority: low|normal|high|urgent")
	addMessageIDFlag(cmd, &chosenID)
	cmd.Flags().StringVar(&draftMessageID, "draft-message-id", "", "Send this reply with the message ID of its live drafts (aweb mail draft), so that it replaces them")
	cmd.Flags().BoolVar(&plaintext, "plaintext", false, "Send explicit server-readable plaintext mail, even when replying to encrypted mail")
	cmd.Flags().BoolVar(&e2ee, "e2ee", false, "Send E2E encrypted mail (default in an encrypted conversation); fails closed if encryption keys are missing")
	addPersonFlags(cmd, &human, &humanDomain, "Reply")
	return cmd
}

// e2eeFlagChoice is aw's (cli/go/cmd/aw/chat.go:42-55): --e2ee or --plaintext
// decide (--e2ee=false is --plaintext), and with neither a continuation
// inherits its conversation's encryption.
func e2eeFlagChoice(cmd *cobra.Command, e2ee, plaintext bool) awid.E2EEChoice {
	switch {
	case cmd.Flags().Changed("e2ee") && e2ee:
		return awid.E2EERequired
	case plaintext || cmd.Flags().Changed("e2ee"):
		return awid.E2EEPlaintext
	default:
		return awid.E2EEInherit
	}
}

// mailContinuation is aw's (cli/go/cmd/aw/mail.go:567-576): the one
// continuation rule, with its notice on stderr. A mail never falls back to
// plaintext in a conversation known to be end-to-end encrypted
// (docs/mail-and-chat.md, Wake, fetch, and reply): where the sender cannot
// encrypt, the mail is refused, unless --plaintext asks for server-readable
// text. Only a conversation whose encryption cannot be told is sent
// plaintext with a notice.
func mailContinuation(cmd *cobra.Command, c *aweb.Client, conversation awid.ConversationEncryptionReading, choice awid.E2EEChoice) (awid.ContinuationDecision, error) {
	cannotEncrypt := c.Client.E2EESendUnavailable()
	if conversation.State == awid.ConversationEncrypted && choice == awid.E2EEInherit && cannotEncrypt != "" {
		return awid.ContinuationDecision{}, refuse("encrypted_conversation_needs_key", "this conversation is end-to-end encrypted, and %s, so this mail cannot be encrypted; nothing was sent. --plaintext sends server-readable text into it on purpose", cannotEncrypt)
	}
	decision := awid.ContinuationEncryption(conversation, choice, cannotEncrypt)
	if decision.Notice != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "Note: %s\n", decision.Notice)
	}
	return decision, nil
}

// mailContinuationIn is mailContinuation for a mail into the conversation
// conversationID, whose encryption it reads from the service. A sender that
// cannot encrypt makes one read of one row: an agent with no key sends its
// state and thinking lines through here, and on a service that predates the
// conversation's `encrypted` field the wider read is of 500 mails for each.
// When the one row does not tell there, the mail goes plaintext, with no
// notice: all that this sender can send.
func mailContinuationIn(ctx context.Context, cmd *cobra.Command, c messaging, conversationID string, choice awid.E2EEChoice) (awid.ContinuationDecision, error) {
	var conversation awid.ConversationEncryptionReading
	var err error
	if sendsPlaintextOrNothing(c, choice) {
		told := false
		if conversation, told, err = c.MailConversationEncryptionInOneRead(ctx, conversationID); err == nil && !told {
			return awid.ContinuationDecision{}, nil
		}
	} else {
		conversation, err = c.MailConversationEncryption(ctx, conversationID)
	}
	if err != nil {
		return awid.ContinuationDecision{}, fmt.Errorf("reading whether the conversation is end-to-end encrypted: %w; nothing was sent", err)
	}
	return mailContinuation(cmd, c.Client, conversation, choice)
}

// sendsPlaintextOrNothing says that a mail into a conversation, as choice
// asks, is plaintext when it is sent at all: this sender cannot encrypt, and
// --e2ee does not make it a key.
func sendsPlaintextOrNothing(c messaging, choice awid.E2EEChoice) bool {
	return choice != awid.E2EERequired && c.Client.E2EESendUnavailable() != ""
}

// resolveMailBody is aw's (cli/go/cmd/aw/mail.go:495-516): --body or a
// bounded --body-file, with one trailing newline stripped from the file.
func resolveMailBody(bodyArg, bodyFileArg string) (string, error) {
	bodySet := bodyArg != ""
	fileSet := bodyFileArg != ""
	if bodySet && fileSet {
		return "", errors.New("--body and --body-file are mutually exclusive")
	}
	if bodySet {
		return bodyArg, nil
	}
	if !fileSet {
		return "", errors.New("missing required flag: --body or --body-file")
	}
	contents, err := readFileBounded(bodyFileArg, maxBodyFileBytes)
	if err != nil {
		return "", fmt.Errorf("read body file %q: %w", bodyFileArg, err)
	}
	body := strings.TrimSuffix(string(contents), "\n")
	if body == "" {
		return "", fmt.Errorf("body file %q is empty", bodyFileArg)
	}
	return body, nil
}

func readFileBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("exceeds maximum size of %d bytes", max)
	}
	return data, nil
}

// mailReplySourceMissingError is aw's (cli/go/cmd/aw/mail.go:1090-1105): a
// message this identity sent is not a reply source, and the refusal names
// how to continue its conversation.
func mailReplySourceMissingError(ctx context.Context, c *aweb.Client, messageID string) error {
	notFound := fmt.Errorf("mail message not found: %s", messageID)
	exact, err := c.Message(ctx, messageID)
	if err != nil || len(exact.Messages) == 0 {
		return notFound
	}
	conversationID := strings.TrimSpace(exact.Messages[0].ConversationID)
	if conversationID == "" {
		return fmt.Errorf("message %s is one you sent, and legacy mail without a conversation; send a new message instead", messageID)
	}
	return fmt.Errorf("message %s is one you sent; aweb mail reply answers mail you received. To continue its conversation, run `aweb mail send --conversation-id %s --body-file <file>`", messageID, conversationID)
}

// replySubject is aw's (cli/go/cmd/aw/mail.go:1107-1122): the explicit
// subject when given, otherwise "Re: <original>", never prefixed twice.
func replySubject(explicit, original string) string {
	if subject := strings.TrimSpace(explicit); subject != "" {
		return subject
	}
	original = strings.TrimSpace(original)
	switch {
	case original == "":
		return "Re"
	case len(original) >= 3 && strings.EqualFold(original[:3], "re:"):
		return original
	default:
		return "Re: " + original
	}
}
