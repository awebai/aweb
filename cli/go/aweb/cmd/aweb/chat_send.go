package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/chat"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// recipientHumanMailOnly is the service's refusal of chat to a person: aweb
// reaches people by mail (aw's, cli/go/cmd/aw/errors.go:117-119).
const recipientHumanMailOnly = "recipient_human_mail_only"

// newChatSendAndWaitCmd is aw's `chat send-and-wait`
// (cli/go/cmd/aw/chat.go:294-345): send to a teammate and wait for the reply.
func newChatSendAndWaitCmd() *cobra.Command {
	var wait int
	var startConversation, plaintext, e2ee bool
	var bodyFile string
	cmd := &cobra.Command{
		Use:   "send-and-wait <recipient> [message]",
		Short: "Send a message and wait for a reply",
		Args:  exactArgsWithBodyFile,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("e2ee") && plaintext {
				return errors.New("--e2ee and --plaintext are mutually exclusive")
			}
			message, err := resolvePositionalMessage(cmd, args)
			if err != nil {
				return err
			}
			// Chat send-and-wait keeps the protocol's wait budget, as aw's does.
			ctx, cancel := context.WithTimeout(commandContext(cmd), chat.MaxSendTimeout)
			defer cancel()
			result, err := chatSend(ctx, cmd, args[0], message, chat.SendOptions{
				Wait:              wait,
				WaitExplicit:      cmd.Flags().Changed("wait"),
				StartConversation: startConversation,
				E2EE:              e2eeFlagChoice(cmd, e2ee, plaintext),
			})
			if err != nil {
				return networkError(err, args[0])
			}
			return printOutput(cmd, result, formatChatSend)
		},
	}
	cmd.Flags().IntVar(&wait, "wait", chat.DefaultWait, "Seconds to wait for reply")
	cmd.Flags().BoolVar(&startConversation, "start-conversation", false, "Start conversation (5min default wait)")
	cmd.Flags().BoolVar(&plaintext, "plaintext", false, "Send explicit server-readable plaintext chat (the default for a new conversation; a continuation inherits its conversation's encryption, and is refused in an encrypted one that this identity cannot encrypt for)")
	cmd.Flags().BoolVar(&e2ee, "e2ee", false, "Send E2E encrypted chat; fails closed if encryption keys are missing")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "Read the message body from this file")
	return cmd
}

// newChatSendAndLeaveCmd is aw's `chat send-and-leave`
// (cli/go/cmd/aw/chat.go:350-395): send to a teammate and leave the
// conversation.
func newChatSendAndLeaveCmd() *cobra.Command {
	var startConversation, plaintext, e2ee bool
	var bodyFile string
	cmd := &cobra.Command{
		Use:   "send-and-leave <recipient> [message]",
		Short: "Send a message and leave the conversation",
		Args:  exactArgsWithBodyFile,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("e2ee") && plaintext {
				return errors.New("--e2ee and --plaintext are mutually exclusive")
			}
			message, err := resolvePositionalMessage(cmd, args)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(commandContext(cmd), chat.MaxSendTimeout)
			defer cancel()
			result, err := chatSend(ctx, cmd, args[0], message, chat.SendOptions{
				Wait:              0,
				Leaving:           true,
				StartConversation: startConversation,
				E2EE:              e2eeFlagChoice(cmd, e2ee, plaintext),
			})
			if err != nil {
				return networkError(err, args[0])
			}
			return printOutput(cmd, result, formatChatSend)
		},
	}
	cmd.Flags().BoolVar(&startConversation, "start-conversation", false, "Start a new conversation instead of continuing an existing one")
	cmd.Flags().BoolVar(&plaintext, "plaintext", false, "Send explicit server-readable plaintext chat (the default for a new conversation; a continuation inherits its conversation's encryption, and is refused in an encrypted one that this identity cannot encrypt for)")
	cmd.Flags().BoolVar(&e2ee, "e2ee", false, "Send E2E encrypted chat; fails closed if encryption keys are missing")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "Read the message body from this file")
	return cmd
}

// newChatSendCmd is aw's `chat send --session-id`
// (cli/go/cmd/aw/chat.go:524-580): a message to an exact session, encrypted
// as the session's continuation rule decides.
func newChatSendCmd() *cobra.Command {
	var sessionID, body, bodyFile string
	var leave, plaintext, e2ee bool
	cmd := &cobra.Command{
		Use:   "send",
		Short: "Send a message to an exact chat session",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("e2ee") && plaintext {
				return errors.New("--e2ee and --plaintext are mutually exclusive")
			}
			sessionID = strings.TrimSpace(sessionID)
			if sessionID == "" {
				return errors.New("missing required flag: --session-id")
			}
			text, err := resolveMailBody(body, bodyFile)
			if err != nil {
				return err
			}
			ctx := commandContext(cmd)
			choice := e2eeFlagChoice(cmd, e2ee, plaintext)
			c, err := newMessagingClient(ctx, cmd, keysForSending)
			if err != nil {
				return err
			}
			if choice == awid.E2EERequired {
				if err := c.prepareToEncrypt(ctx); err != nil {
					return err
				}
			}
			decision, err := chat.ContinuationEncryption(ctx, c.Client.Client, sessionID, choice, chatStatus(cmd.ErrOrStderr()))
			if err != nil {
				return chatRefusal(err)
			}
			resp, err := c.Client.Client.ChatSendMessage(ctx, sessionID, &awid.ChatSendMessageRequest{
				Body:          text,
				Leaving:       leave,
				EncryptE2EE:   decision.Encrypt,
				E2EEInherited: decision.Inherited,
			})
			if err != nil {
				return chatRefusal(err)
			}
			return printOutput(cmd, resp, formatChatSendMessage)
		},
	}
	cmd.Flags().StringVar(&sessionID, "session-id", "", "Existing chat session id")
	cmd.Flags().StringVar(&body, "body", "", "Body (inline; prefer --body-file)")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "Read the message body from this file")
	cmd.Flags().BoolVar(&leave, "leave", false, "Leave the conversation after sending")
	cmd.Flags().BoolVar(&plaintext, "plaintext", false, "Send explicit server-readable plaintext chat (the default for a new conversation; a continuation inherits its conversation's encryption, and is refused in an encrypted one that this identity cannot encrypt for)")
	cmd.Flags().BoolVar(&e2ee, "e2ee", false, "Send E2E encrypted chat; fails closed if encryption keys are missing")
	return cmd
}

// chatSend is aw's (cli/go/cmd/aw/chat.go:76-110) on the selected team's
// client. An explicit --e2ee sets up and publishes the home's key first, as
// aw's configureSendE2EE does; a continuation uses the home's keys as they
// are. A bare alias is confirmed in the selected team: an existing session is
// selected by the confirmed DID, and a new one signs the agent list's member,
// or, for plaintext, the live roster's.
func chatSend(ctx context.Context, cmd *cobra.Command, target, message string, opts chat.SendOptions) (*chat.SendResult, error) {
	if err := refuseSenderLabel(target); err != nil {
		return nil, err
	}
	c, err := newMessagingClient(ctx, cmd, keysForSending)
	if err != nil {
		return nil, err
	}
	if opts.Encryption() == awid.E2EERequired {
		if err := c.prepareToEncrypt(ctx); err != nil {
			return nil, err
		}
	}
	target = strings.TrimSpace(target)
	confirmed, err := confirmTeamAlias(ctx, c, target, opts.Encryption() != awid.E2EERequired)
	if err != nil {
		return nil, err
	}
	switch confirmed.source {
	case teamAliasFromAgentList:
		opts.RecipientDID = confirmed.sessionDID
		opts.ConfirmedRecipient = confirmed.recipient
	case teamAliasFromLiveRoster:
		if strings.HasPrefix(confirmed.sessionDID, "did:aw:") {
			// The roster confirms session identity. A new global recipient
			// is still selected by its team alias; a bare did:aw supplies
			// no first-contact route.
			opts.RecipientDID = confirmed.sessionDID
		} else {
			target = confirmed.sessionDID
		}
	}
	return chat.Send(ctx, c.Client.Client, c.Service.Alias, []string{target}, message, opts, chatStatus(cmd.ErrOrStderr()))
}

// chatStatus is aw's chat status line on stderr (cli/go/cmd/aw/chat.go:34-40).
func chatStatus(w io.Writer) chat.StatusCallback {
	return func(kind, message string) {
		termtext.Fprintln(w, "[chat:%s] %s", kind, message)
	}
}

// chatRefusal is a refused chat message, with its code: one that its sender
// cannot encrypt in an encrypted chat, and, as aw's
// (cli/go/cmd/aw/errors.go:126-152), the service's refusal of chat to a person,
// named with how to reach them.
func chatRefusal(err error) error {
	if refused := needsKeyRefusal(err); refused != err {
		return refused
	}
	if status, ok := awid.HTTPStatusCode(err); !ok || status != http.StatusUnprocessableEntity || httpErrorReason(err) != recipientHumanMailOnly {
		return err
	}
	var refused struct {
		Recipients []string `json:"recipients"`
	}
	if body, ok := awid.HTTPErrorBody(err); ok {
		_ = json.Unmarshal([]byte(strings.TrimSpace(body)), &refused)
	}
	people := make([]string, 0, len(refused.Recipients))
	for _, recipient := range refused.Recipients {
		if recipient = termtext.Line(strings.TrimSpace(recipient)); recipient != "" {
			people = append(people, recipient)
		}
	}
	text := "This chat includes a person; aweb reaches people by mail: aweb mail send --to <their alias>"
	switch len(people) {
	case 0:
	case 1:
		text = fmt.Sprintf("%s is a person; aweb reaches people by mail: aweb mail send --to %s", people[0], people[0])
	default:
		names := strings.Join(people[:len(people)-1], ", ") + " and " + people[len(people)-1]
		text = fmt.Sprintf("%s are people; aweb reaches people by mail: aweb mail send --to %s", names, people[0])
	}
	return &refusal{code: recipientHumanMailOnly, message: text, exit: 2}
}

// exactArgsWithBodyFile is aw's (cli/go/cmd/aw/safe_text_input.go:18-26):
// the recipient and the message, or the recipient and --body-file.
func exactArgsWithBodyFile(cmd *cobra.Command, args []string) error {
	if cmd.Flags().Changed("body-file") {
		if len(args) == 2 {
			return errors.New("the positional message and --body-file are mutually exclusive")
		}
		return cobra.ExactArgs(1)(cmd, args)
	}
	return cobra.ExactArgs(2)(cmd, args)
}

// resolvePositionalMessage is aw's (cli/go/cmd/aw/safe_text_input.go:28-34).
func resolvePositionalMessage(cmd *cobra.Command, args []string) (string, error) {
	if !cmd.Flags().Changed("body-file") {
		return args[1], nil
	}
	path, _ := cmd.Flags().GetString("body-file")
	return resolveMailBody("", path)
}
