package main

import (
	"context"
	"errors"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/chat"
	"github.com/spf13/cobra"
)

// newChatReadCmd is aw's `chat read` (cli/go/cmd/aw/chat.go:591-617): the
// selected home's identity marks one exact message of one session read. It is
// the mark-read primitive; history reads without marking
// (docs/messaging-contract-matrix.md, chat rows).
func newChatReadCmd() *cobra.Command {
	var sessionID, messageID string
	cmd := &cobra.Command{
		Use:   "read",
		Short: "Mark chat messages read by session and message id",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sessionID = strings.TrimSpace(sessionID)
			messageID = strings.TrimSpace(messageID)
			if sessionID == "" {
				return errors.New("missing required flag: --session-id")
			}
			if messageID == "" {
				return errors.New("missing required flag: --message-id")
			}
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			resp, err := c.Client.Client.ChatMarkRead(ctx, sessionID, &awid.ChatMarkReadRequest{MessageIDs: []string{messageID}})
			if err != nil {
				return err
			}
			return printOutput(cmd, resp, formatChatRead)
		},
	}
	cmd.Flags().StringVar(&sessionID, "session-id", "", "Chat session ID")
	cmd.Flags().StringVar(&messageID, "message-id", "", "Chat message ID to mark read")
	return cmd
}

// newChatExtendWaitCmd is aw's `chat extend-wait`
// (cli/go/cmd/aw/chat.go:621-677): a reply asking the waiting teammate to
// wait longer, sent into the existing session with them, selected by the
// identity the team's agent list confirms for the alias (aw's chatSessionDID),
// encrypted as that session's continuation rule decides. It never starts a
// session. aw's local communication logs are not in this client.
func newChatExtendWaitCmd() *cobra.Command {
	var plaintext, e2ee bool
	var bodyFile string
	cmd := &cobra.Command{
		Use:   "extend-wait <recipient> [message]",
		Short: "Ask the other party to wait longer",
		Args:  exactArgsWithBodyFile,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("e2ee") && plaintext {
				return errors.New("--e2ee and --plaintext are mutually exclusive")
			}
			if err := refuseSenderLabel(args[0]); err != nil {
				return err
			}
			message, err := resolvePositionalMessage(cmd, args)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(commandContext(cmd), chat.MaxSendTimeout)
			defer cancel()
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
			target := strings.TrimSpace(args[0])
			confirmed, err := confirmTeamAlias(ctx, c, target, false)
			if err != nil {
				return err
			}
			opts := chat.ExtendWaitOptions{E2EE: choice}
			if confirmed.source == teamAliasFromAgentList {
				opts.RecipientDID = confirmed.sessionDID
			}
			result, err := chat.ExtendWaitWithStatus(ctx, c.Client.Client, target, message, opts, chatStatus(cmd.ErrOrStderr()))
			if err != nil {
				return humanMailOnlyRefusal(err)
			}
			return printOutput(cmd, result, formatChatExtendWait)
		},
	}
	cmd.Flags().BoolVar(&plaintext, "plaintext", false, "Send explicit server-readable plaintext chat (a continuation inherits its conversation's encryption otherwise)")
	cmd.Flags().BoolVar(&e2ee, "e2ee", false, "Send E2E encrypted chat; fails closed if encryption keys are missing")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "Read the message body from this file")
	return cmd
}
