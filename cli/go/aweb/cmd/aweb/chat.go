package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/chat"
	"github.com/spf13/cobra"
)

func newChatCommand() *cobra.Command {
	chatCmd := &cobra.Command{Use: "chat", Short: "Chat for the selected home's team"}
	chatCmd.AddCommand(newChatPendingCmd())
	chatCmd.AddCommand(newChatHistoryCmd())
	chatCmd.AddCommand(newChatSendAndWaitCmd())
	chatCmd.AddCommand(newChatSendAndLeaveCmd())
	chatCmd.AddCommand(newChatSendCmd())
	chatCmd.AddCommand(newChatReadCmd())
	chatCmd.AddCommand(newChatExtendWaitCmd())
	return chatCmd
}

// newChatPendingCmd is aw's `chat pending` (cli/go/cmd/aw/chat.go:401-421):
// the selected home's pending sessions, read with the team client and its
// own keys. A preview this home cannot decrypt is kept, blank with its own
// error, so the rest of the list is still shown.
func newChatPendingCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "pending",
		Short: "List pending chat sessions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysForReading)
			if err != nil {
				return err
			}
			result, err := chat.PendingWithParams(ctx, c.Client.Client, awid.ChatPendingParams{KeepUndecryptable: true})
			if err != nil {
				return err
			}
			return printOutput(cmd, result, formatChatPending)
		},
	}
}

// newChatHistoryCmd is aw's `chat history --session-id`
// (cli/go/cmd/aw/chat.go:462+): one exact session's history, or one exact
// message of it, read with the team client and opened with the home's own
// keys, printed as aw's HistoryResult. aw's recipient form, which confirms the
// recipient's DID first, is not in this client.
func newChatHistoryCmd() *cobra.Command {
	var sessionID, messageID string
	var limit int
	var unreadOnly bool
	cmd := &cobra.Command{
		Use:   "history",
		Short: "Show the history of an exact chat session",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 0 || strings.TrimSpace(sessionID) == "" {
				return errors.New("chat history needs --session-id")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysForReading)
			if err != nil {
				return err
			}
			result, err := chat.HistoryBySession(ctx, c.Client.Client, sessionID, messageID, unreadOnly, limit)
			if err != nil {
				return fmt.Errorf("chat history %s: %w", strings.TrimSpace(sessionID), err)
			}
			return printOutput(cmd, result, formatChatHistory)
		},
	}
	cmd.Flags().StringVar(&sessionID, "session-id", "", "Exact chat session to show")
	cmd.Flags().StringVar(&messageID, "message-id", "", "Show one exact message of the session")
	cmd.Flags().IntVar(&limit, "limit", 1000, "Maximum messages to fetch")
	cmd.Flags().BoolVar(&unreadOnly, "unread-only", false, "Fetch unread messages only")
	return cmd
}
