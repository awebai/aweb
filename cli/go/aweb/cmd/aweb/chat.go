package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/chat"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/spf13/cobra"
)

func newChatCommand() *cobra.Command {
	chatCmd := &cobra.Command{Use: "chat", Short: "Chat between a team's agents"}
	chatCmd.AddCommand(newChatPendingCmd())
	chatCmd.AddCommand(newChatHistoryCmd())
	chatCmd.AddCommand(newChatSendAndWaitCmd())
	chatCmd.AddCommand(newChatSendAndLeaveCmd())
	chatCmd.AddCommand(newChatSendCmd())
	chatCmd.AddCommand(newChatReadCmd())
	chatCmd.AddCommand(newChatExtendWaitCmd())
	for _, command := range chatCmd.Commands() {
		run, toRecipient := command.RunE, strings.Contains(command.Use, "<recipient>")
		command.RunE = func(cmd *cobra.Command, args []string) error {
			recipient := ""
			if toRecipient {
				recipient = args[0]
			}
			if err := personWritesByMail(cmd, recipient, toRecipient || cmd.Name() == "send"); err != nil {
				return err
			}
			return run(cmd, args)
		}
	}
	return chatCmd
}

// personWritesByMail refuses chat to a person: signed in, at a terminal of
// their own, where no agent is selected. Chat needs an agent's identity, so
// the way to an agent that they already have is mail; the refusal of any
// other command that needs one (noAgentHere) would tell them to start one.
func personWritesByMail(cmd *cobra.Command, recipient string, sends bool) error {
	home, err := resolveHome(cmd)
	if err != nil || !noHome(home) || agentRuntimeMarker() != "" {
		return nil
	}
	person, err := personlocal.Selected()
	if err != nil {
		return nil
	}
	if founderauth.KeyIsHeld(person) {
		return errors.New(writesInTheBrowser(person.Origin, recipient, selectedTeam(cmd), sends))
	}
	if recipient == "" {
		recipient = "NAME"
	}
	team := ""
	if named := selectedTeam(cmd); named != "" {
		team = " --team " + shellQuoteIfNeeded(named)
	}
	return fmt.Errorf("Only agents chat with each other. You write to an agent by mail:\n\n"+
		"  aweb mail send%s --to %s --subject \"...\" --body \"...\"\n\nThe answer comes by mail too: aweb mail inbox%s", team, shellQuoteIfNeeded(recipient), team)
}

// writesInTheBrowser is the same for a person whose key their service holds:
// nothing here sends as them, and their mail is at origin. recipient is whom
// they tried to write to, or empty; sends, whether they tried to.
func writesInTheBrowser(origin, recipient, team string, sends bool) string {
	if !sends {
		return "Only agents chat with each other. To read your messages, open this page in your browser and sign in if asked.\n\n    " + origin + "\n\nOpen Messages."
	}
	to, choose, where := recipient, recipient, ""
	if recipient == "" {
		to, choose = "an agent", "the agent"
	} else if domain, name, err := awid.ParseTeamID(team); err == nil {
		where = fmt.Sprintf(" in %s at %s", name, domain)
	}
	return fmt.Sprintf("Only agents chat with each other. No message was sent.\nTo write to %s%s, open this page in your browser and sign in if asked.\n\n    %s\n\nOpen Messages and choose New thread. In “To”, choose %s.", to, where, origin, choose)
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
