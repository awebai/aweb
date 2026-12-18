package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// newMailInboxCmd is aw's `mail inbox` (cli/go/cmd/aw/mail.go:788-905): one
// page of unread mail (all mail with --show-all), newest first, continued by
// --cursor, each message acknowledged once it has been presented; or, with
// --count-only, every unread message counted, page by page, with nothing
// acknowledged, displayed or decrypted. aw's local communication logs are not
// written by this client.
func newMailInboxCmd() *cobra.Command {
	var countOnly, showAll bool
	var limit int
	var cursor, human, humanDomain string
	cmd := &cobra.Command{
		Use:   "inbox",
		Short: "List inbox messages (unread only by default)",
		Args:  cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			// aw checks the flag's presence, not its value
			// (cli/go/cmd/aw/mail.go:795): --count-only=false with a listing
			// flag is refused before the inbox is read.
			if !cmd.Flags().Changed("count-only") {
				return nil
			}
			for _, flag := range []string{"show-all", "limit", "cursor"} {
				if cmd.Flags().Changed(flag) {
					scope := "every page"
					if flag == "show-all" {
						scope = "unread messages"
					}
					return fmt.Errorf("--count-only counts %s, so it cannot be combined with --%s.", scope, flag)
				}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := commandContext(cmd)
			if !countOnly {
				return listMailInbox(ctx, cmd, showAll, limit, cursor)
			}
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			count, err := countUnreadMail(ctx, c.Client, func() string { return c.threadPersonID(ctx) })
			if err != nil {
				return err
			}
			result := struct {
				UnreadCount int `json:"unread_count"`
			}{count}
			return printOutput(cmd, result, func(any) string {
				unit := "messages"
				if count == 1 {
					unit = "message"
				}
				return fmt.Sprintf("%d unread %s\n", count, unit)
			})
		},
	}
	cmd.Flags().BoolVar(&countOnly, "count-only", false, "Count all unread mail without acknowledging or displaying messages")
	cmd.Flags().BoolVar(&showAll, "show-all", false, "Show all messages including already-read")
	cmd.Flags().IntVar(&limit, "limit", 50, "Max messages per page")
	cmd.Flags().StringVar(&cursor, "cursor", "", "Continue from next_cursor in a previous inbox response")
	addPersonFlags(cmd, &human, &humanDomain, "Read")
	return cmd
}

// countUnreadMail is aw's (cli/go/cmd/aw/mail.go): the unread inbox walked in
// pages of 200, refusing a continuation that repeats or is empty. Hidden agent
// parent lines are not counted as messages. personID is resolved lazily only
// when an unread message looks like a parent line.
func countUnreadMail(ctx context.Context, client *aweb.Client, personID func() string) (int, error) {
	count := 0
	cursor := ""
	seen := map[string]bool{}
	for {
		path := "/v1/messages/inbox?unread_only=true&limit=200"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		var page struct {
			Messages   []awid.InboxMessage `json:"messages"`
			HasMore    bool                `json:"has_more"`
			NextCursor string              `json:"next_cursor"`
		}
		if err := client.Get(ctx, path, &page); err != nil {
			return 0, err
		}
		for _, msg := range page.Messages {
			if !awid.StoredRowEncrypted(msg.ContentMode, msg.MessageVersion, msg.Encrypted) {
				if _, _, looksLikeParent := parseParentLine(msg.Body); looksLikeParent && personID != nil && isAgentParentLine(msg, personID()) {
					continue
				}
			}
			count++
		}
		if !page.HasMore {
			return count, nil
		}
		cursor = strings.TrimSpace(page.NextCursor)
		if cursor == "" || seen[cursor] {
			return 0, errors.New("unread mail count: invalid inbox continuation")
		}
		seen[cursor] = true
	}
}

// listMailInbox is aw's listing (cli/go/cmd/aw/mail.go:838-905): one page,
// read with the home's keys, presented, and only then each unread message it
// presented acknowledged. Acknowledgement stays best effort, but never
// precedes presentation; an undecryptable placeholder presented nothing, so it
// stays unread (presentAndAcknowledgeMailInbox).
func listMailInbox(ctx context.Context, cmd *cobra.Command, showAll bool, limit int, cursor string) error {
	c, err := newMessagingClient(ctx, cmd, keysForReading)
	if err != nil {
		return err
	}
	defer c.Close()
	resp, err := c.Inbox(ctx, awid.InboxParams{
		UnreadOnly:        !showAll,
		Limit:             limit,
		Cursor:            cursor,
		KeepUndecryptable: true,
	})
	if err != nil {
		return err
	}
	continuation := inboxContinuation{showAll: showAll, limit: limit}
	if flag := cmd.Flag("team"); flag != nil {
		continuation.team = flag.Value.String()
	}
	if flag := cmd.Flag("identity-home"); flag != nil {
		continuation.identityHome = flag.Value.String()
	}
	if personRequested(cmd) {
		continuation.human, continuation.humanDomain = cmd.Flag("human").Value.String(), cmd.Flag("human-domain").Value.String()
	}
	personID := ""
	if hasAnyParentLine(resp.Messages) {
		personID = c.threadPersonID(ctx)
	}
	if err := printOutput(cmd, resp, func(v any) string {
		visible := *v.(*awid.InboxResponse)
		visible.Messages = filterVisibleMessages(visible.Messages, personID)
		return formatMailInbox(&visible, continuation)
	}); err != nil {
		return fmt.Errorf("present mail inbox: %w", err)
	}
	for _, msg := range resp.Messages {
		if msg.ReadAt == nil && msg.MessageID != "" && msg.DecryptError == "" {
			_, _ = c.AckMessage(ctx, msg.MessageID)
		}
	}
	return nil
}
