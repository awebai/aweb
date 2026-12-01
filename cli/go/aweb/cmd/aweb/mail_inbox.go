package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/spf13/cobra"
)

// newMailInboxCmd is aw's `mail inbox --count-only`
// (cli/go/cmd/aw/mail.go:788-838): every unread message counted, page by
// page, with nothing acknowledged, displayed or decrypted. aw's listing, which
// acknowledges what it shows, is not in this client, so --count-only is
// required.
func newMailInboxCmd() *cobra.Command {
	var countOnly, showAll bool
	var limit int
	var cursor string
	cmd := &cobra.Command{
		Use:   "inbox",
		Short: "Count unread mail without acknowledging it",
		Args:  cobra.NoArgs,
		PreRunE: func(cmd *cobra.Command, _ []string) error {
			if !countOnly {
				return errors.New("mail inbox in this client counts unread mail only: pass --count-only")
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
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			count, err := countUnreadMail(ctx, c.Client)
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
	cmd.Flags().BoolVar(&showAll, "show-all", false, "Refused with --count-only: it counts unread messages")
	cmd.Flags().IntVar(&limit, "limit", 50, "Refused with --count-only: it counts every page")
	cmd.Flags().StringVar(&cursor, "cursor", "", "Refused with --count-only: it counts every page")
	return cmd
}

// countUnreadMail is aw's (cli/go/cmd/aw/mail.go): the unread inbox walked in
// pages of 200, refusing a continuation that repeats or is empty.
func countUnreadMail(ctx context.Context, client *aweb.Client) (int, error) {
	count := 0
	cursor := ""
	seen := map[string]bool{}
	for {
		path := "/v1/messages/inbox?unread_only=true&limit=200"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		var page struct {
			Messages   []json.RawMessage `json:"messages"`
			HasMore    bool              `json:"has_more"`
			NextCursor string            `json:"next_cursor"`
		}
		if err := client.Get(ctx, path, &page); err != nil {
			return 0, err
		}
		count += len(page.Messages)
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
