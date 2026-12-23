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
			count, err := countUnreadMail(ctx, c, func() string { return c.threadPersonID(ctx) })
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
// pages of 200, as rows (walkUnreadRows), each row counted but a mail that
// counts as a line (lineCounts). A row only looks like a line: a row that may
// count (lineClass: candidate) is taken out only when its checked copy counts
// (countedLines, after the walk), and a row whose copy cannot be read is
// counted. personID is resolved only when an unread row looks like a line.
func countUnreadMail(ctx context.Context, c messaging, personID func() string) (int, error) {
	count := 0
	person, resolved := "", false
	candidates := map[string][]awid.InboxMessage{}
	var conversations []string
	_, err := walkUnreadRows(ctx, c.Client, 0, func(msg awid.InboxMessage) bool {
		count++
<<<<<<< HEAD
		if awid.StoredRowEncrypted(msg.ContentMode, msg.MessageVersion, msg.Encrypted) || threadLineKey(msg.Body) == "" || personID == nil {
=======
		if awid.StoredRowEncrypted(msg.ContentMode, msg.MessageVersion, msg.Encrypted) || rowLineKey(msg) == "" || personID == nil {
>>>>>>> origin/one-organisation
			return true
		}
		if !resolved {
			person, resolved = personID(), true
		}
		if lineClass(msg, person) == candidate {
			if candidates[msg.ConversationID] == nil {
				conversations = append(conversations, msg.ConversationID)
			}
			candidates[msg.ConversationID] = append(candidates[msg.ConversationID], msg)
		}
		return true
	})
	if err != nil {
		return 0, err
	}
	pairs, checks := newThreadPairs(c), newLineChecks(c)
	for _, conversation := range conversations {
		lines, err := countedLines(ctx, checks, conversation, candidates[conversation], person, func(m awid.InboxMessage) func() [2]string { return pairs.of(ctx, m) })
		if err != nil {
			// The rows of this thread stay counted.
			continue
		}
		count -= len(lines)
	}
	return count, nil
}

// walkUnreadRows reads this identity's unread inbox as the service stores it,
// in pages of 200, with no identity check and no decryption, and gives each
// row to visit until visit returns false or the inbox ends. maxPages > 0
// reads at most that many pages. It refuses a continuation that repeats or is
// empty. done says that the walk saw the whole unread inbox, or that visit
// stopped it.
func walkUnreadRows(ctx context.Context, client *aweb.Client, maxPages int, visit func(awid.InboxMessage) bool) (done bool, err error) {
	cursor := ""
	seen := map[string]bool{}
	for pages := 1; ; pages++ {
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
			return false, err
		}
		for _, msg := range page.Messages {
			if !visit(msg) {
				return true, nil
			}
		}
		if !page.HasMore {
			return true, nil
		}
		if maxPages > 0 && pages >= maxPages {
			return false, nil
		}
		cursor = strings.TrimSpace(page.NextCursor)
		if cursor == "" || seen[cursor] {
			return false, errors.New("unread mail count: invalid inbox continuation")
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
	continuation := inboxContinuation{mailSelection: mailSelectionOf(cmd), showAll: showAll, limit: limit}
	personID := ""
	if hasAnyThreadLine(resp.Messages) {
		personID = c.threadPersonID(ctx)
	}
<<<<<<< HEAD
	if flag := cmd.Flag("identity-home"); flag != nil {
		continuation.identityHome = flag.Value.String()
	}
	if personRequested(cmd) {
		continuation.human, continuation.humanDomain = cmd.Flag("human").Value.String(), cmd.Flag("human-domain").Value.String()
	}
	personID := ""
	if hasAnyThreadLine(resp.Messages) {
		personID = c.threadPersonID(ctx)
	}
=======
>>>>>>> origin/one-organisation
	// The mails of the page that count as lines (lineCounts), each by the
	// pair of its own thread.
	lines := map[string]bool{}
	pairs, reader := newThreadPairs(c), c.identity()
	for _, msg := range resp.Messages {
		if lineCounts(msg, personID, pairs.of(ctx, msg), reader) {
			lines[msg.MessageID] = true
		}
	}
	presented := map[string]bool{}
	if err := printOutput(cmd, resp, func(v any) string {
		visible := *v.(*awid.InboxResponse)
		visible.Messages = filterVisibleMessages(visible.Messages, func(msg awid.InboxMessage) bool { return lines[msg.MessageID] })
		for _, msg := range visible.Messages {
			presented[msg.MessageID] = true
		}
		return formatMailInbox(&visible, continuation)
	}); err != nil {
		return fmt.Errorf("present mail inbox: %w", err)
	}
	if flag := cmd.Flag("json"); flag != nil && flag.Value.String() == "true" {
		// --json presents every mail of the page (printOutput).
		for _, msg := range resp.Messages {
			presented[msg.MessageID] = true
		}
	}
	// A mail is marked read only when it was presented, or it counts as a
	// line, which a reader never presents.
	for _, msg := range resp.Messages {
		if msg.ReadAt == nil && msg.MessageID != "" && msg.DecryptError == "" && (presented[msg.MessageID] || lines[msg.MessageID]) {
			_, _ = c.AckMessage(ctx, msg.MessageID)
		}
	}
	return nil
}
