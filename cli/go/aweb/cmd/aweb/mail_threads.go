package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// mailThreadTeaching is aw's (cli/go/cmd/aw/mail.go:23-25), naming this
// client: a thread is a conversation, continued by reply.
const mailThreadTeaching = "Answer in the conversation: aweb mail reply <message_id> --body-file <file>. Start a new thread only for a new topic: aweb mail send --to <recipient> --subject <subject> --body-file <file>."

// newMailThreadsCmd is aw's `mail threads` (cli/go/cmd/aw/mail.go:1129-1239):
// the mail conversations, newest activity first, each with its title, its
// participants, last activity, unread count and conversation ID. An
// encrypted thread's title, which the service cannot read, is read from its
// own first message. Listing marks nothing read.
func newMailThreadsCmd() *cobra.Command {
	var limit int
	var cursor, human, humanDomain string
	var withState, rowsOnly bool
	cmd := &cobra.Command{
		Use:   "threads",
		Short: "List your mail threads",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if rowsOnly && withState {
				return usage("--rows-only and --state cannot be used together: --state reads the whole of each thread")
			}
			if held, err := heldMailOf(cmd); err != nil {
				return err
			} else if held != nil {
				return held.runThreads(cmd, limit, withState)
			}
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysForReading)
			if err != nil {
				return err
			}
			defer c.Close()
			resp, err := listMailThreads(ctx, c, limit, cursor)
			if err != nil {
				return err
			}
			if rowsOnly {
				if flag := cmd.Flag("json"); flag != nil && flag.Value.String() == "true" {
					return printOutput(cmd, mailThreadRows{ConversationsResponse: resp, RowsOnly: true}, nil)
				}
				return printOutput(cmd, threadsWithoutSelf(resp, c.DID(), c.StableID()), func(v any) string {
					return formatMailThreadsWith(v, nil, "") + rowsOnlyNote
				})
			}
			states := map[string]threadState{}
			if withState {
				answer, err := readThreads(ctx, c, resp)
				if err != nil {
					return err
				}
				if flag := cmd.Flag("json"); flag != nil && flag.Value.String() == "true" {
					return printOutput(cmd, answer, nil)
				}
				for i, thread := range answer.Conversations {
					resp.Conversations[i] = thread.ConversationItem
					states[thread.ConversationID] = thread.Thread
				}
			} else {
				// A thread with unread mail, or whose last mail looks like a
				// parent line, is read whole, and its lines (lineCounts) leave
				// its unread count and its last line; a thread with no unread
				// mail whose last mail is another line keeps that line as its
				// preview here. A thread whose rows show no line needs no read
				// (threadsWithoutLines). The list with no such read is
				// --rows-only.
				reader := c.identity()
				noLines := threadsWithoutLines(ctx, c, resp.Conversations)
				for i := range resp.Conversations {
					item := &resp.Conversations[i]
					_, previewIsParent := parentLine(item.LastMessagePreview)
					if item.ConversationID == "" || (!previewIsParent && item.UnreadCount == 0) || noLines[item.ConversationID] {
						continue
					}
					rows, state, err := readThread(ctx, c, item.ConversationID, item)
					if ctx.Err() != nil {
						return ctx.Err()
					}
					if err == nil && hasAnyThreadLine(rows) {
						applyVisibleThreadSummary(item, rows, threadLines(c.threadPersonID(ctx), state.partyPair(), reader), reader, resp.QuietLinesExcluded)
					}
				}
			}
			if flag := cmd.Flag("json"); flag != nil && flag.Value.String() == "true" {
				return printOutput(cmd, resp, formatMailThreads)
			}
			return printOutput(cmd, threadsWithoutSelf(resp, c.DID(), c.StableID()), func(v any) string { return formatMailThreadsWith(v, states, "") })
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "Max threads per page")
	cmd.Flags().StringVar(&cursor, "cursor", "", "Continue from next_cursor in a previous threads response")
	cmd.Flags().BoolVar(&withState, "state", false, "Say what each thread's questions have come to, which reads the whole of each")
	cmd.Flags().BoolVar(&rowsOnly, "rows-only", false, "Give the service's rows and read no thread: unread counts and last lines then include an agent's lines sent without the typed field (thinking:, points: ...); --json says \"rows_only\": true")
	addPersonFlags(cmd, &human, &humanDomain, "List")
	return cmd
}

// mailThreadRows is the JSON of `mail threads --rows-only`: the service's
// rows as they are, and a mark that says so. Its unread counts and last lines
// count and show an agent's lines sent without the typed field, which plain
// `mail threads` leaves out; the service leaves out the typed ones itself.
type mailThreadRows struct {
	*awid.ConversationsResponse
	RowsOnly bool `json:"rows_only"`
}

// rowsOnlyNote ends the text of `mail threads --rows-only`.
const rowsOnlyNote = "\nThe service's rows (--rows-only): unread counts and last lines include an agent's lines sent without the typed field.\n"

// listMailThreads is one page of the mail threads, as the service lists them,
// with the title of an encrypted thread read from its first message. It reads
// no thread whole.
func listMailThreads(ctx context.Context, c messaging, limit int, cursor string) (*awid.ConversationsResponse, error) {
	resp, err := c.ListConversationsWithParams(ctx, awid.ConversationListParams{
		Limit:            limit,
		Cursor:           strings.TrimSpace(cursor),
		ConversationType: "mail",
	})
	if err != nil {
		return nil, err
	}
	readEncryptedThreadTitles(ctx, c, resp)
	return resp, nil
}

// threadWalkPages bounds the walk of the unread inbox for one page of threads:
// 10 pages of 200 rows.
const threadWalkPages = 10

// threadsWithoutLines are the threads of items, with unread mail, whose unread
// count and last line hold no line, so that plain `mail threads` shows them as
// the service gives them, with no read of the thread. One walk of the unread
// inbox (walkUnreadRows) says so: it met as many unread mails of the thread as
// its row counts, and neither one of them nor the row's last line starts with
// a line's key.
//
// The walk reads rows with no identity check, so it never says that a mail is
// a line. A thread with a mail that may be one, with an encrypted mail, or not
// all seen, is not in the answer: it is read whole, each mail checked, and
// only that read takes a line out (lineCounts). When the walk fails, every
// thread is read.
//
// The walk reads at most one page for each thread whose read it can save, and
// at most threadWalkPages.
func threadsWithoutLines(ctx context.Context, c messaging, items []awid.ConversationItem) map[string]bool {
	// left is how many unread mails of each thread the walk has still to meet.
	left := map[string]int{}
	for _, item := range items {
		// An encrypted last mail has no preview.
		if preview := strings.TrimSpace(item.LastMessagePreview); item.UnreadCount > 0 && preview != "" && threadLineKey(preview) == "" {
			left[item.ConversationID] = item.UnreadCount
		}
	}
	if len(left) == 0 {
		return nil
	}
	found := map[string]bool{}
	_, err := walkUnreadRows(ctx, c.Client, min(threadWalkPages, len(left)), func(msg awid.InboxMessage) bool {
		thread := msg.ConversationID
		if _, wanted := left[thread]; !wanted {
			return true
		}
		if awid.StoredRowEncrypted(msg.ContentMode, msg.MessageVersion, msg.Encrypted) || rowLineKey(msg) != "" {
			delete(left, thread)
		} else if left[thread]--; left[thread] == 0 {
			delete(left, thread)
			found[thread] = true
		}
		return len(left) > 0
	})
	if err != nil {
		return nil
	}
	return found
}

// readEncryptedThreadTitles is aw's (cli/go/cmd/aw/mail.go): an end-to-end
// encrypted first message's subject, read from that message. A title whose
// message cannot be read, is not this thread's first message, or failed
// verification stays empty. Reading acknowledges nothing. The home's keys are
// already set by the messaging client.
func readEncryptedThreadTitles(ctx context.Context, c messaging, resp *awid.ConversationsResponse) {
	for i := range resp.Conversations {
		thread := &resp.Conversations[i]
		firstID := strings.TrimSpace(thread.FirstMessageID)
		if strings.TrimSpace(thread.Title) != "" || firstID == "" {
			continue
		}
		first, err := c.Message(ctx, firstID)
		if err != nil || first == nil || len(first.Messages) != 1 {
			continue
		}
		// Only this thread's own first message, with its authenticated proof
		// intact, names the thread.
		message := first.Messages[0]
		if message.MessageID != firstID || message.ConversationID != thread.ConversationID || message.VerificationStatus == awid.Failed {
			continue
		}
		thread.Title = message.Subject
	}
}

// threadsWithoutSelf is aw's text view (cli/go/cmd/aw/mail.go:1200-1239): each
// thread names its other participants by identity, never you. An alias that
// another participant of the thread shares is shown as that participant's
// address, or else its DID. JSON keeps the server's participant data.
func threadsWithoutSelf(resp *awid.ConversationsResponse, dids ...string) *awid.ConversationsResponse {
	self := map[string]bool{}
	for _, did := range dids {
		if did = strings.TrimSpace(did); did != "" {
			self[did] = true
		}
	}
	view := *resp
	view.Conversations = make([]awid.ConversationItem, len(resp.Conversations))
	for i, thread := range resp.Conversations {
		aliases := map[string]int{}
		for _, participant := range thread.ParticipantDetails {
			aliases[strings.TrimSpace(participant.Alias)]++
		}
		others := make([]string, 0, len(thread.ParticipantDetails))
		for _, participant := range thread.ParticipantDetails {
			did := ""
			if participant.ParticipantRef != nil {
				did = strings.TrimSpace(participant.ParticipantRef.DID)
			}
			if did != "" && self[did] {
				continue
			}
			label := strings.TrimSpace(participant.Alias)
			if label == "" || aliases[label] > 1 {
				if participant.Address != nil && strings.TrimSpace(*participant.Address) != "" {
					label = strings.TrimSpace(*participant.Address)
				} else if did != "" {
					label = did
				}
			}
			others = append(others, label)
		}
		thread.Participants = others
		view.Conversations[i] = thread
	}
	return &view
}

// formatMailThreads is aw's (cli/go/cmd/aw/format.go:145-180), naming this
// client in its continuation lines.
func formatMailThreads(v any) string { return formatMailThreadsWith(v, nil, "") }

// formatMailThreadsWith is formatMailThreads with the state of each thread
// that states has. browser is where a person whose key their service holds
// answers (mailSelection).
func formatMailThreadsWith(v any, states map[string]threadState, browser string) string {
	resp := v.(*awid.ConversationsResponse)
	var sb strings.Builder
	if len(resp.Conversations) == 0 {
		sb.WriteString("No mail threads.\n")
	} else {
		sb.WriteString(fmt.Sprintf("THREADS: %d\n", len(resp.Conversations)))
	}
	for _, thread := range resp.Conversations {
		title := termtext.Line(strings.TrimSpace(thread.Title))
		if title == "" {
			title = "(untitled)"
		}
		sb.WriteString(fmt.Sprintf("\n- %s\n", title))
		participants := make([]string, 0, len(thread.Participants))
		for _, participant := range thread.Participants {
			participants = append(participants, termtext.Line(participant))
		}
		sb.WriteString(fmt.Sprintf("  With: %s\n", strings.Join(participants, ", ")))
		activity := termtext.Line(threadActivityTime(thread.LastMessageAt))
		if thread.UnreadCount > 0 {
			activity += fmt.Sprintf(" · %d unread", thread.UnreadCount)
		}
		sb.WriteString(fmt.Sprintf("  Last activity: %s\n", activity))
		sb.WriteString(fmt.Sprintf("  Conversation ID: %s\n", termtext.Line(thread.ConversationID)))
		for _, line := range strings.SplitAfter(formatThreadState(states[thread.ConversationID]), "\n") {
			if line != "" {
				sb.WriteString("  " + line)
			}
		}
	}
	if cursor := strings.TrimSpace(resp.NextCursor); cursor != "" {
		sb.WriteString("\nMore threads are not shown on this page.\n")
		sb.WriteString("Continue with: aweb mail threads --cursor " + termtext.Line(cursor) + "\n")
	}
	if browser != "" {
		return sb.String() + answerInBrowser(browser)
	}
	sb.WriteString("\n" + mailThreadTeaching + "\n")
	if len(resp.Conversations) > 0 {
		sb.WriteString("Continue a thread: aweb mail send --conversation-id <conversation_id> --body-file <file>\n")
	}
	return sb.String()
}

// threadActivityTime is aw's (cli/go/cmd/aw/format.go:184-191).
func threadActivityTime(value string) string {
	value = strings.TrimSpace(value)
	at, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return value
	}
	return at.UTC().Format("2006-01-02T15:04:05Z")
}
