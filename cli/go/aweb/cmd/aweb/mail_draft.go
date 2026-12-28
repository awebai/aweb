package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/awebai/aw/aweb/awid"
	streampolicy "github.com/awebai/aw/aweb/run"
	"github.com/spf13/cobra"
)

// maxDraftLineBytes bounds one line of `mail draft --stdin`: a draft's text
// at its limit, JSON-escaped, and its other fields.
const maxDraftLineBytes = 8 * awid.MaxMessageDraftTextBytes

// draftLine is one line of `mail draft --stdin`.
type draftLine struct {
	ConversationID string `json:"conversation_id"`
	MessageID      string `json:"message_id"`
	InReplyTo      string `json:"in_reply_to"`
	Seq            int    `json:"seq"`
	Kind           string `json:"kind"`
	Text           string `json:"text"`
	Final          bool   `json:"final"`
}

func (l draftLine) draft() awid.MessageDraft {
	return awid.MessageDraft{
		ConversationID: strings.TrimSpace(l.ConversationID),
		MessageID:      strings.TrimSpace(l.MessageID),
		InReplyTo:      strings.TrimSpace(l.InReplyTo),
		Seq:            l.Seq,
		Kind:           strings.TrimSpace(l.Kind),
		Text:           l.Text,
		Final:          l.Final,
	}
}

// newMailDraftCmd shows the readers of a mail conversation a mail while it is
// written (docs/mail-and-chat.md, "Live drafts of a mail"). A draft is
// unsigned and never stored; the mail sent with the same message ID replaces
// it (`aweb mail reply --draft-message-id`).
func newMailDraftCmd() *cobra.Command {
	var conversationID, messageID, inReplyTo, kind, body, bodyFile string
	var seq int
	var final, stdin, local bool
	cmd := &cobra.Command{
		Use:   "draft",
		Short: "Show a mail to its readers while you write it",
		Long: "Show a mail to its readers while you write it.\n\n" +
			"A draft is the whole text so far of a mail that is not sent yet. Nothing is\n" +
			"stored and nothing is signed: a reader with an open event stream sees it, and\n" +
			"the mail sent with the same message ID replaces it\n" +
			"(aweb mail reply <message-id> --draft-message-id <id>).\n\n" +
			"A draft is plaintext to the server, so a conversation that is end-to-end\n" +
			"encrypted, or whose encryption cannot be read, gets none.\n\n" +
			"With --stdin, read one draft for each line, as a JSON object with the fields\n" +
			"conversation_id, message_id, in_reply_to, seq, kind, text and final, until the\n" +
			"input ends. When drafts arrive faster than the server takes them, only the\n" +
			"newest text and the newest status of each mail are sent. A line that is not a\n" +
			"valid draft is reported on standard error and dropped, and never replaces a\n" +
			"draft that waits. A draft that fails is reported on standard error and not\n" +
			"sent again, except a final or a step draft that the server refused as too\n" +
			"fast (429): it is sent one time more after the wait.\n\n" +
			"With --local, send nothing to the server: hand each draft to the event streams\n" +
			"that this user runs on this machine with --local-drafts. It is a stopgap for a\n" +
			"server that has no live drafts, for one machine and one user. The draft's\n" +
			"author is this home's member; no server checks the conversation, its\n" +
			"encryption is not read, and with no stream the draft is lost.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			single := conversationID != "" || messageID != "" || inReplyTo != "" || seq != 0 ||
				body != "" || bodyFile != "" || final || cmd.Flags().Changed("kind")
			if stdin && single {
				return errors.New("--stdin reads every field from its lines; it takes no other draft flag")
			}
			if stdin && fileInSession(cmd.InOrStdin()) {
				return refuse("file_outside_agent", "Nothing was sent: in an agent's session --stdin takes the lines of a program, not a file. Give a file with --body-file.")
			}
			ctx := commandContext(cmd)
			kind = strings.TrimSpace(kind)
			if local {
				send, done, err := newLocalDraftSend(cmd)
				if err != nil {
					return err
				}
				defer done()
				if stdin {
					// No server holds a pace on the local path.
					return sendDraftLines(ctx, cmd.InOrStdin(), cmd.ErrOrStderr(), 0, func(ctx context.Context, draft awid.MessageDraft) error {
						_, err := send(ctx, draft)
						return err
					})
				}
				text, err := draftBody(kind, body, bodyFile)
				if err != nil {
					return err
				}
				draft := awid.MessageDraft{
					ConversationID: strings.TrimSpace(conversationID),
					MessageID:      strings.TrimSpace(messageID),
					InReplyTo:      strings.TrimSpace(inReplyTo),
					Seq:            seq,
					Kind:           kind,
					Text:           text,
					Final:          final,
				}
				streams, err := send(ctx, draft)
				if err != nil {
					return err
				}
				return printOutput(cmd, map[string]any{"status": "local", "streams": streams, "message_id": draft.MessageID, "seq": draft.Seq}, func(any) string {
					return fmt.Sprintf("Draft %d of message %s handed to %d local event stream(s)\n", draft.Seq, draft.MessageID, streams)
				})
			}
			if stdin {
				c, err := newMessagingClient(ctx, cmd, keysUnused)
				if err != nil {
					return err
				}
				defer c.Close()
				return sendDraftLines(ctx, cmd.InOrStdin(), cmd.ErrOrStderr(), awid.MessageDraftMinInterval, plaintextDrafts(c.Client.MailConversationEncryption, c.Client.SendMessageDraft))
			}
			text, err := draftBody(kind, body, bodyFile)
			if err != nil {
				return err
			}
			draft := awid.MessageDraft{
				ConversationID: strings.TrimSpace(conversationID),
				MessageID:      strings.TrimSpace(messageID),
				InReplyTo:      strings.TrimSpace(inReplyTo),
				Seq:            seq,
				Kind:           kind,
				Text:           text,
				Final:          final,
			}
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			if err := plaintextDrafts(c.Client.MailConversationEncryption, c.Client.SendMessageDraft)(ctx, draft); err != nil {
				return err
			}
			return printOutput(cmd, map[string]any{"status": "accepted", "message_id": draft.MessageID, "seq": draft.Seq}, func(any) string {
				return fmt.Sprintf("Draft %d of message %s accepted\n", draft.Seq, draft.MessageID)
			})
		},
	}
	cmd.Flags().StringVar(&conversationID, "conversation-id", "", "The mail conversation of the draft")
	cmd.Flags().StringVar(&messageID, "message-id", "", "The message ID that the final mail will have")
	cmd.Flags().StringVar(&inReplyTo, "in-reply-to", "", "The mail of the conversation that the draft answers")
	cmd.Flags().IntVar(&seq, "seq", 0, "1 for the first draft of a message ID, then one more for each")
	cmd.Flags().StringVar(&kind, "kind", "text", "text: the whole mail so far. thinking: one line that says what you do now. model_thinking: your model's thinking so far. step: one short line that describes a step of work with a tool, or no text. received, thinking_started: a mark with no text")
	cmd.Flags().BoolVar(&final, "final", false, "This is the last draft of the message ID")
	cmd.Flags().StringVar(&body, "body", "", "The whole text so far (inline; prefer --body-file)")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "Read the whole text so far from this file")
	cmd.Flags().BoolVar(&stdin, "stdin", false, "Read drafts from standard input, one JSON object for each line")
	cmd.Flags().BoolVar(&local, "local", false, "A stopgap: hand the drafts to this user's event streams on this machine (events stream --local-drafts), and send nothing to the server")
	return cmd
}

// errDraftWithheld is the answer for a later draft of a mail whose drafts
// were refused: plaintextDrafts said why once.
var errDraftWithheld = errors.New("draft withheld")

// plaintextDrafts sends a draft only into a conversation that reads as
// plaintext. A draft is plaintext to the server, so a conversation that is
// end-to-end encrypted, or whose encryption cannot be read, gets none: the
// same reading `mail send` uses for a continuation
// (awid.Client.MailConversationEncryption), taken once for each conversation
// and message ID, at its first draft. An encrypted mail that arrives later
// makes the server refuse the next draft (409); the conversation is then read
// again, and if it no longer reads as plaintext the drafts stop there. Either
// refusal says so once; the later drafts of that mail are withheld
// (errDraftWithheld), and sendDraftLines reports nothing more for them.
func plaintextDrafts(read func(context.Context, string) (awid.ConversationEncryptionReading, error), send func(context.Context, awid.MessageDraft) error) func(context.Context, awid.MessageDraft) error {
	var mu sync.Mutex
	plain := map[string]bool{}
	withhold := func(draft awid.MessageDraft, key string) error {
		reading, err := read(context.WithoutCancel(context.Background()), draft.ConversationID)
		if err == nil && reading.State == awid.ConversationPlaintext {
			return nil
		}
		mu.Lock()
		plain[key] = false
		mu.Unlock()
		why := "the conversation is end-to-end encrypted"
		switch {
		case err != nil:
			why = "whether the conversation is end-to-end encrypted could not be read (" + err.Error() + ")"
		case reading.State == awid.ConversationEncryptionUnknown:
			why = "whether the conversation is end-to-end encrypted could not be read (" + reading.Reason + ")"
		}
		return fmt.Errorf("no draft of message %s is sent: %s, and a draft is plaintext to the server", draft.MessageID, why)
	}
	return func(ctx context.Context, draft awid.MessageDraft) error {
		key := draft.ConversationID + "\x00" + draft.MessageID
		mu.Lock()
		allowed, known := plain[key]
		mu.Unlock()
		if known && !allowed {
			return errDraftWithheld
		}
		if !known {
			if refused := withhold(draft, key); refused != nil {
				return refused
			}
			mu.Lock()
			plain[key] = true
			mu.Unlock()
		}
		err := send(ctx, draft)
		var apiErr *awid.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict {
			if refused := withhold(draft, key); refused != nil {
				return refused
			}
		}
		return err
	}
}

// draftBody is the text of the one draft that the flags describe, for its
// trimmed kind. A mark has no text, so it takes no body, and a step may have
// none.
func draftBody(kind, body, bodyFile string) (string, error) {
	if (awid.IsMessageDraftMark(kind) || kind == "step") && body == "" && bodyFile == "" {
		return "", nil
	}
	return resolveMailBody(body, bodyFile)
}

// draftSlot names where a draft waits to be sent. A mail's answer so far (a
// text draft) and its status (every other kind) wait apart, as the server
// holds them: a status says what happens now and carries no answer, so it
// must not replace the answer's newest text.
func draftSlot(draft awid.MessageDraft) string {
	if draft.Kind == "" || draft.Kind == "text" {
		return draft.MessageID + "\x00text"
	}
	return draft.MessageID + "\x00status"
}

// draftResendAfter says whether a draft that failed with err is sent one time
// more, and after how long. Only the server answers 429 (too fast), so only
// the server path resends. Only the final draft and a step are resent: no
// later draft of the mail says again what they say. The wait is the answer's
// Retry-After (run.RetryAfterWait, the one parser), or else interval. A value
// that it reads as its cap (one it cannot read, or one of 5 minutes or more)
// is no hint: a live draft does not wait that long.
func draftResendAfter(err error, draft awid.MessageDraft, interval time.Duration) (time.Duration, bool) {
	if status, ok := awid.HTTPStatusCode(err); !ok || status != http.StatusTooManyRequests || !(draft.Final || draft.Kind == "step") {
		return 0, false
	}
	if header, ok := awid.HTTPRetryAfter(err); ok {
		if wait, ok := streampolicy.RetryAfterWait(header, time.Now()); ok && wait < streampolicy.StreamRetryAfterMax {
			return wait, true
		}
	}
	return interval, true
}

// sendDraftLines sends the drafts read from in, one JSON object for each
// line, until in ends. A line is replaced by a newer line of the same mail
// and the same slot (draftSlot) that arrives before it is sent, so a slow
// server gets the newest text and the newest status, and not a queue. What
// waits is sent in the order of its lines, so a reader gets each mail's seq in
// order. A send starts interval after the last one ended. A line that is not
// a valid draft (awid.MessageDraft.Validate) is reported on errOut and dropped
// before it waits, so it never replaces a draft that waits. A send that fails
// is reported on errOut and dropped: a draft is worth nothing later. The one
// exception is draftResendAfter's.
func sendDraftLines(ctx context.Context, in io.Reader, errOut io.Writer, interval time.Duration, send func(context.Context, awid.MessageDraft) error) error {
	var mu sync.Mutex
	waiting := map[string]awid.MessageDraft{}
	var order []string
	wake := make(chan struct{}, 1)
	var readErr error
	done := make(chan struct{})

	go func() {
		defer close(done)
		scanner := bufio.NewScanner(in)
		scanner.Buffer(make([]byte, 0, 64*1024), maxDraftLineBytes)
		for scanner.Scan() {
			raw := strings.TrimSpace(scanner.Text())
			if raw == "" {
				continue
			}
			var line draftLine
			decoder := json.NewDecoder(strings.NewReader(raw))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&line); err != nil {
				fmt.Fprintf(errOut, "aweb mail draft: a line is not a draft: %v\n", err)
				continue
			}
			draft := line.draft()
			if err := draft.Validate(); err != nil {
				fmt.Fprintf(errOut, "aweb mail draft: draft %d of message %s: %v\n", draft.Seq, draft.MessageID, err)
				continue
			}
			slot := draftSlot(draft)
			mu.Lock()
			if _, held := waiting[slot]; held {
				order = slices.DeleteFunc(order, func(other string) bool { return other == slot })
			}
			order = append(order, slot)
			waiting[slot] = draft
			mu.Unlock()
			select {
			case wake <- struct{}{}:
			default:
			}
		}
		readErr = scanner.Err()
	}()

	next := func() (awid.MessageDraft, bool) {
		mu.Lock()
		defer mu.Unlock()
		if len(order) == 0 {
			return awid.MessageDraft{}, false
		}
		slot := order[0]
		order = order[1:]
		draft := waiting[slot]
		delete(waiting, slot)
		return draft, true
	}
	sleep := func(d time.Duration) bool {
		wait := time.NewTimer(d)
		defer wait.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-wait.C:
			return true
		}
	}
	// The next send starts interval after the last one ended: the server
	// refuses a faster draft of a mail, and a newer line that arrives during
	// the wait replaces the one that waits.
	var lastEnded time.Time
	pace := func() bool {
		return lastEnded.IsZero() || sleep(interval-time.Since(lastEnded))
	}
	flush := func() {
		for {
			mu.Lock()
			held := len(order) > 0
			mu.Unlock()
			if !held || !pace() {
				return
			}
			draft, ok := next()
			if !ok {
				return
			}
			err := send(ctx, draft)
			lastEnded = time.Now()
			if wait, again := draftResendAfter(err, draft, interval); again {
				// A newer line of the same slot says it better: it goes next.
				mu.Lock()
				_, newer := waiting[draftSlot(draft)]
				mu.Unlock()
				if !newer && sleep(wait) {
					err = send(ctx, draft)
					lastEnded = time.Now()
				}
			}
			if err != nil && ctx.Err() == nil && !errors.Is(err, errDraftWithheld) {
				fmt.Fprintf(errOut, "aweb mail draft: draft %d of message %s: %v\n", draft.Seq, draft.MessageID, err)
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
			flush()
		case <-done:
			flush()
			if readErr != nil {
				return fmt.Errorf("read drafts: %w", readErr)
			}
			return nil
		}
	}
}
