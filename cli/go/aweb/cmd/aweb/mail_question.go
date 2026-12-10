package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// A question's state.
const (
	questionOpen      = "open"
	questionAnswered  = "answered"
	questionWithdrawn = "withdrawn"
)

// threadState is what a thread's signed mail says of its questions, read the
// same by both participants.
type threadState struct {
	Resolved  bool             `json:"resolved"`
	Questions []threadQuestion `json:"questions"`
	// Unknown says why the thread's state cannot be told now: what is above
	// is only as far as it could be read.
	Unknown string `json:"unknown,omitempty"`
}

// threadQuestion is one question of a thread. ClosedBy is the message that
// answered or withdrew it.
type threadQuestion struct {
	MessageID string   `json:"message_id"`
	Choices   []string `json:"choices"`
	State     string   `json:"state"`
	Choice    int      `json:"choice,omitempty"`
	ClosedBy  string   `json:"closed_by,omitempty"`
	asker     threadIdentity
	person    threadIdentity
}

// threadIdentity is a participant as a signature names them.
type threadIdentity struct{ did, stableID string }

// is reports whether both are one identity: its stable ID, which outlives a
// key, where either has one.
func (a threadIdentity) is(b threadIdentity) bool {
	if a.stableID != "" || b.stableID != "" {
		return a.stableID == b.stableID
	}
	return a.did != "" && a.did == b.did
}

// open is the thread's open question, or nil. There is at most one.
func (s *threadState) open() *threadQuestion {
	if n := len(s.Questions); n > 0 && s.Questions[n-1].State == questionOpen {
		return &s.Questions[n-1]
	}
	return nil
}

func (s *threadState) question(messageID string) *threadQuestion {
	for i := range s.Questions {
		if s.Questions[i].MessageID == messageID {
			return &s.Questions[i]
		}
	}
	return nil
}

// savedThread is what this identity has accepted in a thread, which nothing
// read later decides again: the acts that counted, each by its message ID
// and the digest of what was signed, and the message that closed each
// question.
type savedThread struct {
	Accepted map[string]string `json:"accepted"`
	Closed   map[string]string `json:"closed"`
}

// threadStateOf is the state of the thread conversationID, whose whole mail
// is messages in the server's order, and what of it was accepted. A message
// of another conversation is none of its mail, and one the server repeats
// counts once.
func threadStateOf(conversationID string, messages []awid.InboxMessage, saved savedThread) (threadState, savedThread) {
	state := threadState{Questions: []threadQuestion{}}
	accepted := savedThread{Accepted: map[string]string{}, Closed: map[string]string{}}
	for _, message := range messages {
		act := message.ThreadAct()
		if act == nil || message.VerificationStatus == awid.Failed || message.VerificationStatus == awid.VerifiedLegacy {
			continue
		}
		id := message.MessageID
		if message.ConversationID != conversationID || accepted.Accepted[id] != "" {
			continue
		}
		sum := sha256.Sum256([]byte(message.SignedPayload + "\n" + message.Signature))
		digest := hex.EncodeToString(sum[:])
		if message.VerificationStatus != awid.Verified && message.VerificationStatus != awid.VerifiedCustodial && saved.Accepted[id] != digest {
			// What comes after it waits for it.
			state.Unknown = fmt.Sprintf("message %s cannot be checked (%s)", id, message.VerificationStatus)
			break
		}
		if state.apply(id, act, saved.Closed) {
			accepted.Accepted[id] = digest
		}
	}
	for _, question := range state.Questions {
		if question.ClosedBy != "" {
			accepted.Closed[question.MessageID] = question.ClosedBy
		} else if closer := saved.Closed[question.MessageID]; closer != "" && state.Unknown == "" {
			state.Unknown = fmt.Sprintf("question %s was closed by message %s, which the server does not show now", question.MessageID, closer)
		}
	}
	return state, accepted
}

// apply reports whether the act counts, having counted it.
func (s *threadState) apply(id string, act *awid.SignedThreadAct, closed map[string]string) bool {
	sender := threadIdentity{act.FromDID, act.FromStableID}
	open := s.open()
	closes := open != nil && open.MessageID == act.Question && (closed[open.MessageID] == "" || closed[open.MessageID] == id)
	switch act.Act {
	case awid.ThreadAsk:
		person := threadIdentity{act.ToDID, act.ToStableID}
		if open != nil || s.Resolved || person.stableID == "" || person.is(sender) {
			return false
		}
		s.Questions = append(s.Questions, threadQuestion{MessageID: id, Choices: act.Choices, State: questionOpen, asker: sender, person: person})
	case awid.ThreadAnswer:
		if !closes || !open.person.is(sender) || act.Choice > len(open.Choices) || open.Choices[act.Choice-1] != act.Text {
			return false
		}
		open.State, open.Choice, open.ClosedBy = questionAnswered, act.Choice, id
	case awid.ThreadWithdraw:
		if !closes || !open.asker.is(sender) {
			return false
		}
		open.State, open.ClosedBy = questionWithdrawn, id
	case awid.ThreadResolve, awid.ThreadReopen:
		resolved := act.Act == awid.ThreadResolve
		if open != nil || len(s.Questions) == 0 || s.Resolved == resolved {
			return false
		}
		last := s.Questions[len(s.Questions)-1]
		if !last.asker.is(sender) && !last.person.is(sender) {
			return false
		}
		s.Resolved = resolved
	}
	return true
}

// threadSettled is how long after a question is closed this identity saves
// what closed it: the server orders mail by when it received it, and two
// that cross may be stored a moment out of that order.
const threadSettled = time.Minute

var conversationUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// mailThreadAnswer is a window of a conversation's mail, and its thread.
type mailThreadAnswer struct {
	*awid.InboxResponse
	Thread threadState `json:"thread"`
}

// mailThreadsAnswer is a page of threads, each with its state.
type mailThreadsAnswer struct {
	Conversations []mailThreadItem `json:"conversations"`
	NextCursor    string           `json:"next_cursor,omitempty"`
}

type mailThreadItem struct {
	awid.ConversationItem
	Thread threadState `json:"thread"`
}

// readThreads is each thread of the page with its state, which reads the
// whole of each.
func readThreads(ctx context.Context, c messaging, page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
	answer := mailThreadsAnswer{Conversations: []mailThreadItem{}, NextCursor: page.NextCursor}
	for _, conversation := range page.Conversations {
		item := mailThreadItem{conversation, threadState{Questions: []threadQuestion{}}}
		if conversation.ConversationID != "" {
			_, state, err := readThread(ctx, c, conversation.ConversationID)
			if ctx.Err() != nil {
				return mailThreadsAnswer{}, ctx.Err()
			}
			if err != nil {
				item.Thread.Unknown = err.Error()
			} else {
				item.Thread = state
			}
		}
		answer.Conversations = append(answer.Conversations, item)
	}
	return answer, nil
}

// readThread is the whole mail of a conversation, in the server's order, and
// the state of its thread. It marks nothing read.
func readThread(ctx context.Context, c messaging, conversationID string) ([]awid.InboxMessage, threadState, error) {
	if !conversationUUID.MatchString(conversationID) {
		return nil, threadState{}, usage("%q is not a conversation ID", conversationID)
	}
	var messages []awid.InboxMessage
	cursor, seen := "", map[string]bool{}
	for {
		page, err := c.MailConversationWithParams(ctx, awid.MailConversationParams{ConversationID: conversationID, Limit: 500, Cursor: cursor, KeepUndecryptable: true})
		if err != nil {
			return nil, threadState{}, mailShowConversationError(err, conversationID)
		}
		messages = append(messages, page.Messages...)
		if !page.HasMore {
			break
		}
		cursor = strings.TrimSpace(page.NextCursor)
		if cursor == "" || seen[cursor] {
			return nil, threadState{}, errors.New("mail conversation: invalid continuation")
		}
		seen[cursor] = true
	}
	path := filepath.Join(c.State, "threads", conversationID+".json")
	saved := savedThread{}
	raw, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(raw, &saved)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return nil, threadState{}, fmt.Errorf("read what this thread has settled: %w", err)
	}
	state, accepted := threadStateOf(conversationID, messages, saved)
	if err := saveThread(path, saved, accepted, messages); err != nil {
		return nil, threadState{}, fmt.Errorf("save what this thread has settled: %w", err)
	}
	return messages, state, nil
}

// saveThread adds what was accepted, and has settled, to what is saved.
func saveThread(path string, saved, accepted savedThread, messages []awid.InboxMessage) error {
	settled := map[string]bool{}
	for _, message := range messages {
		at, err := time.Parse(time.RFC3339Nano, message.CreatedAt)
		settled[message.MessageID] = err == nil && time.Since(at) > threadSettled
	}
	if saved.Accepted == nil {
		saved.Accepted = map[string]string{}
	}
	if saved.Closed == nil {
		saved.Closed = map[string]string{}
	}
	changed := false
	for id, digest := range accepted.Accepted {
		if settled[id] && saved.Accepted[id] != digest {
			saved.Accepted[id], changed = digest, true
		}
	}
	for question, closer := range accepted.Closed {
		if settled[closer] && saved.Closed[question] != closer {
			saved.Closed[question], changed = closer, true
		}
	}
	if !changed {
		return nil
	}
	raw, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, raw, 0o600)
}

// threadActAnswer is what an act's command answers: the mail it sent, none
// when the thread said so already, and the thread after it.
type threadActAnswer struct {
	MessageID      string      `json:"message_id,omitempty"`
	ConversationID string      `json:"conversation_id"`
	Thread         threadState `json:"thread"`
}

// sendThreadAct sends req, which carries an act, and answers with the thread
// as it is then.
func sendThreadAct(ctx context.Context, c messaging, req *awid.SendMessageRequest) (threadActAnswer, error) {
	resp, err := c.SendMessageByIdentity(ctx, req)
	if err != nil {
		return threadActAnswer{}, networkError(err, firstNonEmpty(req.ToStableID, req.ConversationID))
	}
	if err := newThreadAnswered(req, resp); err != nil {
		return threadActAnswer{}, err
	}
	answer := threadActAnswer{MessageID: resp.MessageID, ConversationID: resp.ConversationID}
	if _, answer.Thread, err = readThread(ctx, c, resp.ConversationID); err != nil {
		// It was sent, whatever it now is.
		answer.Thread = threadState{Questions: []threadQuestion{}, Unknown: err.Error()}
	}
	return answer, nil
}

// threadMail is the mail an act is, in the thread messages are of.
func threadMail(conversationID string, messages []awid.InboxMessage, act awid.ThreadAct, body string) (*awid.SendMessageRequest, error) {
	for _, message := range messages {
		if awid.StoredRowEncrypted(message.ContentMode, message.MessageVersion, message.Encrypted) {
			return nil, usage("this thread is encrypted, and a question is plain mail: ask in a new thread")
		}
	}
	subject := ""
	if len(messages) > 0 {
		subject = replySubject("", messages[0].Subject)
	}
	return &awid.SendMessageRequest{ConversationID: conversationID, Subject: subject, Body: body, ThreadAct: &act}, nil
}

func unknownThread(state threadState) error {
	if state.Unknown == "" {
		return nil
	}
	return refuse("thread_unknown", "the state of this thread cannot be told now, so nothing was sent: %s", state.Unknown)
}

func numberedChoices(choices []string) string {
	var sb strings.Builder
	for i, choice := range choices {
		fmt.Fprintf(&sb, "%d. %s\n", i+1, choice)
	}
	return sb.String()
}

// newMailAskCmd asks the person the home's identity answers to.
func newMailAskCmd() *cobra.Command {
	var subject, body, bodyFile, conversationID string
	var choices []string
	cmd := &cobra.Command{
		Use:   "ask",
		Short: "Ask the person you answer to a question, with up to five choices",
		Long: "Ask the person you answer to a question, with up to five choices.\n\n" +
			"It starts a thread titled by --subject, or asks in the thread --conversation-id\n" +
			"names, which has one open question at a time. The person answers with a choice,\n" +
			"or replies; their answer arrives as mail.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			text, err := resolveMailBody(body, bodyFile)
			if err != nil {
				return err
			}
			act := awid.ThreadAct{Act: awid.ThreadAsk, Choices: choices}
			if !act.Valid() {
				return usage("a question has one to five choices: give each with --choice, one line of at most 200 characters, no two the same")
			}
			conversationID = strings.TrimSpace(conversationID)
			if (conversationID == "") == (strings.TrimSpace(subject) == "") {
				return usage("give --subject for a new thread, or --conversation-id to ask in one")
			}
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			who, err := executeWho(ctx, c.Home, "", teamServiceResolver)
			if err != nil {
				return fmt.Errorf("find the person you answer to: %w", err)
			}
			if who.Outcome != "nearest_human" || who.HumanID == nil {
				return refuse("no_person", "the person you answer to could not be established (%s), so the question was not sent", who.Reason)
			}
			var messages []awid.InboxMessage
			if conversationID != "" {
				var state threadState
				if messages, state, err = readThread(ctx, c, conversationID); err != nil {
					return err
				}
				if err := unknownThread(state); err != nil {
					return err
				}
				if state.open() != nil {
					return refuse("question_open", "this thread has an open question: %s", state.open().MessageID)
				}
				if state.Resolved {
					return refuse("thread_resolved", "this thread is resolved; to ask again in it, reopen it: aweb mail reopen %s", conversationID)
				}
				theirs := false
				for _, message := range messages {
					theirs = theirs || message.FromStableID == *who.HumanID || message.ToStableID == *who.HumanID
				}
				if !theirs {
					return refuse("not_your_person", "this thread is not with the person you answer to, %s", *who.HumanID)
				}
			}
			req, err := threadMail(conversationID, messages, act, text+"\n\n"+numberedChoices(choices))
			if err != nil {
				return err
			}
			req.ToStableID = *who.HumanID
			if conversationID == "" {
				if req.ToDID, err = personKey(ctx, c, *who.HumanID); err != nil {
					return err
				}
				req.Subject = subject
				if err := startNewThread(req); err != nil {
					return err
				}
			}
			answer, err := sendThreadAct(ctx, c, req)
			if err != nil {
				return err
			}
			return printOutput(cmd, answer, formatThreadAct)
		},
	}
	cmd.Flags().StringVar(&subject, "subject", "", "Title of a new thread")
	cmd.Flags().StringVar(&conversationID, "conversation-id", "", "Thread to ask in, with the person you answer to")
	cmd.Flags().StringVar(&body, "body", "", "The question, and what led to it (inline; prefer --body-file)")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "Read the question from this file")
	cmd.Flags().StringArrayVar(&choices, "choice", nil, "A choice; repeat it, up to five times")
	return cmd
}

// personKey is the current key of the person id, as the registry's list of
// c's team names them.
func personKey(ctx context.Context, c messaging, id string) (string, error) {
	listed, err := executeTeamMembers(ctx, c.Home, c.Service.Team, "", false, teamServiceResolver)
	if err != nil {
		return "", err
	}
	for _, member := range listed.Members {
		if member.MemberDIDAW == id {
			return member.MemberDIDKey, nil
		}
	}
	return "", refuse("person_not_in_team", "the person you answer to, %s, is not in your team, so the question was not sent", id)
}

// questionThread is the thread of the question message questionID asks.
func questionThread(ctx context.Context, c messaging, questionID string) (string, []awid.InboxMessage, threadState, *threadQuestion, error) {
	fail := func(err error) (string, []awid.InboxMessage, threadState, *threadQuestion, error) {
		return "", nil, threadState{}, nil, err
	}
	found, err := c.Message(ctx, questionID)
	if err != nil {
		return fail(fmt.Errorf("read question %s: %w", questionID, err))
	}
	if len(found.Messages) == 0 {
		return fail(fmt.Errorf("mail message not found: %s", questionID))
	}
	conversationID := found.Messages[0].ConversationID
	messages, state, err := readThread(ctx, c, conversationID)
	if err != nil {
		return fail(err)
	}
	if err := unknownThread(state); err != nil {
		return fail(err)
	}
	question := state.question(questionID)
	if question == nil {
		return fail(refuse("not_a_question", "message %s asks no question in its thread", questionID))
	}
	return conversationID, messages, state, question, nil
}

// closedRefusal says how a question was closed, to who would close it
// otherwise.
func closedRefusal(question *threadQuestion) error {
	if question.State == questionAnswered {
		return refuse("question_closed", "this question is answered already: %d. %s", question.Choice, question.Choices[question.Choice-1])
	}
	return refuse("question_closed", "this question was withdrawn")
}

func (m messaging) identity() threadIdentity { return threadIdentity{m.DID(), m.StableID()} }

// newMailAnswerCmd is the answer of the person a question is to.
func newMailAnswerCmd() *cobra.Command {
	var human, humanDomain string
	cmd := &cobra.Command{
		Use:   "answer <message-id> <choice>",
		Short: "Answer a question sent to you, by the number of a choice",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := commandContext(cmd)
			c, err := newContinuationClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			questionID := strings.TrimSpace(args[0])
			conversationID, messages, state, question, err := questionThread(ctx, c, questionID)
			if err != nil {
				return err
			}
			if !question.person.is(c.identity()) {
				return refuse("not_asked", "this question is to %s", question.person.stableID)
			}
			choice, err := strconv.Atoi(args[1])
			if err != nil || choice < 1 || choice > len(question.Choices) {
				return usage("give the number of a choice, from 1 to %d", len(question.Choices))
			}
			if question.State == questionAnswered && question.Choice == choice {
				return printOutput(cmd, threadActAnswer{ConversationID: conversationID, Thread: state}, formatThreadAct)
			}
			if question.State != questionOpen {
				return closedRefusal(question)
			}
			text := question.Choices[choice-1]
			body := fmt.Sprintf("%d. %s", choice, text)
			c.describeMail("question "+questionID, "answer", body)
			req, err := threadMail(conversationID, messages, awid.ThreadAct{Act: awid.ThreadAnswer, Question: questionID, Choice: choice, Text: text}, body)
			if err != nil {
				return err
			}
			answer, err := sendThreadAct(ctx, c, req)
			if err != nil {
				return err
			}
			// As for a reply, a failed acknowledgement does not fail it.
			_, _ = c.AckMessage(ctx, questionID)
			return printOutput(cmd, answer, formatThreadAct)
		},
	}
	addPersonFlags(cmd, &human, &humanDomain, "Answer")
	return cmd
}

// newMailWithdrawCmd withdraws the home's own question.
func newMailWithdrawCmd() *cobra.Command {
	var body, bodyFile string
	cmd := &cobra.Command{
		Use:   "withdraw <message-id>",
		Short: "Withdraw a question you asked, when its answer is no longer needed",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			text := "I have withdrawn this question."
			if body != "" || bodyFile != "" {
				var err error
				if text, err = resolveMailBody(body, bodyFile); err != nil {
					return err
				}
			}
			ctx := commandContext(cmd)
			c, err := newContinuationClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			questionID := strings.TrimSpace(args[0])
			conversationID, messages, state, question, err := questionThread(ctx, c, questionID)
			if err != nil {
				return err
			}
			if !question.asker.is(c.identity()) {
				return refuse("not_yours", "you did not ask this question")
			}
			if question.State == questionWithdrawn {
				return printOutput(cmd, threadActAnswer{ConversationID: conversationID, Thread: state}, formatThreadAct)
			}
			if question.State != questionOpen {
				return closedRefusal(question)
			}
			req, err := threadMail(conversationID, messages, awid.ThreadAct{Act: awid.ThreadWithdraw, Question: questionID}, text)
			if err != nil {
				return err
			}
			answer, err := sendThreadAct(ctx, c, req)
			if err != nil {
				return err
			}
			return printOutput(cmd, answer, formatThreadAct)
		},
	}
	cmd.Flags().StringVar(&body, "body", "", "Why (inline; prefer --body-file)")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "Read why from this file")
	return cmd
}

// newMailResolveCmd marks a thread resolved, or, with reopen, no longer.
func newMailResolveCmd(reopen bool) *cobra.Command {
	var human, humanDomain string
	use, short, act, body := "resolve", "Mark a thread resolved, once its question is closed", awid.ThreadResolve, "Resolved."
	if reopen {
		use, short, act, body = "reopen", "Reopen a resolved thread", awid.ThreadReopen, "Reopened."
	}
	cmd := &cobra.Command{
		Use:   use + " <conversation-id>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := commandContext(cmd)
			c, err := newContinuationClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			conversationID := strings.TrimSpace(args[0])
			c.describeMail("conversation "+conversationID, use, body)
			messages, state, err := readThread(ctx, c, conversationID)
			if err != nil {
				return err
			}
			if err := unknownThread(state); err != nil {
				return err
			}
			if len(state.Questions) == 0 {
				return refuse("no_question", "nothing has been asked in this thread")
			}
			if state.open() != nil {
				return refuse("question_open", "this thread has an open question: %s", state.open().MessageID)
			}
			if state.Resolved != reopen {
				return printOutput(cmd, threadActAnswer{ConversationID: conversationID, Thread: state}, formatThreadAct)
			}
			req, err := threadMail(conversationID, messages, awid.ThreadAct{Act: act}, body)
			if err != nil {
				return err
			}
			answer, err := sendThreadAct(ctx, c, req)
			if err != nil {
				return err
			}
			return printOutput(cmd, answer, formatThreadAct)
		},
	}
	addPersonFlags(cmd, &human, &humanDomain, "Act")
	return cmd
}

func formatThreadAct(v any) string {
	answer := v.(threadActAnswer)
	var sb strings.Builder
	if answer.MessageID != "" {
		fmt.Fprintf(&sb, "Sent mail in conversation %s (message_id=%s)\n", termtext.Line(answer.ConversationID), termtext.Line(answer.MessageID))
	}
	sb.WriteString(formatThreadState(answer.Thread))
	return sb.String()
}

// formatThreadState is what a thread's questions have come to, or "" for one
// where nothing was asked.
func formatThreadState(state threadState) string {
	var sb strings.Builder
	for _, question := range state.Questions {
		id := termtext.Line(question.MessageID)
		switch question.State {
		case questionOpen:
			fmt.Fprintf(&sb, "Open question %s\n%sAnswer it with: aweb mail answer %s <number>\n", id, numberedChoices(question.Choices), id)
		case questionAnswered:
			fmt.Fprintf(&sb, "Question %s was answered: %d. %s\n", id, question.Choice, question.Choices[question.Choice-1])
		case questionWithdrawn:
			fmt.Fprintf(&sb, "Question %s was withdrawn.\n", id)
		}
	}
	if state.Resolved {
		sb.WriteString("This thread is resolved.\n")
	}
	if state.Unknown != "" {
		sb.WriteString("The state of this thread cannot be told now: " + termtext.Line(state.Unknown) + "\n")
	}
	return sb.String()
}
