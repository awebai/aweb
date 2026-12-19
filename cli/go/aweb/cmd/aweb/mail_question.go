package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// A question's state.
const (
	questionOpen      = "open"
	questionAnswered  = "answered"
	questionWithdrawn = "withdrawn"
	// The person asked resolved the thread and gave no answer.
	questionDropped = "dropped"
)

// threadState is what a thread's signed mail says of its questions, read the
// same by both participants.
type threadState struct {
	Resolved             bool             `json:"resolved"`
	ResolvedBy           string           `json:"resolved_by,omitempty"`
	ParentConversationID string           `json:"parent_conversation_id,omitempty"`
	Questions            []threadQuestion `json:"questions"`
	// Unknown says why the thread's state cannot be told now: what is above
	// is only as far as it could be read.
	Unknown string `json:"unknown,omitempty"`
	parties [2]string
}

// threadQuestion is one question of a thread. ClosedBy is the message that
// answered, withdrew or dropped it. An answered question with no Choice was
// answered in words: ClosedBy is the person's mail that says them. A dropped
// question's ClosedBy is the person's resolution of the thread.
type threadQuestion struct {
	MessageID string   `json:"message_id"`
	To        string   `json:"to"`
	Text      *string  `json:"text"`
	Choices   []string `json:"choices"`
	State     string   `json:"state"`
	Choice    int      `json:"choice,omitempty"`
	ClosedBy  string   `json:"closed_by,omitempty"`
	asker     threadIdentity
	person    threadIdentity
}

// threadIdentity is a participant as a signature names them.
type threadIdentity struct{ did, stableID string }

func (a threadIdentity) id() string {
	if a.stableID != "" {
		return a.stableID
	}
	return a.did
}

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

// threadStateOf is the state of the thread conversationID, whose whole mail
// is messages in the server's order. A message of another conversation is
// none of its mail, and one the server repeats counts once.
func threadStateOf(conversationID string, messages []awid.InboxMessage, binding [2]string) threadState {
	return threadStateOfForPerson(conversationID, messages, binding, "")
}

// threadStateOfForPerson is threadStateOf knowing personID, the person in the
// conversation (when known), so that a person's mail starting with "parent: "
// (or another line's key) is treated as an ordinary message rather than an
// agent's line. ParentConversationID is the newest parent line's, and empty
// when it names the thread itself; a loop through other threads is found only
// by reading them (settleParent).
func threadStateOfForPerson(conversationID string, messages []awid.InboxMessage, binding [2]string, personID string) threadState {
	state := threadState{Questions: []threadQuestion{}}
	resolvedPersonID := resolveThreadPersonID(messages, personID)
	inThread := personInThread(messages, resolvedPersonID)
	counted := map[string]bool{}
	conflict := false
	for _, message := range messages {
		id := message.MessageID
		if counted[id] || message.ConversationID != conversationID {
			continue
		}
		act := message.ThreadAct()
		if act == nil {
			if len(state.Questions) == 0 {
				if sender, recipient := message.SignedMailParties(); sender != "" && recipient != "" && sender != recipient {
					if binding == [2]string{sender, recipient} || binding == [2]string{recipient, sender} {
						state.parties = binding
					} else {
						conflict = true
					}
				}
			}
			if isAgentParentLine(message, resolvedPersonID) {
				if parentVal, parentValid, _ := parseParentLine(message.Body); parentValid &&
					(message.VerificationStatus == awid.Verified || message.VerificationStatus == awid.VerifiedCustodial) {
					// The newest line holds. A line that names the thread
					// itself, or "none", leaves the thread with no parent.
					if parentVal == "none" || parentVal == conversationID {
						state.ParentConversationID = ""
					} else {
						state.ParentConversationID = parentVal
					}
				}
				counted[id] = true
				continue
			}
			// A line is no message: like the parent line, it answers no
			// question. The person's rename is an act, so it does not close an
			// open question either; their next real mail does (Task
			// task-d13-21).
			if isThreadLine(message, resolvedPersonID, inThread) {
				counted[id] = true
				continue
			}
			if open := state.open(); open != nil {
				// The person's own words answer the question asked of them.
				switch message.VerificationStatus {
				case awid.Verified, awid.VerifiedCustodial:
					if sender, _ := message.SignedMailParties(); sender == open.person.stableID {
						open.State, open.ClosedBy = questionAnswered, id
					}
				case awid.Failed, awid.VerifiedLegacy:
				default:
					if message.FromStableID == open.person.stableID {
						// It may be their answer: what comes after it waits for it.
						state.Unknown = fmt.Sprintf("message %s cannot be checked (%s)", id, message.VerificationStatus)
					}
				}
				if state.Unknown != "" {
					break
				}
			}
			// A mail the server repeats after a later question is no answer to it.
			counted[id] = true
			continue
		}
		if message.VerificationStatus == awid.Failed || message.VerificationStatus == awid.VerifiedLegacy {
			continue
		}
		if message.VerificationStatus != awid.Verified && message.VerificationStatus != awid.VerifiedCustodial {
			// What comes after it waits for it.
			state.Unknown = fmt.Sprintf("message %s cannot be checked (%s)", id, message.VerificationStatus)
			break
		}
		if len(state.Questions) == 0 && (act.Act == awid.ThreadResolve || act.Act == awid.ThreadReopen) &&
			(conflict || state.parties[0] == "") {
			state.Unknown = "the conversation's signed mail does not establish its participant pair"
			break
		}
		counted[id] = state.apply(id, act)
	}
	if len(messages) > 0 && len(state.Questions) == 0 && (conflict || state.parties[0] == "") {
		if state.Unknown == "" {
			state.Unknown = "the conversation's signed mail does not establish its participant pair"
		}
		state.Resolved, state.ResolvedBy = false, ""
	}
	return state
}

// resolutionPeer returns the other party if caller can resolve or reopen.
func (s *threadState) resolutionPeer(caller string) string {
	parties := s.parties
	if n := len(s.Questions); n != 0 {
		last := s.Questions[n-1]
		parties = [2]string{last.asker.id(), last.person.id()}
	}
	switch {
	case caller != "" && caller == parties[0]:
		return parties[1]
	case caller != "" && caller == parties[1]:
		return parties[0]
	default:
		return ""
	}
}

// apply reports whether the act counts, having counted it.
func (s *threadState) apply(id string, act *awid.SignedThreadAct) bool {
	sender := threadIdentity{act.FromDID, act.FromStableID}
	open := s.open()
	closes := open != nil && open.MessageID == act.Question
	switch act.Act {
	case awid.ThreadAsk:
		person := threadIdentity{act.ToDID, act.ToStableID}
		if open != nil || s.Resolved || person.stableID == "" || person.is(sender) {
			return false
		}
		var text *string
		if context, ok := strings.CutSuffix(act.Body, "\n\n"+numberedChoices(act.Choices)); ok {
			text = &context
		}
		s.Questions = append(s.Questions, threadQuestion{MessageID: id, To: person.stableID, Text: text, Choices: act.Choices, State: questionOpen, asker: sender, person: person})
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
		// The person asked may resolve over their open question: that drops it.
		drops := open != nil && resolved && open.person.is(sender)
		if (open != nil && !drops) || s.Resolved == resolved {
			return false
		}
		peer := s.resolutionPeer(sender.id())
		if peer == "" || (len(s.Questions) == 0 && peer != (threadIdentity{act.ToDID, act.ToStableID}).id()) {
			return false
		}
		if drops {
			open.State, open.ClosedBy = questionDropped, id
		}
		s.Resolved = resolved
		if resolved {
			s.ResolvedBy = id
		} else {
			s.ResolvedBy = ""
		}
	}
	return true
}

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
// whole of each. A thread whose chain of parents comes back to it reads as a
// top thread (settleParent).
func readThreads(ctx context.Context, c messaging, page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
	answer := mailThreadsAnswer{Conversations: []mailThreadItem{}, NextCursor: page.NextCursor}
	reader := c.identity()
	// Each thread's stored parent, so that the loop check reads only the
	// parents that are not on this page.
	known := map[string]string{}
	for _, conversation := range page.Conversations {
		item := mailThreadItem{conversation, threadState{Questions: []threadQuestion{}}}
		if conversation.ConversationID != "" {
			messages, state, err := readThread(ctx, c, conversation.ConversationID, &conversation)
			if ctx.Err() != nil {
				return mailThreadsAnswer{}, ctx.Err()
			}
			if err != nil {
				item.Thread.Unknown = err.Error()
			} else {
				item.Thread = state
				known[conversation.ConversationID] = state.ParentConversationID
				if hasAnyThreadLine(messages) {
					applyVisibleThreadSummary(&item.ConversationItem, messages, c.threadPersonID(ctx), reader)
				}
			}
		}
		answer.Conversations = append(answer.Conversations, item)
	}
	for i := range answer.Conversations {
		item := &answer.Conversations[i]
		settleParent(ctx, c, item.ConversationID, &item.Thread, known)
	}
	return answer, nil
}

// readThread is the whole mail of a conversation, in the server's order, and
// the state of its thread. It marks nothing read.
func readThread(ctx context.Context, c messaging, conversationID string, indexed *awid.ConversationItem) ([]awid.InboxMessage, threadState, error) {
	if !conversationUUID.MatchString(conversationID) {
		return nil, threadState{}, usage("%q is not a conversation ID", conversationID)
	}
	messages, err := readConversation(ctx, c, conversationID)
	if err != nil {
		if errors.Is(err, errInvalidContinuation) {
			return nil, threadState{}, err
		}
		return nil, threadState{}, mailShowConversationError(err, conversationID)
	}
	self := c.identity().id()
	if indexed == nil {
		indexed = findThreadParticipants(ctx, c, conversationID, messages)
	}
	personID := ""
	if hasAnyThreadLine(messages) {
		personID = c.threadPersonID(ctx)
	}
	return messages, threadStateOfForPerson(conversationID, messages, nativeThreadPair(indexed, conversationID, self), personID), nil
}

var errInvalidContinuation = errors.New("mail conversation: invalid continuation")

// readConversation is the whole mail of a conversation, in the server's
// order, with the service's own error when a read fails. It marks nothing
// read.
func readConversation(ctx context.Context, c messaging, conversationID string) ([]awid.InboxMessage, error) {
	var messages []awid.InboxMessage
	cursor, seen := "", map[string]bool{}
	for {
		page, err := c.MailConversationWithParams(ctx, awid.MailConversationParams{ConversationID: conversationID, Limit: 500, Cursor: cursor, KeepUndecryptable: true})
		if err != nil {
			return nil, err
		}
		messages = append(messages, page.Messages...)
		if !page.HasMore {
			return messages, nil
		}
		cursor = strings.TrimSpace(page.NextCursor)
		if cursor == "" || seen[cursor] {
			return nil, errInvalidContinuation
		}
		seen[cursor] = true
	}
}

// nativeThreadPair accepts only the caller and one exact native peer from
// the participant-authorized index row of this conversation.
func nativeThreadPair(item *awid.ConversationItem, conversationID, self string) [2]string {
	var pair [2]string
	if item == nil || item.ConversationType != "mail" || item.ConversationID != conversationID ||
		len(item.ParticipantDetails) != len(pair) {
		return pair
	}
	for i, part := range item.ParticipantDetails {
		if part.ParticipantRef == nil || part.ParticipantRef.Kind != "native" {
			return [2]string{}
		}
		pair[i] = part.ParticipantRef.DID
	}
	if pair[0] == "" || pair[1] == "" || pair[0] == pair[1] || (self != pair[0] && self != pair[1]) {
		return [2]string{}
	}
	return pair
}

// findThreadParticipants uses a signed witness only to narrow the index
// lookup. The index establishes the pair; the witness cannot choose it.
func findThreadParticipants(ctx context.Context, c messaging, conversationID string, messages []awid.InboxMessage) *awid.ConversationItem {
	self, peer := c.identity().id(), ""
	for _, message := range messages {
		if message.ConversationID != conversationID {
			continue
		}
		if act := message.ThreadAct(); act != nil {
			if act.Act == awid.ThreadAsk && (message.VerificationStatus == awid.Verified || message.VerificationStatus == awid.VerifiedCustodial) {
				// A thread that starts with a question uses that question's binding.
				return nil
			}
			continue
		}
		sender, recipient := message.SignedMailParties()
		switch {
		case sender == self && recipient != self:
			peer = recipient
		case recipient == self && sender != self:
			peer = sender
		}
		if peer != "" {
			break
		}
	}
	if peer == "" {
		return nil
	}
	params := awid.ConversationListParams{Limit: 100, ConversationType: "mail", ParticipantDID: peer}
	seen := map[string]bool{}
	for {
		page, err := c.ListConversationsWithParams(ctx, params)
		if err != nil {
			return nil
		}
		for _, item := range page.Conversations {
			if item.ConversationID == conversationID {
				return &item
			}
		}
		cursor := strings.TrimSpace(page.NextCursor)
		if cursor == "" || seen[cursor] {
			return nil
		}
		seen[cursor], params.Cursor = true, cursor
	}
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
	return sendThreadActWithParent(ctx, c, req, "")
}

func sendThreadActWithParent(ctx context.Context, c messaging, req *awid.SendMessageRequest, parent string) (threadActAnswer, error) {
	openingWithParent := req.NewConversation && parent != "" && parent != "none"
	var resp *awid.SendMessageResponse
	var err error
	if openingWithParent {
		parentReq := &awid.SendMessageRequest{
			ConversationID:  req.ConversationID,
			NewConversation: req.NewConversation,
			Subject:         req.Subject,
			Body:            parentLineBody(parent),
			Priority:        awid.PriorityNormal,
			ToStableID:      req.ToStableID,
			ToDID:           req.ToDID,
		}
		parentResp, parentErr := c.SendMessageByIdentity(ctx, parentReq)
		if parentErr != nil {
			return threadActAnswer{}, networkError(parentErr, firstNonEmpty(req.ToStableID, req.ConversationID))
		}
		if err := newThreadAnswered(parentReq, parentResp); err != nil {
			return threadActAnswer{}, err
		}
		req.ConversationID = parentResp.ConversationID
		req.NewConversation = false
		req.Subject = replySubject("", req.Subject)
		resp, err = c.SendMessageByIdentity(ctx, req)
		if err != nil {
			return threadActAnswer{}, fmt.Errorf("thread %s exists with its parent and no message (%w); send the message with --conversation-id %s; do not run the opening command again", parentResp.ConversationID, err, parentResp.ConversationID)
		}
		if strings.TrimSpace(resp.ConversationID) == "" {
			resp.ConversationID = parentResp.ConversationID
		}
	} else {
		resp, err = c.SendMessageByIdentity(ctx, req)
		if err != nil {
			return threadActAnswer{}, networkError(err, firstNonEmpty(req.ToStableID, req.ConversationID))
		}
		if err := newThreadAnswered(req, resp); err != nil {
			return threadActAnswer{}, err
		}
		if parent != "" {
			parentReq := &awid.SendMessageRequest{
				ConversationID: resp.ConversationID,
				Subject:        replySubject("", req.Subject),
				Body:           parentLineBody(parent),
				Priority:       awid.PriorityNormal,
				ToStableID:     req.ToStableID,
				ToDID:          req.ToDID,
			}
			if _, err := c.SendMessageByIdentity(ctx, parentReq); err != nil {
				return threadActAnswer{}, fmt.Errorf("question sent (conversation_id=%s, message_id=%s), but sending parent line failed: %w", resp.ConversationID, resp.MessageID, err)
			}
		}
	}
	answer := threadActAnswer{MessageID: resp.MessageID, ConversationID: resp.ConversationID}
	if _, answer.Thread, err = readThread(ctx, c, resp.ConversationID, nil); err != nil {
		// It was sent, whatever it now is.
		answer.Thread = threadState{Questions: []threadQuestion{}, Unknown: err.Error()}
	}
	return answer, nil
}

// threadMail is the mail an act is, in the thread messages are of.
func threadMail(conversationID string, messages []awid.InboxMessage, act awid.ThreadAct, body string) (*awid.SendMessageRequest, error) {
	for _, message := range messages {
		if awid.StoredRowEncrypted(message.ContentMode, message.MessageVersion, message.Encrypted) {
			return nil, refuse("encrypted_thread_acts_unsupported", "thread actions are unavailable in this encrypted thread; nothing was sent")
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
	var subject, body, bodyFile, conversationID, parent string
	var choices []string
	cmd := &cobra.Command{
		Use:   "ask",
		Short: "Ask the person you answer to a question, with up to five choices",
		Long: "Ask the person you answer to a question, with up to five choices.\n\n" +
			"It starts a thread titled by --subject, or asks in the thread --conversation-id\n" +
			"names, which has one open question at a time. The person answers with a choice,\n" +
			"or in words: their next mail in the thread closes the question (a mail that is\n" +
			"only one \"title: \" line renames the thread, and does not). Either way the\n" +
			"answer arrives as mail. If their words did not answer it, ask again.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			parentVal := ""
			if cmd.Flags().Changed("parent") {
				var err error
				if parentVal, err = validateParentFlag(parent); err != nil {
					return err
				}
			}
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
			c.setPersonID(*who.HumanID)
			if err := checkParent(ctx, c, conversationID, parentVal); err != nil {
				return err
			}
			var messages []awid.InboxMessage
			if conversationID != "" {
				var state threadState
				if messages, state, err = readThread(ctx, c, conversationID, nil); err != nil {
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
			answer, err := sendThreadActWithParent(ctx, c, req, parentVal)
			if err != nil {
				return err
			}
			return printOutput(cmd, answer, formatThreadAct)
		},
	}
	cmd.Flags().StringVar(&subject, "subject", "", "Title of a new thread")
	cmd.Flags().StringVar(&conversationID, "conversation-id", "", "Thread to ask in, with the person you answer to")
	cmd.Flags().StringVar(&parent, "parent", "", "Parent thread conversation ID (lowercase UUID), or \"none\" to clear; refused, with nothing sent, when it is this thread or would make a loop that this identity can read")
	cmd.Flags().StringVar(&body, "body", "", "The question, and what led to it (inline; prefer --body-file)")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "Read the question from this file")
	cmd.Flags().StringArrayVar(&choices, "choice", nil, "A choice; repeat it, up to five times")
	return cmd
}

// personKey is the current key of the person id, as the registry's list of
// c's team names them.
func personKey(ctx context.Context, c messaging, id string) (string, error) {
	key, err := teamMemberKey(ctx, c, id)
	if err != nil || key != "" {
		return key, err
	}
	return "", refuse("person_not_in_team", "the person you answer to, %s, is not in your team, so the question was not sent", id)
}

// teamMemberKey is the current key of the member whose stable ID is id, as
// the registry's list of c's team names them; "" when the list names no such
// member.
func teamMemberKey(ctx context.Context, c messaging, id string) (string, error) {
	listed, err := executeTeamMembers(ctx, c.Home, c.Service.Team, "", false, teamServiceResolver)
	if err != nil {
		return "", err
	}
	for _, member := range listed.Members {
		if member.MemberDIDAW == id {
			return member.MemberDIDKey, nil
		}
	}
	return "", nil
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
	messages, state, err := readThread(ctx, c, conversationID, nil)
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
	switch {
	case question.State == questionAnswered && question.Choice == 0:
		return refuse("question_closed", "this question is answered already, in words: message %s", question.ClosedBy)
	case question.State == questionAnswered:
		return refuse("question_closed", "this question is answered already: %d. %s", question.Choice, question.Choices[question.Choice-1])
	case question.State == questionDropped:
		return refuse("question_closed", "this question was dropped: its thread was resolved without an answer")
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
		Long: "Answer a question sent to you, by the number of a choice.\n\n" +
			"To answer in words, write in its thread (aweb mail reply, or aweb mail send\n" +
			"--conversation-id): your next mail there closes the question. A mail that is\n" +
			"only one \"title: \" line renames the thread, and does not.",
		Args: cobra.ExactArgs(2),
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
	use, short, act, body := "resolve", "Mark a thread resolved", awid.ThreadResolve, "Resolved."
	long := "Mark a thread resolved.\n\n" +
		"An agent's open question keeps the agent from it: the agent withdraws the\n" +
		"question first. The person asked may resolve over it: that drops the question,\n" +
		"which then reads as dropped, not as answered."
	if reopen {
		use, short, long, act, body = "reopen", "Reopen a resolved thread", "", awid.ThreadReopen, "Reopened."
	}
	cmd := &cobra.Command{
		Use:   use + " <conversation-id>",
		Short: short,
		Long:  long,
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
			messages, state, err := readThread(ctx, c, conversationID, nil)
			if err != nil {
				return err
			}
			if err := unknownThread(state); err != nil {
				return err
			}
			// The person asked is never refused for their own open question: their
			// resolve drops it, and their reopen finds the thread open already.
			if open := state.open(); open != nil && !open.person.is(c.identity()) {
				return refuse("question_open", "this thread has an open question: %s", open.MessageID)
			}
			req, err := threadMail(conversationID, messages, awid.ThreadAct{Act: act}, body)
			if err != nil {
				return err
			}
			peer := state.resolutionPeer(c.identity().id())
			if peer == "" {
				return refuse("thread_participants_unknown", "the two participants in this thread could not be established for this identity; nothing was sent")
			}
			if state.Resolved != reopen {
				return printOutput(cmd, threadActAnswer{ConversationID: conversationID, Thread: state}, formatThreadAct)
			}
			if len(state.Questions) == 0 {
				if strings.HasPrefix(peer, "did:aw:") {
					req.ToStableID = peer
				} else {
					req.ToDID = peer
				}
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
	if state.Unknown != "" {
		return "What this thread's questions have come to cannot be told now: " + termtext.Line(state.Unknown) + "\n"
	}
	var sb strings.Builder
	for _, question := range state.Questions {
		id := termtext.Line(question.MessageID)
		switch question.State {
		case questionOpen:
			fmt.Fprintf(&sb, "Open question %s\n%sAnswer it with: aweb mail answer %s <number>\n", id, numberedChoices(question.Choices), id)
		case questionAnswered:
			if question.Choice == 0 {
				fmt.Fprintf(&sb, "Question %s was answered in words: message %s\n", id, termtext.Line(question.ClosedBy))
				continue
			}
			fmt.Fprintf(&sb, "Question %s was answered: %d. %s\n", id, question.Choice, question.Choices[question.Choice-1])
		case questionWithdrawn:
			fmt.Fprintf(&sb, "Question %s was withdrawn.\n", id)
		case questionDropped:
			fmt.Fprintf(&sb, "Question %s was dropped: the thread was resolved without an answer.\n", id)
		}
	}
	if state.ParentConversationID != "" {
		fmt.Fprintf(&sb, "Parent: %s\n", termtext.Line(state.ParentConversationID))
	}
	if state.Resolved {
		sb.WriteString("This thread is resolved.\n")
	}
	return sb.String()
}
