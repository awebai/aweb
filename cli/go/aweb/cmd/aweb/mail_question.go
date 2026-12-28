package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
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
	Questions            []threadQuestion `json:"questions"`
	ParentConversationID string           `json:"parent_conversation_id,omitempty"`
	// State is the thread's newest verified state line of the words waiting
	// and idle, from its agent (foldThreadStateLine), or nil.
	State *threadStateLine `json:"state,omitempty"`
	// StateCheck names a newer state line whose evidence could not be got.
	StateCheck *threadStateCheck `json:"state_check,omitempty"`
	// Dropped is the thread's newest dropped line of its agent
	// (foldThreadDropped), or nil.
	Dropped *threadDropped `json:"dropped"`
	// threadParentCheck says which verified line gave the parent, and names
	// a newer parent line whose evidence could not be got (mail_parent.go).
	threadParentCheck
	// Unknown says why the thread's state cannot be told now: what is above
	// is only as far as it could be read.
	Unknown string `json:"unknown,omitempty"`
	// unread: the thread's mail could not be read at all (readThreads).
	unread      bool
	parties     [2]string
	parentLines map[string]verifiedParentLine
}

// threadQuestion is one question of a thread. ClosedBy is the message that
// answered, withdrew or dropped it. An answered question with no Choice was
// answered in words: ClosedBy is the person's mail that says them, and for a
// v2 question AnsweredByAct is the asker's act that says so. A dropped
// question's ClosedBy is the person's resolution of the thread. V is 1 for a
// question asked with no version, whose person's next words close it, and 2,
// or 3 for several questions in one ask, for one that only an act closes.
type threadQuestion struct {
	MessageID     string   `json:"message_id"`
	To            string   `json:"to"`
	V             int      `json:"v"`
	Text          *string  `json:"text"`
	Choices       []string `json:"choices"`
	State         string   `json:"state"`
	Choice        int      `json:"choice,omitempty"`
	ClosedBy      string   `json:"closed_by,omitempty"`
	AnsweredByAct string   `json:"answered_by_act,omitempty"`
	// Parts are the questions of an ask of several, each with its answer once
	// the person gave it. Then Choices is empty, Text is the whole body, which
	// says them all in words, and Intro what the body says before them.
	Parts  []threadQuestionPart `json:"parts,omitempty"`
	Intro  *string              `json:"intro,omitempty"`
	asker  threadIdentity
	person threadIdentity
	// askedAt is the question's place in the thread's mail.
	askedAt int
}

// threadQuestionPart is one question of an ask of several.
type threadQuestionPart struct {
	awid.ThreadQuestion
	Answer *awid.ThreadQuestionAnswer `json:"answer,omitempty"`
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
// agent's line. It sets no parent: which parent line counts is
// foldThreadParents' (upstream's rule), and a loop is walkThreadParents'.
func threadStateOfForPerson(conversationID string, messages []awid.InboxMessage, binding [2]string, personID string) threadState {
	state := threadState{Questions: []threadQuestion{}}
	resolvedPersonID := resolveThreadPersonID(messages, personID)
	// A mail answers no question only when it counts as a line (lineCounts):
	// the person's verified rename, or a verified line of the thread's agent
	// to the person, by the thread's pair so far or else the index's.
	linePair := func() [2]string {
		if pair := state.partyPair(); pair[0] != "" && pair[1] != "" {
			return pair
		}
		return binding
	}
	counted := map[string]bool{}
	// words are the thread's plain mails so far, by message ID, each with
	// its place: what an answered_by act can name.
	words := map[string]placedMail{}
	conflict := false
	for at, message := range messages {
		id := message.MessageID
		if counted[id] || message.ConversationID != conversationID {
			continue
		}
		act := stateActOf(message)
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
			// A line is no message: it answers no
			// question. The person's rename is an act, so it does not close an
			// open question either; their next real mail does (Task
			// task-d13-21). A mail that only starts with a key is a message:
			// the person's that cannot be checked holds the state, as any
			// other mail of theirs does.
			if lineCounts(message, resolvedPersonID, linePair, threadIdentity{}) {
				counted[id] = true
				continue
			}
			// The words that a v2 question's asker may close it with
			// (aweb mail answered --by): never a line.
			words[id] = placedMail{at: at, message: message}
			if open := state.open(); open != nil && open.V == 1 {
				// The person's own words answer a v1 question asked of them.
				switch message.VerificationStatus {
				case awid.Verified, awid.VerifiedCustodial:
					if sender, recipient := message.SignedMailParties(); sender == open.person.stableID && recipient == open.asker.id() {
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
		if act.Act == awid.ThreadAnsweredBy {
			counts, unknown := state.answeredBy(id, act, words)
			if unknown != "" {
				// What comes after it waits for it.
				state.Unknown = unknown
				break
			}
			counted[id] = counts
			continue
		}
		if counted[id] = state.apply(id, act); counted[id] && act.Act == awid.ThreadAsk {
			state.Questions[len(state.Questions)-1].askedAt = at
		}
	}
	if len(messages) > 0 && len(state.Questions) == 0 && (conflict || state.parties[0] == "") {
		if state.Unknown == "" {
			state.Unknown = "the conversation's signed mail does not establish its participant pair"
		}
		state.Resolved, state.ResolvedBy = false, ""
	}
	return state
}

// stateActOf is the act of message, or nil. An update is an agent's message:
// it does nothing to a thread's questions or its resolution.
func stateActOf(message awid.InboxMessage) *awid.SignedThreadAct {
	act := message.ThreadAct()
	if act != nil && act.Act == awid.ThreadUpdate {
		return nil
	}
	return act
}

// placedMail is a mail of the thread and its place in the thread's mail.
type placedMail struct {
	at      int
	message awid.InboxMessage
}

// answeredBy counts the asker's answered_by act id when it counts
// (docs/mail-and-chat.md, "Words and a question"): it is from the asker to
// the person asked, the question is open and of v2, and By names a plain mail
// of words, after the question and before this act, that counts and that the
// person asked signed to the asker. Then the question is answered in those
// words. unknown says why the state cannot be told from here: the words'
// mail cannot be checked.
func (s *threadState) answeredBy(id string, act *awid.SignedThreadAct, words map[string]placedMail) (counts bool, unknown string) {
	open := s.open()
	sender := threadIdentity{act.FromDID, act.FromStableID}
	recipient := threadIdentity{act.ToDID, act.ToStableID}
	if open == nil || open.MessageID != act.Question || open.V == 1 || !open.asker.is(sender) || !open.person.is(recipient) {
		return false, ""
	}
	by, ok := words[act.By]
	if !ok || by.at <= open.askedAt {
		return false, ""
	}
	if why, unchecked := personWords(by.message, open); unchecked {
		return false, fmt.Sprintf("message %s cannot be checked (%s)", act.By, by.message.VerificationStatus)
	} else if why != "" {
		return false, ""
	}
	open.State, open.ClosedBy, open.AnsweredByAct = questionAnswered, act.By, id
	return true, ""
}

// personWords says whether message, a plain mail of the thread, is the words
// of the person that question asks, to its asker, which an answered_by act
// can name: "" when it is, and else why not. unchecked is set when its
// signature cannot be checked now. The state (answeredBy) and the command
// that sends the act (theirWords) both read words by it.
func personWords(message awid.InboxMessage, question *threadQuestion) (why string, unchecked bool) {
	switch message.VerificationStatus {
	case awid.Verified, awid.VerifiedCustodial:
	case awid.Failed, awid.VerifiedLegacy:
		return fmt.Sprintf("its signature is %s", message.VerificationStatus), false
	default:
		return fmt.Sprintf("it cannot be checked now (%s)", message.VerificationStatus), true
	}
	if from, to := message.SignedMailParties(); from != question.person.stableID || to != question.asker.id() {
		return "it is not the person's own mail to the one who asked", false
	}
	return "", false
}

// resolutionPeer returns the other party if caller can resolve or reopen.
func (s *threadState) resolutionPeer(caller string) string {
	parties := s.partyPair()
	switch {
	case caller != "" && caller == parties[0]:
		return parties[1]
	case caller != "" && caller == parties[1]:
		return parties[0]
	default:
		return ""
	}
}

// partyPair is the thread's two parties: its last question's asker and
// person, or else the pair that its signed mail establishes.
func (s *threadState) partyPair() [2]string {
	if n := len(s.Questions); n != 0 {
		last := s.Questions[n-1]
		return [2]string{last.asker.id(), last.person.id()}
	}
	return s.parties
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
		question := threadQuestion{MessageID: id, To: person.stableID, V: max(act.V, 1), Choices: act.Choices, State: questionOpen, asker: sender, person: person}
		if act.V == awid.ThreadAskV3 {
			question.Text, question.Choices = &act.Body, []string{}
			for _, part := range act.Questions {
				question.Parts = append(question.Parts, threadQuestionPart{ThreadQuestion: part})
			}
			if intro, ok := strings.CutSuffix(act.Body, numberedQuestions(act.Questions)); ok {
				intro = strings.TrimSuffix(intro, "\n\n")
				question.Intro = &intro
			}
		} else if context, ok := strings.CutSuffix(act.Body, "\n\n"+numberedChoices(act.Choices)); ok {
			question.Text = &context
		}
		s.Questions = append(s.Questions, question)
	case awid.ThreadAnswer:
		if !closes || !open.person.is(sender) || !open.answer(act.ThreadAct) {
			return false
		}
		open.State, open.ClosedBy = questionAnswered, id
	case awid.ThreadWithdraw:
		if !closes || !open.asker.is(sender) {
			return false
		}
		open.State, open.ClosedBy = questionWithdrawn, id
	case awid.ThreadResolve, awid.ThreadReopen:
		resolved := act.Act == awid.ThreadResolve
		// The person asked may resolve over their open question: that drops it.
		recipient := threadIdentity{act.ToDID, act.ToStableID}
		drops := open != nil && resolved && open.person.is(sender) && open.asker.is(recipient)
		if (open != nil && !drops) || s.Resolved == resolved {
			return false
		}
		peer := s.resolutionPeer(sender.id())
		if peer == "" || (len(s.Questions) == 0 && peer != recipient.id()) {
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

// answer counts the choice of act, or its answer to each of several questions,
// and reports whether it is one of this question: each number is that of a
// choice, with that choice's own words. What was chosen is then read from the
// question, never from the answer.
func (q *threadQuestion) answer(act awid.ThreadAct) bool {
	chosen := func(choices []string, choice int, text string) bool {
		return choice >= 1 && choice <= len(choices) && choices[choice-1] == text
	}
	if len(q.Parts) == 0 {
		if !chosen(q.Choices, act.Choice, act.Text) {
			return false
		}
		q.Choice = act.Choice
		return true
	}
	if len(act.Answers) != len(q.Parts) {
		return false
	}
	for i, answer := range act.Answers {
		if answer.Choice != 0 && !chosen(q.Parts[i].Choices, answer.Choice, answer.Text) {
			return false
		}
	}
	for i, answer := range act.Answers {
		q.Parts[i].Answer = &answer
	}
	return true
}

var conversationUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// mailThreadAnswer is a window of a conversation's mail, and its thread.
type mailThreadAnswer struct {
	shownMails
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
	// mail is the thread's whole mail, for a count of what is owed in it.
	mail []awid.InboxMessage
	// counted is that count, and withPerson that the person is in the thread,
	// of a thread that threadCounts read or kept.
	counted    *countedThread
	withPerson bool
}

// wholeThreadReads is how many whole threads are read at the same time. Only
// the reads run side by side (fetchConversation): the senders of their mail
// are checked after them, one thread at a time.
const wholeThreadReads = 4

// readThreads is each thread of the page with its state, which reads the
// whole of each. A thread whose chain of parents comes back to it reads as a
// top thread (walkThreadParents).
func readThreads(ctx context.Context, c messaging, page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
	knownParents := make(map[string]string)
	answer, err := readEachThread(ctx, c, page, knownParents)
	if err != nil {
		return mailThreadsAnswer{}, err
	}
	for i := range answer.Conversations {
		item := &answer.Conversations[i]
		if loop, _ := walkThreadParents(ctx, c, item.ConversationID, item.Thread.ParentConversationID, knownParents, parentByRow); loop {
			item.Thread.dropLoopParent()
		}
	}
	return answer, nil
}

// readEachThread is readThreads with each parent as the thread's own mail says
// it, also one that would close a loop. It adds each to knownParents. When ctx
// ends, the answer has the threads that were read by then.
func readEachThread(ctx context.Context, c messaging, page *awid.ConversationsResponse, knownParents map[string]string) (mailThreadsAnswer, error) {
	answer := mailThreadsAnswer{Conversations: []mailThreadItem{}, NextCursor: page.NextCursor}
	reader := c.identity()
	fetched := fetchConversations(ctx, c, page.Conversations)
	for i, conversation := range page.Conversations {
		item := mailThreadItem{ConversationItem: conversation, Thread: threadState{Questions: []threadQuestion{}}}
		if conversation.ConversationID != "" {
			messages, state, err := checkThread(ctx, c, conversation.ConversationID, fetched[i], &conversation)
			if ctx.Err() != nil {
				return answer, ctx.Err()
			}
			if err != nil {
				item.Thread.Unknown, item.Thread.unread = err.Error(), true
			} else {
				item.Thread, item.mail = state, messages
				knownParents[conversation.ConversationID] = state.ParentConversationID
				if hasAnyThreadLine(messages) {
					applyVisibleThreadSummary(&item.ConversationItem, messages, threadLines(c.threadPersonID(ctx), state.partyPair(), reader), reader, page.QuietLinesExcluded)
				}
			}
		}
		answer.Conversations = append(answer.Conversations, item)
	}
	return answer, nil
}

// readThread is the whole mail of a conversation, in the server's order, and
// the state of its thread. It marks nothing read.
func readThread(ctx context.Context, c messaging, conversationID string, indexed *awid.ConversationItem) ([]awid.InboxMessage, threadState, error) {
	return checkThread(ctx, c, conversationID, fetchConversation(ctx, c, conversationID), indexed)
}

// checkThread is readThread of a thread whose mail was fetched already. Like
// each check of a sender, it runs one at a time.
func checkThread(ctx context.Context, c messaging, conversationID string, fetched fetchedConversation, indexed *awid.ConversationItem) ([]awid.InboxMessage, threadState, error) {
	if !conversationUUID.MatchString(conversationID) {
		return nil, threadState{}, notConversationID(conversationID)
	}
	messages, err := fetched.check(ctx, c)
	if err != nil {
		if errors.Is(err, errInvalidContinuation) {
			return nil, threadState{}, err
		}
		if code, _ := awid.HTTPStatusCode(err); code == http.StatusNotFound {
			detail := mailShowConversationError(err, conversationID)
			return nil, threadState{}, &plainRefusal{text: detail.Error(), err: err}
		}
		return nil, threadState{}, mailShowConversationError(err, conversationID)
	}
	return messages, stateOfThread(ctx, c, conversationID, messages, indexed), nil
}

// stateOfThread is the state of the thread whose whole mail is messages, in
// the server's order. indexed is its item of the conversation index, nil when
// the caller has none.
func stateOfThread(ctx context.Context, c messaging, conversationID string, messages []awid.InboxMessage, indexed *awid.ConversationItem) threadState {
	self := c.identity().id()
	if indexed == nil {
		indexed = findThreadParticipants(ctx, c, conversationID, messages)
	}
	personID := ""
	if hasAnyThreadLine(messages) {
		personID = c.threadPersonID(ctx)
	}
	// Which parent line counts is upstream's rule (foldThreadParents: a
	// verified line of the thread's own agent); which mails are lines, and so
	// no messages, is ours (lineCounts).
	state := threadStateOfForPerson(conversationID, messages, nativeThreadPair(indexed, conversationID, self), personID)
	foldThreadLines(ctx, c, conversationID, messages, personID, indexed, &state)
	return state
}

// foldThreadLines sets what the lines among messages say: the thread's parent,
// its state line and why it was dropped.
func foldThreadLines(ctx context.Context, c messaging, conversationID string, messages []awid.InboxMessage, personID string, indexed *awid.ConversationItem, state *threadState) {
	foldThreadParents(ctx, c, conversationID, messages, indexed, state)
	foldThreadStateLine(conversationID, messages, personID, c.identity(), state)
	foldThreadDropped(conversationID, messages, personID, c.identity(), state)
}

func notConversationID(conversationID string) error {
	return usage("%q is not a conversation ID", conversationID)
}

var errInvalidContinuation = errors.New("mail conversation: invalid continuation")

// readConversation is the whole mail of a conversation, in the server's
// order, with the service's own error when a read fails. It marks nothing
// read.
func readConversation(ctx context.Context, c messaging, conversationID string) ([]awid.InboxMessage, error) {
	return fetchConversation(ctx, c, conversationID).check(ctx, c)
}

// fetchedConversation is the whole mail of a conversation as the service sent
// it, with no sender checked (check does), or the error of its read.
type fetchedConversation struct {
	conversationID string
	unchecked      awid.InboxResponse
	err            error
}

// check is the mail with each sender checked. It can write the client's pins:
// it runs one at a time.
func (f fetchedConversation) check(ctx context.Context, c messaging) ([]awid.InboxMessage, error) {
	if f.err != nil {
		return nil, f.err
	}
	checked, err := c.CheckMailConversation(ctx, &f.unchecked, f.conversationID, true)
	if err != nil {
		return nil, err
	}
	return checked.Messages, nil
}

// fetchConversation reads the whole mail of a conversation. It checks no
// sender and writes no state of the client, so several can run at one time.
func fetchConversation(ctx context.Context, c messaging, conversationID string) fetchedConversation {
	if !conversationUUID.MatchString(conversationID) {
		return fetchedConversation{err: notConversationID(conversationID)}
	}
	var all awid.InboxResponse
	cursor, seen := "", map[string]bool{}
	for {
		page, err := c.UncheckedMailConversation(ctx, awid.MailConversationParams{ConversationID: conversationID, Limit: 500, Cursor: cursor})
		if err != nil {
			return fetchedConversation{err: err}
		}
		all.Messages = append(all.Messages, page.Messages...)
		if !page.HasMore {
			return fetchedConversation{conversationID: conversationID, unchecked: all}
		}
		cursor = strings.TrimSpace(page.NextCursor)
		if cursor == "" || seen[cursor] {
			return fetchedConversation{err: errInvalidContinuation}
		}
		seen[cursor] = true
	}
}

func readConversationPage(ctx context.Context, c messaging, conversationID, cursor string) (*awid.InboxResponse, error) {
	return c.MailConversationWithParams(ctx, awid.MailConversationParams{ConversationID: conversationID, Limit: 500, Cursor: cursor, KeepUndecryptable: true})
}

// readOn is the mail of page, which is the start of a conversation, and all
// that comes after it.
func readOn(ctx context.Context, c messaging, conversationID string, page *awid.InboxResponse) ([]awid.InboxMessage, error) {
	messages, seen := slices.Clone(page.Messages), map[string]bool{}
	for page.HasMore {
		cursor := strings.TrimSpace(page.NextCursor)
		if cursor == "" || seen[cursor] {
			return nil, errInvalidContinuation
		}
		seen[cursor] = true
		var err error
		if page, err = readConversationPage(ctx, c, conversationID, cursor); err != nil {
			return nil, err
		}
		messages = append(messages, page.Messages...)
	}
	return messages, nil
}

// fetchConversations is fetchConversation of each of items, in their order,
// wholeThreadReads at a time. Each read writes only its own entry.
func fetchConversations(ctx context.Context, c messaging, items []awid.ConversationItem) []fetchedConversation {
	fetched := make([]fetchedConversation, len(items))
	sideBySide(len(items), wholeThreadReads, func(i int) { fetched[i] = fetchConversation(ctx, c, items[i].ConversationID) })
	return fetched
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

// findThreadParticipants is the conversation's item of the index when a signed
// witness is between the reader and another party of it. The index establishes
// the pair; the witness cannot choose it.
func findThreadParticipants(ctx context.Context, c messaging, conversationID string, messages []awid.InboxMessage) *awid.ConversationItem {
	self, peer := c.identity().id(), ""
	for _, message := range messages {
		if message.ConversationID != conversationID {
			continue
		}
		if act := stateActOf(message); act != nil {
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
	return findConversationWithPeer(ctx, c, conversationID, peer)
}

// findConversationWithPeer is the conversation's item of the index, or nil
// when it cannot be read or peer is no participant of it now.
func findConversationWithPeer(ctx context.Context, c messaging, conversationID, peer string) *awid.ConversationItem {
	item, err := c.GetConversation(ctx, conversationID, false)
	if err != nil || !slices.Contains(item.ParticipantDIDs, peer) {
		return nil
	}
	return item
}

// threadActAnswer is what an act's command answers: the mail it sent, none
// when the thread said so already, and the thread after it.
type threadActAnswer struct {
	MessageID      string `json:"message_id,omitempty"`
	ConversationID string `json:"conversation_id"`
	// Result is what a mail under a chosen message ID came to
	// (mail_message_id.go).
	Result string      `json:"result,omitempty"`
	Thread threadState `json:"thread"`
	// LinesSent are the lines that the command sent ("parent", "task",
	// "points", "title", in the order sent; absent when none went).
	LinesSent []string `json:"lines_sent,omitempty"`
}

// sendThreadAct sends req, which carries an act, and answers with the thread
// as it is then.
func sendThreadAct(ctx context.Context, c messaging, req *awid.SendMessageRequest) (threadActAnswer, error) {
	return sendThreadActWithLines(ctx, c, req, func(send mailRequestSender) (*awid.SendMessageResponse, []string, error) {
		return sendMailWithLines(c, send, req, "", "", false, sendAgain{})
	})
}

// sendThreadActWithLines is sendThreadAct with the lines that sendAll sends
// beside the act.
func sendThreadActWithLines(ctx context.Context, c messaging, req *awid.SendMessageRequest, sendAll func(mailRequestSender) (*awid.SendMessageResponse, []string, error)) (threadActAnswer, error) {
	resp, linesSent, err := sendAll(func(req *awid.SendMessageRequest) (*awid.SendMessageResponse, error) {
		return c.SendMessageByIdentity(ctx, req)
	})
	if err != nil {
		if isChosenSendOutcome(err) {
			return threadActAnswer{}, err
		}
		return threadActAnswer{}, networkError(err, firstNonEmpty(req.ToStableID, req.ConversationID))
	}
	if err := newThreadAnswered(req, resp); err != nil {
		return threadActAnswer{}, err
	}
	answer := sentAnswer(ctx, c, resp)
	answer.LinesSent = linesSent
	return answer, nil
}

// sentAnswer answers for a mail that was sent into a thread, with the thread
// as it is then.
func sentAnswer(ctx context.Context, c messaging, resp *awid.SendMessageResponse) threadActAnswer {
	answer := threadActAnswer{MessageID: resp.MessageID, ConversationID: resp.ConversationID, Result: resp.Result}
	var err error
	if _, answer.Thread, err = readThread(ctx, c, resp.ConversationID, nil); err != nil {
		// It was sent, whatever it now is.
		answer.Thread = threadState{Questions: []threadQuestion{}, Unknown: err.Error()}
	}
	return answer
}

// threadMail is the mail an act is, in the thread messages are of.
func threadMail(conversationID string, messages []awid.InboxMessage, act *awid.ThreadAct, body string) (*awid.SendMessageRequest, error) {
	for _, message := range messages {
		if awid.StoredRowEncrypted(message.ContentMode, message.MessageVersion, message.Encrypted) {
			return nil, refuse("encrypted_thread_acts_unsupported", "thread actions are unavailable in this encrypted thread; nothing was sent")
		}
	}
	subject := ""
	if len(messages) > 0 {
		subject = replySubject("", messages[0].Subject)
	}
	return &awid.SendMessageRequest{ConversationID: conversationID, Subject: subject, Body: body, ThreadAct: act}, nil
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

// numberedQuestions are questions in words, as a Markdown list: each with its
// choices under it.
func numberedQuestions(questions []awid.ThreadQuestion) string {
	var sb strings.Builder
	for i, question := range questions {
		fmt.Fprintf(&sb, "%d. %s\n%s", i+1, question.Text, indented(numberedChoices(question.Choices)))
	}
	return sb.String()
}

// indented is text, whose last line may end, with each line under a list's row.
func indented(text string) string {
	return "   " + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n   ") + "\n"
}

// refuseActInARun refuses a command whose mail carries an act, in the session
// of a permanent agent whose custody doesn't sign one, before anything is read
// or sent: an earlier aweb still runs it. what is what the agent can't do;
// instead gives the way that works.
func refuseActInARun(ctx context.Context, c messaging, what string, instead func() string) error {
	if c.Home.State != standinghome.StateGrantSeat {
		return nil
	}
	if c.readsAsPerson() {
		return errReadingSeat // A person's own seat sends no mail at all.
	}
	if signs, err := c.SignsThreadActs(ctx); err != nil || signs {
		return err
	}
	return refuse("act_not_signed_in_a_run", "aweb's background service on this computer is an earlier version, and with it a permanent agent can't %s. %s", what, instead())
}

// toOwnPerson is the flag that names the person whom c's agent answers to, by
// their address, and by no name when it isn't known now.
func toOwnPerson(ctx context.Context, c messaging) string {
	person := c.threadPersonID(ctx)
	if person == "" {
		return "--to NAME"
	}
	pin := c.Service.IdentityRegistry
	if registry, err := registrysel.Client(teamServiceResolver, pin); err == nil {
		if listed, err := registry.ListDIDAddressesAt(ctx, pin, person); err == nil {
			for _, address := range listed {
				if address.DIDAW == person {
					return "--to " + address.Domain + "/" + address.Name
				}
			}
		}
	}
	return "--to NAME" // A run can't read a private team's list by the ID.
}

// newMailAskCmd asks the person the home's identity answers to.
func newMailAskCmd() *cobra.Command {
	var subject, body, bodyFile, conversationID, parent, task, chosenID string
	var choices []string
	cmd := &cobra.Command{
		Use:   "ask",
		Short: "Ask the person you answer to a question, with up to five choices",
		Long: "Ask the person you answer to a question, with up to five choices.\n\n" +
			"It starts a thread titled by --subject, or asks in the thread --conversation-id\n" +
			"names, which has one open question at a time. The person answers with a choice,\n" +
			"which closes the question, or in words, which do not: when their words answer\n" +
			"it, close it with aweb mail answered <message-id> --by <their message>; when they\n" +
			"do not, answer what they wrote and leave the question open, or withdraw it.\n" +
			"Either way the answer arrives as mail.\n\n" +
			"--task <slug|none> sends the thread's task line beside the question, after the parent\n" +
			"line of --parent: in a new thread, a parent line opens it and the task line comes before\n" +
			"the question, and with no parent the question opens it and the task line follows; in a\n" +
			"thread that exists the lines come before the question. --json names the lines that went\n" +
			"in lines_sent.\n\n" + handLinesHelp,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			messageID, err := chosenMessageID(cmd, chosenID)
			if err != nil {
				return err
			}
			var parentID, taskID string
			if cmd.Flags().Changed("parent") {
				var err error
				if parentID, err = parentFlag(parent); err != nil {
					return err
				}
			}
			if cmd.Flags().Changed("task") {
				var err error
				if taskID, err = taskFlag(task); err != nil {
					return err
				}
			}
			text, err := resolveMailBody(body, bodyFile)
			if err != nil {
				return err
			}
			act := awid.ThreadAct{Act: awid.ThreadAsk, Choices: choices, V: awid.ThreadAskV2}
			if !act.Valid() {
				return usage("a question has one to five choices: give each with --choice, one line of at most 200 characters, no two the same")
			}
			conversationID = strings.TrimSpace(conversationID)
			if (conversationID == "") == (strings.TrimSpace(subject) == "") {
				return usage("give --subject for a new thread, or --conversation-id to ask in one")
			}
			answer, err := sendToPerson(cmd, personMail{act: &act, what: "the question", text: text, after: "\n\n" + numberedChoices(choices),
				subject: subject, conversationID: conversationID, parent: parentID, task: taskID, messageID: messageID, check: checkAsk})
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
	cmd.Flags().StringVar(&parent, "parent", "", "Parent conversation ID, or none to clear")
	cmd.Flags().StringVar(&task, "task", "", "The thread's Task: its slug, or none (sends the thread's task line)")
	cmd.Flags().StringArrayVar(&choices, "choice", nil, "A choice; repeat it, up to five times")
	addMessageIDFlag(cmd, &chosenID)
	return cmd
}

// checkAsk refuses a question in a thread that cannot take one now.
func checkAsk(ctx context.Context, thread personThread) error {
	if err := thread.checkStands(ctx, "a question"); err != nil {
		return err
	}
	if err := unknownThread(thread.state); err != nil {
		return err
	}
	if open := thread.state.open(); open != nil {
		return refuse("question_open", "this thread has an open question: %s. When the person's words answered it, close it: aweb mail answered %s --by <their message>. When it is no longer needed: aweb mail withdraw %s; nothing was sent",
			open.MessageID, open.MessageID, open.MessageID)
	}
	if thread.state.Resolved {
		return refuse("thread_resolved", "this thread is resolved; to ask again in it, reopen it: aweb mail reopen %s", thread.conversationID)
	}
	return thread.checkPerson()
}

// inThread reports whether messageID, when chosen, is a mail of messages.
func inThread(messages []awid.InboxMessage, messageID string) bool {
	if messageID == "" {
		return false
	}
	for _, message := range messages {
		if message.MessageID == messageID {
			return true
		}
	}
	return false
}

// personKey is the current key of the person id, as the registry's list of
// c's team names them. The session of a permanent agent has no key that a
// private team's list is read with, so there it is the person's own record at
// the registry, which anybody reads. what names, in a refusal, what is not
// sent.
func personKey(ctx context.Context, c messaging, id, what string) (string, error) {
	if c.Home.State == standinghome.StateGrantSeat {
		pin := c.Service.IdentityRegistry
		registry, err := registrysel.Client(teamServiceResolver, pin)
		if err != nil {
			return "", err
		}
		current, err := registry.ResolveKeyAt(ctx, pin, id)
		if err != nil {
			return "", fmt.Errorf("read the current key of the person you answer to: %w", err)
		}
		return current.CurrentDIDKey, nil
	}
	listed, err := executeTeamMembers(ctx, c.Home, c.Service.Team, "", false, teamServiceResolver)
	if err != nil {
		return "", err
	}
	for _, member := range listed.Members {
		if member.MemberDIDAW == id {
			return member.MemberDIDKey, nil
		}
	}
	return "", refuse("person_not_in_team", "the person you answer to, %s, is not in your team, so %s was not sent", id, what)
}

// asked are the questions of an ask of several.
func (q threadQuestion) asked() []awid.ThreadQuestion {
	asked := make([]awid.ThreadQuestion, len(q.Parts))
	for i, part := range q.Parts {
		asked[i] = part.ThreadQuestion
	}
	return asked
}

// answers are the answers to them, once each has its own.
func (q threadQuestion) answers() []awid.ThreadQuestionAnswer {
	answers := make([]awid.ThreadQuestionAnswer, len(q.Parts))
	for i, part := range q.Parts {
		answers[i] = *part.Answer
	}
	return answers
}

// answersInWords are questions and their answers, as a Markdown list.
func answersInWords(asked []awid.ThreadQuestion, answers []awid.ThreadQuestionAnswer) string {
	var sb strings.Builder
	for i, answer := range answers {
		said := answer.Text
		if answer.Choice != 0 {
			said = fmt.Sprintf("%d. %s", answer.Choice, asked[i].Choices[answer.Choice-1])
		}
		fmt.Fprintf(&sb, "%d. %s\n%s", i+1, asked[i].Text, indented(said))
	}
	return sb.String()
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
	case question.State == questionAnswered && len(question.Parts) > 0 && question.AnsweredByAct == "":
		return refuse("question_closed", "these questions are answered already: message %s", question.ClosedBy)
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
	var human, humanDomain, chosenID, answersFile string
	cmd := &cobra.Command{
		Use:   "answer <message-id> <choice>...",
		Short: "Answer a question sent to you, by the number of a choice",
		Long: "Answer a question sent to you, by the number of a choice.\n\n" +
			"When one mail asks several questions, one answer answers them all: give a number\n" +
			"for each, in their order. To answer some in words, give --answers-file: a JSON\n" +
			"list with one entry for each question, {\"choice\": 2} or {\"text\": \"your words\"}.\n" +
			"One entry is a choice or words, never both.\n\n" +
			"To answer in words, write in its thread (aweb mail reply, or aweb mail send\n" +
			"--conversation-id). The one who asked closes the question with your words. A\n" +
			"question asked with no version (v1) is closed by your next mail there; a mail\n" +
			"that is only one \"title: \" line renames the thread, and does not close it.",
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			messageID, err := chosenMessageID(cmd, chosenID)
			if err != nil {
				return err
			}
			given, err := answersGiven(args[1:], answersFile)
			if err != nil {
				return err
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
			if !question.person.is(c.identity()) {
				if c.Home.Source == standinghome.SourceAgentDirectory {
					return agentSelectedHere(cmd, c.Home)
				}
				return refuse("not_asked", "this question is to %s", question.person.stableID)
			}
			act, body, err := question.answerOf(given)
			if err != nil {
				return err
			}
			// A retry finds the question closed by its own answer: the send
			// under its ID tells what is true, and sends nothing again.
			retry := messageID != "" && question.ClosedBy == messageID
			if question.State == questionAnswered && question.says(act) && !retry {
				return printOutput(cmd, threadActAnswer{ConversationID: conversationID, Thread: state}, formatThreadAct)
			}
			if question.State != questionOpen && !retry {
				return closedRefusal(question)
			}
			c.describeMail("question "+questionID, "answer", body)
			req, err := threadMail(conversationID, messages, &act, body)
			if err != nil {
				return err
			}
			chooseMessageID(req, messageID)
			answer, err := sendThreadAct(ctx, c, req)
			if err != nil {
				return err
			}
			// As for a reply, a failed acknowledgement does not fail it.
			_, _ = c.AckMessage(ctx, questionID)
			return printOutput(cmd, answer, formatThreadAct)
		},
	}
	cmd.Flags().StringVar(&answersFile, "answers-file", "", "Read the answers to several questions from this file, a JSON list")
	addMessageIDFlag(cmd, &chosenID)
	addPersonFlags(cmd, &human, &humanDomain, "Answer")
	return cmd
}

// answersGiven are the answers that the command names: the numbers of choices,
// or what the file says.
func answersGiven(numbers []string, file string) ([]awid.ThreadQuestionAnswer, error) {
	if (len(numbers) == 0) == (file == "") {
		return nil, usage("give the number of a choice for each question, or --answers-file")
	}
	var answers []awid.ThreadQuestionAnswer
	for _, number := range numbers {
		choice, err := strconv.Atoi(number)
		if err != nil || choice < 1 {
			return nil, usage("%q is not the number of a choice", number)
		}
		answers = append(answers, awid.ThreadQuestionAnswer{Choice: choice})
	}
	if file == "" {
		return answers, nil
	}
	contents, err := readFileBounded(file, maxBodyFileBytes)
	if err != nil {
		return nil, fmt.Errorf("read answers file %q: %w", file, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&answers); err != nil || decoder.More() || len(answers) == 0 {
		return nil, usage(`the answers file is not a JSON list with one entry for each question, {"choice": 2} or {"text": "your words"}`)
	}
	return answers, nil
}

// answerOf is the act that answers the question as given, and its body in
// words. The words of a choice come from the question: other words given with
// its number are refused, for no reader would see them.
func (q *threadQuestion) answerOf(given []awid.ThreadQuestionAnswer) (awid.ThreadAct, string, error) {
	asked := q.asked()
	if len(asked) == 0 {
		asked = []awid.ThreadQuestion{{Choices: q.Choices}}
	}
	fail := func(err error) (awid.ThreadAct, string, error) { return awid.ThreadAct{}, "", err }
	if len(given) != len(asked) {
		return fail(usage("message %s asks %d %s, and you gave %d %s: answer each one, in order", q.MessageID,
			len(asked), plural(len(asked), "question", "questions"), len(given), plural(len(given), "answer", "answers")))
	}
	answers := make([]awid.ThreadQuestionAnswer, len(given))
	for i, answer := range given {
		which := ""
		if len(asked) > 1 {
			which = fmt.Sprintf("question %d: ", i+1)
		}
		switch {
		case answer.Choice == 0 && len(asked) == 1:
			return fail(usage("give the number of a choice, from 1 to %d; to answer in words, write in its thread (aweb mail reply)", len(asked[0].Choices)))
		case answer.Choice == 0:
			answer.Text = strings.TrimSpace(strings.ReplaceAll(answer.Text, "\r\n", "\n"))
		case answer.Choice < 1 || answer.Choice > len(asked[i].Choices):
			return fail(usage("%sgive the number of a choice, from 1 to %d", which, len(asked[i].Choices)))
		default:
			words := asked[i].Choices[answer.Choice-1]
			if other := strings.TrimSpace(answer.Text); other != "" && other != words {
				return fail(usage("%schoice %d is %q, and the other words that you gave with it would be lost: give the number alone, or your words alone", which, answer.Choice, words))
			}
			answer.Text = words
		}
		if !answer.Valid() {
			return fail(usage("%sgive your words, plain text of at most 4000 characters, or the number of a choice", which))
		}
		answers[i] = answer
	}
	if len(q.Parts) == 0 {
		return awid.ThreadAct{Act: awid.ThreadAnswer, Question: q.MessageID, Choice: answers[0].Choice, Text: answers[0].Text},
			fmt.Sprintf("%d. %s", answers[0].Choice, answers[0].Text), nil
	}
	return awid.ThreadAct{Act: awid.ThreadAnswer, Question: q.MessageID, Answers: answers}, answersInWords(asked, answers), nil
}

// says reports whether the question was answered as act answers it.
func (q *threadQuestion) says(act awid.ThreadAct) bool {
	if len(q.Parts) == 0 {
		return q.Choice == act.Choice
	}
	for i, part := range q.Parts {
		if part.Answer == nil || *part.Answer != act.Answers[i] {
			return false
		}
	}
	return true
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
			if err := refuseActInARun(ctx, c, "withdraw a question", func() string {
				return "Say in an ordinary mail that you no longer need the answer: aweb mail reply " + questionID + ` --body "..."`
			}); err != nil {
				return err
			}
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
			req, err := threadMail(conversationID, messages, &awid.ThreadAct{Act: awid.ThreadWithdraw, Question: questionID}, text)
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

// newMailAnsweredCmd is the asker's act that says which of the person's
// mails answered its v2 question in words.
func newMailAnsweredCmd() *cobra.Command {
	var by, body, bodyFile, chosenID string
	cmd := &cobra.Command{
		Use:   "answered <message-id> --by <message-id>",
		Short: "Close a question you asked with the person's words that answer it",
		Long: "Close a question you asked with the person's words that answer it.\n\n" +
			"The person's words in the thread do not close a question; when a mail of\n" +
			"theirs answers it, name that mail with --by. It must be the person's own mail to\n" +
			"you in the thread, after the question. The question then reads as answered,\n" +
			"with no choice, closed by that mail. A question asked with no version (v1) is\n" +
			"closed by the person's next mail already.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			messageID, err := chosenMessageID(cmd, chosenID)
			if err != nil {
				return err
			}
			by = strings.TrimSpace(by)
			if by == "" {
				return usage("name the person's mail that answers the question: --by <message-id>")
			}
			text := ""
			if body != "" || bodyFile != "" {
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
			if err := refuseActInARun(ctx, c, "close a question", func() string {
				return "Say in an ordinary mail that the person's words answer it: aweb mail reply " + by + ` --body "..."`
			}); err != nil {
				return err
			}
			conversationID, messages, state, question, err := questionThread(ctx, c, questionID)
			if err != nil {
				return err
			}
			if err := answeredCheck(question, c.identity()); err != nil {
				return err
			}
			// A retry finds the question closed by its own act: the send under
			// its ID tells what is true, and sends nothing again.
			retry := messageID != "" && question.AnsweredByAct == messageID
			if question.State == questionAnswered && question.Choice == 0 && question.ClosedBy == by && !retry {
				return printOutput(cmd, threadActAnswer{ConversationID: conversationID, Thread: state}, formatThreadAct)
			}
			if question.State != questionOpen && !retry {
				return closedRefusal(question)
			}
			words, err := theirWords(conversationID, messages, question, by)
			if err != nil {
				return err
			}
			if text == "" {
				text = fmt.Sprintf("Your message of %s answers this question.", mailTime(words))
			}
			c.describeMail("question "+questionID, "answered", text)
			req, err := threadMail(conversationID, messages, &awid.ThreadAct{Act: awid.ThreadAnsweredBy, Question: questionID, By: by}, text)
			if err != nil {
				return err
			}
			chooseMessageID(req, messageID)
			req.ToStableID = question.person.stableID
			answer, err := sendThreadAct(ctx, c, req)
			if err != nil {
				return err
			}
			return printOutput(cmd, answer, formatThreadAct)
		},
	}
	cmd.Flags().StringVar(&by, "by", "", "The person's mail that answers the question")
	cmd.Flags().StringVar(&body, "body", "", "What to say instead of the default line (inline; prefer --body-file)")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "Read what to say from this file")
	addMessageIDFlag(cmd, &chosenID)
	return cmd
}

// answeredCheck refuses mail answered of question by self: only the agent
// that asked it closes it with the person's words, and only a question of
// v2 is closed so (a v1 question is closed by the person's next mail).
func answeredCheck(question *threadQuestion, self threadIdentity) error {
	if !question.asker.is(self) {
		return refuse("not_yours", "you did not ask this question")
	}
	if question.V == 1 {
		return refuse("question_v1", "this question was asked with no version (v1): the person's next mail in the thread closes it")
	}
	return nil
}

// theirWords is the mail by of the thread conversationID when it can close
// question: a plain mail of words, after the question, that counts and that
// the person asked signed to the asker. Else it says why not. It reads the
// thread as threadStateOf does: a mail of another conversation is none of it,
// and a repeated mail is read where it came first.
func theirWords(conversationID string, messages []awid.InboxMessage, question *threadQuestion, by string) (awid.InboxMessage, error) {
	asked := false
	for _, message := range messages {
		if message.ConversationID != conversationID {
			continue
		}
		if message.MessageID == question.MessageID {
			asked = true
			continue
		}
		if message.MessageID != by {
			continue
		}
		switch {
		case !asked:
			return awid.InboxMessage{}, refuse("not_their_words", "message %s came before the question", by)
		case message.ThreadAct() != nil:
			return awid.InboxMessage{}, refuse("not_their_words", "message %s is a thread act, not words", by)
		case lineCounts(message, question.person.stableID, func() [2]string { return [2]string{question.asker.id(), question.person.id()} }, question.asker):
			// The person's rename is a line, as in the thread's state. A mail
			// that only starts with a key is read as words (personWords).
			return awid.InboxMessage{}, refuse("not_their_words", "message %s is a line, not words", by)
		}
		if why, unchecked := personWords(message, question); unchecked {
			return awid.InboxMessage{}, &refusal{code: "not_their_words", exit: exitUnknownOutcome, message: fmt.Sprintf("message %s: %s; nothing was sent", by, why)}
		} else if why != "" {
			return awid.InboxMessage{}, refuse("not_their_words", "message %s does not count: %s", by, why)
		}
		return message, nil
	}
	return awid.InboxMessage{}, refuse("not_their_words", "message %s is not in the question's thread", by)
}

// mailTime is when message was sent, for a reader.
func mailTime(message awid.InboxMessage) string {
	if at, err := time.Parse(time.RFC3339Nano, message.CreatedAt); err == nil {
		return at.UTC().Format("2006-01-02 15:04 UTC")
	}
	return message.MessageID
}

// newMailResolveCmd marks a thread resolved, or, with reopen, no longer.
func newMailResolveCmd(reopen bool) *cobra.Command {
	var human, humanDomain, dropped string
	use, short, act := "resolve", "Mark a thread resolved", awid.ThreadAct{Act: awid.ThreadResolve}
	long := "Mark a thread resolved.\n\n" +
		"An agent's open question keeps the agent from it: the agent withdraws the\n" +
		"question first, or closes it with the person's words (aweb mail answered).\n" +
		"The person asked may resolve over it: that drops the question,\n" +
		"which then reads as dropped, not as answered.\n\n" +
		"In a thread with the person, an agent's resolve is refused while its matter is\n" +
		"open: a thread under it that is not resolved (open_children), an agent that\n" +
		"still works for the thread (open_agents: one spawned with --for-thread for it,\n" +
		"working or idle), or, when the thread names no Task, a point of the list that\n" +
		"the app's pin shows that is not done (open_points). When the matter was\n" +
		"dropped, --dropped \"<why>\" first sends the line `dropped: <why>`, and then\n" +
		"resolves. A `dropped: ` or `moved: ` line of the thread's agent that is newer\n" +
		"than the person's newest message lets the resolve pass too.\n" +
		"On a thread that is resolved already, --dropped sends the line and no resolve,\n" +
		"and nothing when the thread's newest dropped line has the same reason."
	if reopen {
		use, short, long, act = "reopen", "Reopen a resolved thread", "", awid.ThreadAct{Act: awid.ThreadReopen}
	}
	body := act.Words()
	cmd := &cobra.Command{
		Use:   use + " <conversation-id>",
		Short: short,
		Long:  long,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			droppedSet := !reopen && cmd.Flags().Changed("dropped")
			reason := ""
			if droppedSet {
				var err error
				if reason, err = droppedReason(dropped); err != nil {
					return err
				}
				if personRequested(cmd) {
					return droppedByPerson()
				}
			}
			ctx := commandContext(cmd)
			c, err := newContinuationClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			conversationID := strings.TrimSpace(args[0])
			if err := refuseActInARun(ctx, c, use+" a thread", func() string {
				instead := "Say in an ordinary mail that the matter is finished"
				if reopen {
					instead = "Go on in an ordinary mail"
				}
				return instead + ": aweb mail send --conversation-id " + conversationID + ` --body "..."`
			}); err != nil {
				return err
			}
			if droppedSet {
				if err := checkDroppedSender(c); err != nil {
					return err
				}
			}
			c.describeMail("conversation "+conversationID, use, body)
			if !reopen {
				if err := checkRowCloses(ctx, c, conversationID, "mail resolve"); err != nil {
					return err
				}
			}
			messages, state, err := readThread(ctx, c, conversationID, nil)
			if err != nil {
				return err
			}
			if !reopen {
				if err := checkAgentCloses(ctx, c, conversationID, "mail resolve", messages); err != nil {
					return err
				}
			}
			if err := unknownThread(state); err != nil {
				return err
			}
			// The person asked is never refused for their own open question: their
			// resolve drops it, and their reopen finds the thread open already.
			if open := state.open(); open != nil && !open.person.is(c.identity()) {
				return refuse("question_open", "this thread has an open question: %s", open.MessageID)
			}
			req, err := threadMail(conversationID, messages, &act, body)
			if err != nil {
				return err
			}
			peer := state.resolutionPeer(c.identity().id())
			if peer == "" {
				return refuse("thread_participants_unknown", "the two participants in this thread could not be established for this identity; nothing was sent")
			}
			if state.Resolved != reopen {
				if droppedSet && (state.Dropped == nil || state.Dropped.Reason != reason) {
					// A thread resolved over open work with no line gets its line
					// this way; there is nothing more to resolve. The same command
					// again, as after a lost answer, sends no second line.
					resp, err := sendThreadLine(ctx, cmd, c, conversationID, droppedLinePrefix+reason)
					if err != nil {
						return fmt.Errorf("the dropped line was not sent; the thread was resolved already: %w", err)
					}
					return printOutput(cmd, sentAnswer(ctx, c, resp), formatDroppedOnResolved)
				}
				return printOutput(cmd, threadActAnswer{ConversationID: conversationID, Thread: state}, formatThreadAct)
			}
			if !reopen {
				sendLine := func(body string) error {
					_, err := sendThreadLine(ctx, cmd, c, conversationID, body)
					return err
				}
				check := func() error {
					return checkResolveMatter(ctx, c, conversationID, messages, state, c.threadPersonID(ctx))
				}
				if err := beforeResolve(reason, sendLine, check); err != nil {
					return err
				}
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
	if !reopen {
		cmd.Flags().StringVar(&dropped, "dropped", "", "Why the matter was dropped: one line of at most 120 characters, sent as `dropped: <why>` before the resolve")
	}
	return cmd
}

func formatThreadAct(v any) string {
	answer := v.(threadActAnswer)
	var sb strings.Builder
	if line := sentBeforeLine(&awid.SendMessageResponse{MessageID: answer.MessageID, ConversationID: answer.ConversationID, Result: answer.Result}); line != "" {
		sb.WriteString(line)
	} else if answer.MessageID != "" {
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
	if state.ParentConversationID != "" {
		fmt.Fprintf(&sb, "Parent: %s\n", termtext.Line(state.ParentConversationID))
	}
	if check := state.ParentCheck; check != nil {
		sb.WriteString(check.text())
	}
	for _, question := range state.Questions {
		id := termtext.Line(question.MessageID)
		switch question.State {
		case questionOpen:
			if len(question.Parts) > 0 {
				fmt.Fprintf(&sb, "Open questions %s\n%sAnswer them with: aweb mail answer %s <a number for each>\n", id, numberedQuestions(question.asked()), id)
				continue
			}
			fmt.Fprintf(&sb, "Open question %s\n%sAnswer it with: aweb mail answer %s <number>\n", id, numberedChoices(question.Choices), id)
		case questionAnswered:
			if question.Choice == 0 && question.AnsweredByAct != "" {
				fmt.Fprintf(&sb, "Question %s was answered in words: message %s, as message %s says\n", id, termtext.Line(question.ClosedBy), termtext.Line(question.AnsweredByAct))
				continue
			}
			if len(question.Parts) > 0 {
				fmt.Fprintf(&sb, "Questions %s were answered:\n%s", id, termtext.Body(answersInWords(question.asked(), question.answers())))
				continue
			}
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
	if line := state.State; line != nil {
		on := ""
		if line.On != nil {
			on = "on " + termtext.Line(line.On.String()) + ", "
		}
		fmt.Fprintf(&sb, "State: %s (%smessage %s)\n", termtext.Line(strings.TrimSpace(line.Word+" "+line.Note)), on, termtext.Line(line.MessageID))
	}
	if check := state.StateCheck; check != nil {
		sb.WriteString(check.text())
	}
	if dropped := state.Dropped; dropped != nil {
		fmt.Fprintf(&sb, "Dropped: %s (message %s)\n", termtext.Line(dropped.Reason), termtext.Line(dropped.MessageID))
	}
	if state.Resolved {
		sb.WriteString("This thread is resolved.\n")
	}
	return sb.String()
}
