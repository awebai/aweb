package main

import (
	"context"

	"github.com/awebai/aw/aweb/awid"
)

// threadStateOfRow is the state of a thread from its row alone: the mails that
// hold its question and its resolution (threadStateFromSummary), and the
// newest line of each key, by the folds of a whole read. ok is false when they
// do not settle it, and the thread is then read whole. The state has the last
// question only.
func threadStateOfRow(ctx context.Context, c messaging, conversationID string) (state threadState, ok bool) {
	item, err := c.GetConversation(ctx, conversationID, true)
	if err != nil || item.ThreadLines == nil {
		return threadState{}, false
	}
	self := c.identity()
	if state, ok = threadStateFromSummary(item, self.id()); !ok {
		return threadState{}, false
	}
	if state.partyPair() == [2]string{} {
		state.parties = nativeThreadPair(item, conversationID, self.id())
	}
	lines, personID := *item.ThreadLines, ""
	if hasAnyThreadLine(lines) {
		personID = c.threadPersonID(ctx)
	}
	counts := threadLines(personID, state.partyPair(), self)
	for _, line := range lines {
		if !counts(line) {
			return threadState{}, false
		}
	}
	foldThreadLines(ctx, c, conversationID, lines, personID, item, &state)
	return state, true
}

// threadStateFromSummary is the state of a mail thread worked out from the
// mails its summary carries (docs/mail-and-chat.md, "A thread's state in
// the list"), by the rules of a whole read: threadStateOf folds them. The
// service only points at those mails. ok is false when they do not settle
// the state, and the thread is then read: the summary has no evidence, one
// of its mails cannot be checked, or one of them does not count, so that
// the state stands on mail the summary does not carry.
//
// The state has the thread's current question only: the last one asked.
func threadStateFromSummary(item *awid.ConversationItem, self string) (state threadState, ok bool) {
	if item == nil || item.ConversationType != "mail" || item.ConversationID == "" || item.StateEvidence == nil {
		return threadState{}, false
	}
	evidence := *item.StateEvidence
	state = threadStateOf(item.ConversationID, evidence, nativeThreadPair(item, item.ConversationID, self))
	if state.Unknown != "" {
		return threadState{}, false
	}
	holds := map[string]bool{state.ResolvedBy: true}
	for _, question := range state.Questions {
		holds[question.MessageID], holds[question.ClosedBy], holds[question.AnsweredByAct] = true, true, true
	}
	// Before any question, one ordinary mail shows the pair that a resolve
	// stands on.
	witness := len(state.Questions) == 0
	for _, mail := range evidence {
		switch {
		case holds[mail.MessageID]:
		case witness && mail.ThreadAct() == nil:
			witness = false
		default:
			return threadState{}, false
		}
	}
	return state, true
}
