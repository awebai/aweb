package main

import "github.com/awebai/aw/aweb/awid"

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
		case witness && stateActOf(mail) == nil:
			witness = false
		default:
			return threadState{}, false
		}
	}
	return state, true
}
