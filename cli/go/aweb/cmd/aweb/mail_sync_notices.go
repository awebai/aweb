package main

import "github.com/awebai/aw/aweb/awid"

// isThreadStateNotice says whether mail is a resolve or reopen notice of the
// thread conversationID: a verified mail whose sender signed the act, with
// the body that makes it a notice for the service (thread_notices.py). Any
// other mail that the person gets comes on the event stream.
func isThreadStateNotice(mail awid.InboxMessage, conversationID string) bool {
	return (mail.VerificationStatus == awid.Verified || mail.VerificationStatus == awid.VerifiedCustodial) &&
		looksLikeThreadStateNotice(mail, conversationID)
}

// looksLikeThreadStateNotice is isThreadStateNotice before the check: the
// act and the body of a notice of the thread conversationID, whatever its
// verification says.
func looksLikeThreadStateNotice(mail awid.InboxMessage, conversationID string) bool {
	if mail.ConversationID != conversationID {
		return false
	}
	act := mail.ThreadAct()
	if act == nil {
		return false
	}
	switch act.Act {
	case awid.ThreadResolve:
		return mail.Body == "Resolved."
	case awid.ThreadReopen:
		return mail.Body == "Reopened."
	}
	return false
}
