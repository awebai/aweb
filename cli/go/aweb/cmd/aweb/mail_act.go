package main

import "github.com/awebai/aw/aweb/awid"

// checkedAct is the act that mail's sender signed (docs/mail-and-chat.md,
// "Questions in a thread"), for a program that reads --json and holds no copy
// of the act's grammar. It is nil for a mail with no act, or with a field that
// is no act, and while the signature is not known to be good. Whether the act
// changes its thread is the thread's state to say, and not this.
func checkedAct(mail awid.InboxMessage) *awid.ThreadAct {
	if mail.VerificationStatus != awid.Verified && mail.VerificationStatus != awid.VerifiedCustodial {
		return nil
	}
	act := mail.ThreadAct()
	if act == nil {
		return nil
	}
	return &act.ThreadAct
}

// shownMails is a window of mail as `mail show --json` prints it: each mail as
// the client read it, with its act.
type shownMails struct {
	Messages   []shownMail `json:"messages"`
	HasMore    bool        `json:"has_more"`
	NextCursor string      `json:"next_cursor,omitempty"`
	// read is the same window as the client read it, for the text.
	read *awid.InboxResponse
}

type shownMail struct {
	awid.InboxMessage
	ThreadAct *awid.ThreadAct `json:"thread_act,omitempty"`
}

func shownMailsOf(resp *awid.InboxResponse) shownMails {
	shown := shownMails{HasMore: resp.HasMore, NextCursor: resp.NextCursor, read: resp}
	if resp.Messages != nil {
		shown.Messages = make([]shownMail, len(resp.Messages))
	}
	for i, mail := range resp.Messages {
		shown.Messages[i] = shownMail{mail, checkedAct(mail)}
	}
	return shown
}
