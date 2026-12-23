package main

import (
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// Conversation and message IDs of the notice tests.
const (
	noticeThread    = "c1111111-2222-4333-8444-555555555555"
	noticeParent    = "c2222222-2222-4333-8444-555555555555"
	noticeResolve   = "a1111111-2222-4333-8444-555555555555"
	noticeOrdinary  = "a2222222-2222-4333-8444-555555555555"
	noticePrinted   = "a3333333-2222-4333-8444-555555555555"
	noticeExpected  = "a4444444-2222-4333-8444-555555555555"
	noticeRecipient = "did:key:z6MkPerson"
)

// noticeMailOf is a signed mail of the agent to the person in conversation,
// with the act act when it is not empty.
func noticeMailOf(messageID, conversation, body, act string, status awid.VerificationStatus) awid.InboxMessage {
	envelope := &awid.MessageEnvelope{
		FromDID: "did:key:z6MkAgent", FromStableID: "did:aw:agent", ToDID: noticeRecipient, ToStableID: "did:aw:person",
		Type: "mail", MessageID: messageID, ConversationID: conversation, Body: body,
	}
	if act != "" {
		envelope.ThreadAct = &awid.ThreadAct{Act: act}
	}
	return awid.InboxMessage{
		MessageID: messageID, ConversationID: conversation,
		FromDID: "did:key:z6MkAgent", FromStableID: "did:aw:agent", FromAlias: "helper",
		Body: body, SignedPayload: awid.CanonicalJSON(envelope), Signature: "sig", VerificationStatus: status,
		CreatedAt: "2026-12-22T00:10:00Z",
	}
}

// A resolve or reopen notice is a verified mail whose sender signed the act,
// with the body that makes it a notice for the service. Nothing else is.
func TestMailSyncNoticeIsASignedResolveOrReopen(t *testing.T) {
	for name, tc := range map[string]struct {
		mail awid.InboxMessage
		want bool
	}{
		"a resolve":                     {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Verified), true},
		"a reopen":                      {noticeMailOf(noticeResolve, noticeThread, "Reopened.", awid.ThreadReopen, awid.Verified), true},
		"a custodial resolve":           {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.VerifiedCustodial), true},
		"an unverified resolve":         {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Unverified), false},
		"a resolve whose check failed":  {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.Failed), false},
		"a resolve not checked for now": {noticeMailOf(noticeResolve, noticeThread, "Resolved.", awid.ThreadResolve, awid.VerificationStale), false},
		"a resolve with other words":    {noticeMailOf(noticeResolve, noticeThread, "Done, resolving.", awid.ThreadResolve, awid.Verified), false},
		"the words with no act":         {noticeMailOf(noticeResolve, noticeThread, "Resolved.", "", awid.Verified), false},
		"a withdraw":                    {noticeMailOf(noticeResolve, noticeThread, "Withdrawn: Blue?", awid.ThreadWithdraw, awid.Verified), false},
		"a resolve of another thread":   {noticeMailOf(noticeResolve, noticeParent, "Resolved.", awid.ThreadResolve, awid.Verified), false},
	} {
		if got := isThreadStateNotice(tc.mail, noticeThread); got != tc.want {
			t.Errorf("%s: a notice %v; want %v", name, got, tc.want)
		}
		// Before the check: the act and the words, whatever the check says.
		looks := tc.want || strings.HasPrefix(name, "an unverified") || strings.HasPrefix(name, "a resolve whose check") || strings.HasPrefix(name, "a resolve not checked")
		if got := looksLikeThreadStateNotice(tc.mail, noticeThread); got != looks {
			t.Errorf("%s: looks like a notice %v; want %v", name, got, looks)
		}
	}
}

// fakeNotices is a participant stream and the reads of the follower. Each
