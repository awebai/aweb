package main

import (
	"context"
	"errors"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// fakeThreadReader is a service that answers a thread's encryption with
// reading or err. asked counts the reads of whom the thread is with.
type fakeThreadReader struct {
	reading           awid.ConversationEncryptionReading
	err               error
	encryption, asked int
}

func (f *fakeThreadReader) MailConversationEncryption(context.Context, string) (awid.ConversationEncryptionReading, error) {
	f.encryption++
	return f.reading, f.err
}

func (f *fakeThreadReader) AddressMailConversation(_ context.Context, req *awid.SendMessageRequest) error {
	f.asked++
	req.ToAlias = "alice"
	return nil
}

func (f *fakeThreadReader) AddressMailConversationFrom(req *awid.SendMessageRequest, _ awid.ConversationItem) (bool, error) {
	req.ToAlias = "alice"
	return true, nil
}

// A send of mail sync goes into a thread as the thread is, which the service
// says, also when the process has seen no encrypted mail in it: plaintext
// into a plaintext thread, encrypted into an encrypted one. It asks once, and
// a thread that it printed costs no other read. Only a plaintext mail takes
// the reader that was named beside that question: the send names the reader of
// an encrypted one. A thread whose encryption the service does not say is
// refused.
func TestMailSyncContinuesAThreadAsItIs(t *testing.T) {
	const thread = "e1111111-2222-4333-8444-555555555555"
	unread := errors.New("the read did not reach the service")
	for _, tc := range []struct {
		name    string
		reading awid.ConversationEncryptionReading
		err     error
		encrypt bool
		want    error
	}{
		{name: "plaintext", reading: awid.ConversationEncryptionReading{State: awid.ConversationPlaintext}},
		{name: "encrypted", reading: awid.ConversationEncryptionReading{State: awid.ConversationEncrypted}, encrypt: true},
		{name: "not told", reading: awid.ConversationEncryptionReading{State: awid.ConversationEncryptionUnknown, Reason: "longer than its page"}, want: errSyncNotTold},
		{name: "a failed read", err: unread, want: unread},
	} {
		for _, listed := range []bool{true, false} {
			s, _, _ := testSync()
			asked := 1
			if listed {
				s.threadLine(awid.ConversationItem{ConversationType: "mail", ConversationID: thread})
				asked = 0
			}
			c := &fakeThreadReader{reading: tc.reading, err: tc.err}
			req := &awid.SendMessageRequest{ConversationID: thread, Body: "b"}
			err := s.continueThread(context.Background(), c, req)
			if !errors.Is(err, tc.want) || req.EncryptE2EE != tc.encrypt || req.E2EEInherited != tc.encrypt || c.encryption != 1 || c.asked != asked {
				t.Errorf("%s, printed %v: encrypt %v, %v, %d reads of the encryption and %d of the thread; want %v, %v, 1 and %d", tc.name, listed, req.EncryptE2EE, err, c.encryption, c.asked, tc.encrypt, tc.want, asked)
			}
			if named := req.ToAlias != ""; named != (tc.want == nil && !tc.encrypt) {
				t.Errorf("%s, printed %v: the mail is addressed: %v", tc.name, listed, named)
			}
		}
	}
}
