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

func (f *fakeThreadReader) AddressMailConversation(context.Context, *awid.SendMessageRequest) error {
	f.asked++
	return nil
}

func (f *fakeThreadReader) AddressMailConversationFrom(*awid.SendMessageRequest, awid.ConversationItem) (bool, error) {
	return true, nil
}

// A send of mail sync goes into a thread only when the service says that the
// thread is plaintext, also when the process has seen no encrypted mail in it.
// It asks once, and a thread that it printed costs no other read. A thread that
// reads as encrypted is refused, and the reason is the code of `mail reply`
// there.
func TestMailSyncContinuesOnlyAPlaintextThread(t *testing.T) {
	const thread = "e1111111-2222-4333-8444-555555555555"
	unread := errors.New("the read did not reach the service")
	reasonOf := map[string]string{"encrypted": encryptedNeedsKeyCode}
	for _, tc := range []struct {
		name    string
		reading awid.ConversationEncryptionReading
		err     error
		want    error
	}{
		{name: "plaintext", reading: awid.ConversationEncryptionReading{State: awid.ConversationPlaintext}},
		{name: "encrypted", reading: awid.ConversationEncryptionReading{State: awid.ConversationEncrypted}, want: errSyncEncrypted},
		{name: "not told", reading: awid.ConversationEncryptionReading{State: awid.ConversationEncryptionUnknown, Reason: "longer than its page"}, want: errSyncNotPlaintext},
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
			err := s.continueThread(context.Background(), c, &awid.SendMessageRequest{ConversationID: thread, Body: "b"})
			if !errors.Is(err, tc.want) || c.encryption != 1 || c.asked != asked {
				t.Errorf("%s, printed %v: %v, %d reads of the encryption and %d of the thread; want %v, 1 and %d", tc.name, listed, err, c.encryption, c.asked, tc.want, asked)
			}
			if reason := syncErrorReason(err); reason != reasonOf[tc.name] {
				t.Errorf("%s: the error line's reason is %q; want %q", tc.name, reason, reasonOf[tc.name])
			}
		}
	}
}
