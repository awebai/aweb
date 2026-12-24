package main

import (
	"context"
	"errors"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// fakeEncryptionReader is a service that answers a thread's encryption with
// reading or err, and counts the questions.
type fakeEncryptionReader struct {
	reading awid.ConversationEncryptionReading
	err     error
	asked   int
}

func (f *fakeEncryptionReader) MailConversationEncryption(context.Context, string) (awid.ConversationEncryptionReading, error) {
	f.asked++
	return f.reading, f.err
}

// A send of mail sync goes into a thread only when the service says that the
// thread is plaintext, also when the process has seen no encrypted mail in it.
// It asks once. A thread that reads as encrypted is refused, and the reason is
// the code of `mail reply` there.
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
		c := &fakeEncryptionReader{reading: tc.reading, err: tc.err}
		err := continueThread(context.Background(), c, thread)
		if !errors.Is(err, tc.want) || c.asked != 1 {
			t.Errorf("%s: %v, %d reads of the encryption; want %v and 1", tc.name, err, c.asked, tc.want)
		}
		if reason := syncErrorReason(err); reason != reasonOf[tc.name] {
			t.Errorf("%s: the error line's reason is %q; want %q", tc.name, reason, reasonOf[tc.name])
		}
	}
}
