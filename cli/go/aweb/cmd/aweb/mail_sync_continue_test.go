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

// A send of mail sync goes into a thread as the thread is, which the service
// says, also when the process has seen no encrypted mail in it: plaintext
// into a plaintext thread, encrypted into an encrypted one. It asks once. A
// thread whose encryption the service does not say is refused.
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
		c := &fakeEncryptionReader{reading: tc.reading, err: tc.err}
		encrypt, err := continueThread(context.Background(), c, thread)
		if !errors.Is(err, tc.want) || encrypt != tc.encrypt || c.asked != 1 {
			t.Errorf("%s: encrypt %v, %v, %d reads of the encryption; want %v, %v and 1", tc.name, encrypt, err, c.asked, tc.encrypt, tc.want)
		}
	}
}
