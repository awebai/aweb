package awid

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// ContinuationEncryption is the one continuation rule for chat and mail:
// --e2ee encrypts, --plaintext sends plaintext (with a notice into an
// encrypted conversation), and otherwise an encrypted conversation is
// continued encrypted, and a sender that cannot encrypt is refused. Only an
// unknown conversation is sent in plaintext, with a notice that says why.
func TestContinuationEncryptionIsTheOneContinuationRule(t *testing.T) {
	unknown := ConversationEncryptionReading{State: ConversationEncryptionUnknown, Reason: "the server does not let this identity read the conversation (HTTP 403)"}
	encrypted := ConversationEncryptionReading{State: ConversationEncrypted}
	plaintext := ConversationEncryptionReading{State: ConversationPlaintext}
	const noKey = "this identity has no local encryption key"
	for _, tc := range []struct {
		name          string
		conversation  ConversationEncryptionReading
		choice        E2EEChoice
		cannotEncrypt string
		wantEncrypt   bool
		wantInherited bool
		wantNotice    []string
		wantRefusal   bool
	}{
		{name: "required into plaintext", conversation: plaintext, choice: E2EERequired, wantEncrypt: true},
		{name: "required into unknown", conversation: unknown, choice: E2EERequired, wantEncrypt: true},
		{name: "required without a key", conversation: encrypted, choice: E2EERequired, cannotEncrypt: noKey, wantEncrypt: true},
		{name: "plaintext into encrypted", conversation: encrypted, choice: E2EEPlaintext, wantNotice: []string{PlaintextIntoEncryptedNotice}},
		{name: "plaintext into unknown", conversation: unknown, choice: E2EEPlaintext},
		{name: "plaintext into plaintext", conversation: plaintext, choice: E2EEPlaintext},
		{name: "inherit encrypted", conversation: encrypted, choice: E2EEInherit, wantEncrypt: true, wantInherited: true},
		{name: "inherit encrypted without a key", conversation: encrypted, choice: E2EEInherit, cannotEncrypt: noKey, wantRefusal: true},
		{name: "inherit plaintext", conversation: plaintext, choice: E2EEInherit},
		{name: "inherit plaintext without a key", conversation: plaintext, choice: E2EEInherit, cannotEncrypt: noKey},
		{name: "inherit unknown", conversation: unknown, choice: E2EEInherit, wantNotice: []string{"cannot tell", unknown.Reason, plaintextFallbackNotice, "--e2ee"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ContinuationEncryption(tc.conversation, tc.choice, tc.cannotEncrypt)
			var refused *EncryptedNeedsKeyError
			if errors.As(err, &refused) != tc.wantRefusal || err != nil && (!tc.wantRefusal || refused.Reason != noKey) {
				t.Fatalf("err=%v, want refusal=%v", err, tc.wantRefusal)
			}
			if got.Encrypt != tc.wantEncrypt || got.Inherited != tc.wantInherited {
				t.Fatalf("got %+v, want encrypt=%v inherited=%v", got, tc.wantEncrypt, tc.wantInherited)
			}
			if (got.Notice == "") != (len(tc.wantNotice) == 0) {
				t.Fatalf("notice %q, want one saying %q", got.Notice, tc.wantNotice)
			}
			for _, want := range tc.wantNotice {
				if !strings.Contains(got.Notice, want) {
					t.Fatalf("notice %q does not say %q", got.Notice, want)
				}
			}
		})
	}
}

// A successful answer establishes a plaintext conversation only when it
// carries the message list that the route returns: an answer without one is
// unknown, an empty list is plaintext. Mail takes the server's `encrypted`
// field, which answers for the whole conversation, and from a server
// without it asks for the latest page, so a recent encrypted row is seen in
// a conversation longer than the page.
func TestConversationEncryptionNeedsTheMessageListAndTheLatestPage(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      string
		wantState ConversationEncryption
		// wantLimits are the page sizes the mail read asks, in order; nil
		// means one request.
		wantLimits []string
	}{
		{name: "answer without a message list", body: `{"has_more":false}`, wantState: ConversationEncryptionUnknown},
		{name: "empty list", body: `{"messages":[],"has_more":false}`, wantState: ConversationPlaintext},
		{name: "latest page shows a recent encrypted row", body: `{"messages":[{"content_mode":"encrypted_v2","message_version":2}],"has_more":true}`, wantState: ConversationEncrypted},
		{name: "field says encrypted beyond a plaintext page", body: `{"messages":[{"content_mode":"legacy_plaintext_v1"}],"has_more":true,"encrypted":true}`, wantState: ConversationEncrypted, wantLimits: []string{"1"}},
		{name: "field says plaintext beyond a full page", body: `{"messages":[{"content_mode":"legacy_plaintext_v1"}],"has_more":true,"encrypted":false}`, wantState: ConversationPlaintext, wantLimits: []string{"1"}},
		{name: "without the field and a full page asks for the latest 500", body: `{"messages":[{"content_mode":"legacy_plaintext_v1"}],"has_more":true}`, wantState: ConversationEncryptionUnknown, wantLimits: []string{"1", "500"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var queries []url.Values
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				queries = append(queries, r.URL.Query())
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client, err := New(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			reading, err := client.MailConversationEncryption(context.Background(), "conversation-1")
			if err != nil {
				t.Fatal(err)
			}
			if reading.State != tc.wantState {
				t.Fatalf("state=%s reason=%q, want %s", reading.State, reading.Reason, tc.wantState)
			}
			if tc.wantState == ConversationEncryptionUnknown && reading.Reason == "" {
				t.Fatal("an unknown reading carries no reason")
			}
			want := tc.wantLimits
			if want == nil {
				want = []string{"1"}
			}
			var got []string
			for _, q := range queries {
				if q.Get("order") != "desc" {
					t.Fatalf("mail read query=%v, want order=desc", q)
				}
				got = append(got, q.Get("limit"))
			}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("mail read asked limits %v, want %v", got, want)
			}
		})
	}
}

// A read that fails, by an HTTP error or a server that does not answer, is an
// unknown reading with its reason, not an error: the caller decides what an
// unknown conversation means. Only a cancelled context is an error.
func TestConversationEncryptionReadFailureIsUnknown(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"detail":"boom"}`))
	}))
	defer failing.Close()
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	for _, tc := range []struct {
		name, url string
	}{
		{name: "server error", url: failing.URL},
		{name: "server gone", url: goneURL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, err := New(tc.url)
			if err != nil {
				t.Fatal(err)
			}
			reading, err := client.MailConversationEncryption(context.Background(), "conversation-1")
			if err != nil {
				t.Fatalf("err=%v, want an unknown reading", err)
			}
			if reading.State != ConversationEncryptionUnknown || !strings.Contains(reading.Reason, "reading the conversation failed") {
				t.Fatalf("reading=%+v, want unknown with the failure", reading)
			}
		})
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	client, err := New(failing.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.MailConversationEncryption(cancelled, "conversation-1"); err == nil {
		t.Fatal("a cancelled read returned no error")
	}
}

// A chat's encryption is the service's own word for the whole session. A
// service that lacks the read is named as the one to update, and one that does
// not say it is no answer: nothing is sent on a guess.
func TestChatSessionEncryptionIsTheServicesWord(t *testing.T) {
	for _, tc := range []struct {
		name, body, wantErr string
		status              int
		want                ConversationEncryption
	}{
		{name: "encrypted", status: 200, body: `{"session_id":"s","encrypted":true}`, want: ConversationEncrypted},
		{name: "plaintext", status: 200, body: `{"session_id":"s","encrypted":false}`, want: ConversationPlaintext},
		{name: "not said", status: 200, body: `{"session_id":"s"}`, wantErr: "nothing was sent"},
		{name: "another chat", status: 200, body: `{"session_id":"t","encrypted":false}`, wantErr: "nothing was sent"},
		{name: "a service without the read", status: 404, body: routeMissingBody, wantErr: "older than this client and has to be updated; nothing was sent"},
		{name: "not the caller's chat", status: 404, body: `{"detail":"Session not found"}`, wantErr: "Session not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/chat/sessions/s/participants" {
					t.Errorf("unexpected path %s", r.URL.Path)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client, err := New(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.ChatSessionEncryption(context.Background(), "s")
			if tc.wantErr == "" && (err != nil || got != tc.want) || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("got %q %v, want %q %q", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
