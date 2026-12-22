package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const (
	chosenTestID           = "6f1c2a52-3b5e-4c1d-9a7e-0d2f4b8c1e93"
	chosenTestConversation = "0b7d6c55-2f9a-4f3e-8d21-5a6b7c8d9e0f"
	chosenTestOther        = "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b"
)

// chosenTestMail is a plain mail as this client signs it, with its row.
type chosenTestMail struct {
	env *MessageEnvelope
	row InboxMessage
}

func signedChosenTestMail(t *testing.T, key ed25519.PrivateKey, change func(*MessageEnvelope)) chosenTestMail {
	t.Helper()
	did := ComputeDIDKey(key.Public().(ed25519.PublicKey))
	env := &MessageEnvelope{
		From: "crew/alice", FromDID: did, To: "bob", ToDID: "did:key:z6MkBob", Type: "mail",
		Subject: "Plans", Body: "What next?", Timestamp: "2026-12-20T10:00:00Z",
		MessageID: chosenTestID, ConversationID: chosenTestConversation,
	}
	if change != nil {
		change(env)
	}
	signature, err := SignMessage(key, env)
	if err != nil {
		t.Fatal(err)
	}
	payload := CanonicalJSON(env)
	return chosenTestMail{env: env, row: InboxMessage{
		MessageID: env.MessageID, ConversationID: env.ConversationID, FromDID: env.FromDID,
		Subject: env.Subject, Body: env.Body, Signature: signature, SigningKeyID: env.FromDID,
		SignedPayload: payload, ContentMode: ContentModeLegacyPlaintextV1, CreatedAt: "2026-12-20T10:00:01Z",
	}}
}

// readServing is a client whose read of a message by its ID answers with
// row, or with status when status is not 200.
func readServing(t *testing.T, status int, row InboxMessage) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/messages/"+chosenTestID {
			http.Error(w, `{"detail":"unexpected"}`, http.StatusTeapot)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"detail":"Message not found"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(row)
	}))
	t.Cleanup(server.Close)
	c, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func idTaken() error {
	return &APIError{StatusCode: http.StatusConflict, Body: `{"detail":"message_id already exists for a different signed message. Retry the original request unchanged; choose a new message_id only if you intend to send a different message."}`}
}

// Only the service's refusal of a taken message ID is about the ID: a
// conversation that exists and a chat's stored participants are refusals of
// their own, with the same status.
func TestIsMessageIDTaken(t *testing.T) {
	for name, c := range map[string]struct {
		err   error
		taken bool
	}{
		"taken":                   {idTaken(), true},
		"federated replay":        {&APIError{StatusCode: 409, Body: `{"detail":"Federated mail delivery to https://target.example failed: federation_message_replay_conflict"}`}, true},
		"another federated 409":   {&APIError{StatusCode: 409, Body: `{"detail":"Federated mail delivery to https://target.example failed: HTTP 409"}`}, false},
		"conversation exists":     {&APIError{StatusCode: 409, Body: `{"detail":"conversation_exists"}`}, false},
		"chat participants":       {&APIError{StatusCode: 409, Body: `{"detail":"The stored chat participants differ from the resolved recipients. Retry the original conversation and recipient identities unchanged."}`}, false},
		"another status":          {&APIError{StatusCode: 422, Body: `{"detail":"message_id already exists for a different signed message."}`}, false},
		"no answer":               {errors.New("connection reset"), false},
		"the words in a sentence": {&APIError{StatusCode: 409, Body: `{"detail":"note: message_id already exists for a different signed message"}`}, false},
	} {
		if got := isMessageIDTaken(c.err); got != c.taken {
			t.Errorf("%s: taken %v, want %v", name, got, c.taken)
		}
	}
}

// A send that failed with no answer, or with the service's failure, may have
// been stored: its outcome is unknown. A refusal whose read by the ID cannot
// show the mail is returned as it is.
func TestSettleChosenMailWithoutTheRead(t *testing.T) {
	_, key, _ := GenerateKeypair()
	ours := signedChosenTestMail(t, key, nil)
	mail, _ := plainChosenMail(ours.row.SignedPayload, false)
	c := readServing(t, http.StatusTeapot, InboxMessage{})
	for name, sendErr := range map[string]error{
		"a reset":   &net.OpError{Op: "read", Err: errors.New("connection reset by peer")},
		"a timeout": &OutcomeUnknownError{err: errors.New("timeout")},
		"a 502":     &APIError{StatusCode: http.StatusBadGateway, Body: "bad gateway"},
	} {
		_, err := c.settleChosenMail(context.Background(), mail, sendErr)
		var unknown *SendOutcomeUnknownError
		if !errors.As(err, &unknown) || unknown.MessageID != chosenTestID || unknown.ConversationID != chosenTestConversation {
			t.Errorf("%s: %v, want the outcome unknown in the conversation", name, err)
		}
	}
	for name, sendErr := range map[string]error{
		"conversation exists": &APIError{StatusCode: 409, Body: `{"detail":"conversation_exists"}`},
		"chat participants":   &APIError{StatusCode: 409, Body: `{"detail":"The stored chat participants differ from the resolved recipients."}`},
		"a refusal":           &APIError{StatusCode: 403, Body: `{"detail":"not admitted"}`},
	} {
		if _, err := c.settleChosenMail(context.Background(), mail, sendErr); err != sendErr {
			t.Errorf("%s: %v, want the refusal as it is", name, err)
		}
	}
	// A new thread's conversation is not known until the read names it.
	mail.newThread = true
	_, err := c.settleChosenMail(context.Background(), mail, errors.New("EOF"))
	var unknown *SendOutcomeUnknownError
	if !errors.As(err, &unknown) || unknown.ConversationID != "" {
		t.Fatalf("a new thread's lost send: %v", err)
	}
}

// A definitive refusal of a send (the service checks admission before the
// ID) is followed by one read by the ID: a verified row of this mail is
// sent before; any other outcome keeps the refusal as it is. A timeout or a
// rate limit is no definitive refusal, and is not read.
func TestSettleChosenMailAfterARefusal(t *testing.T) {
	_, key, _ := GenerateKeypair()
	ours := signedChosenTestMail(t, key, nil)
	mail, _ := plainChosenMail(ours.row.SignedPayload, false)
	notAdmitted := &APIError{StatusCode: http.StatusForbidden, Body: `{"detail":"the recipient does not admit the sender"}`}
	for name, refusal := range map[string]*APIError{
		"a 403":               notAdmitted,
		"conversation exists": {StatusCode: http.StatusConflict, Body: `{"detail":"conversation_exists"}`},
	} {
		resp, err := readServing(t, http.StatusOK, ours.row).settleChosenMail(context.Background(), mail, refusal)
		if err != nil || resp.Result != SendResultSentBefore || resp.MessageID != chosenTestID ||
			resp.ConversationID != chosenTestConversation || resp.DeliveredAt != ours.row.CreatedAt || resp.Status != "" {
			t.Errorf("%s, and the read shows this mail: %+v, %v; want sent before", name, resp, err)
		}
	}
	broken := ours.row
	broken.Signature = signedChosenTestMail(t, key, func(e *MessageEnvelope) { e.Body = "Something else" }).row.Signature
	for name, c := range map[string]struct {
		row    InboxMessage
		status int
	}{
		"a 404":              {InboxMessage{}, http.StatusNotFound},
		"a 500":              {InboxMessage{}, http.StatusInternalServerError},
		"another body":       {signedChosenTestMail(t, key, func(e *MessageEnvelope) { e.Body = "Something else" }).row, http.StatusOK},
		"another ID":         {InboxMessage{MessageID: chosenTestOther}, http.StatusOK},
		"a broken signature": {broken, http.StatusOK},
	} {
		if _, err := readServing(t, c.status, c.row).settleChosenMail(context.Background(), mail, notAdmitted); err != error(notAdmitted) {
			t.Errorf("a 403, and the read gives %s: %v; want the refusal as it is", name, err)
		}
	}
	for _, status := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests} {
		later := &APIError{StatusCode: status, Body: `{"detail":"later"}`}
		if _, err := readServing(t, http.StatusOK, ours.row).settleChosenMail(context.Background(), mail, later); err != error(later) {
			t.Errorf("a %d: %v; want it as it is, with no read", status, err)
		}
	}
}

// The read by ID after a taken ID tells the five results apart.
func TestSettleChosenMailByTheRead(t *testing.T) {
	_, key, _ := GenerateKeypair()
	_, otherKey, _ := GenerateKeypair()
	ours := signedChosenTestMail(t, key, nil)
	settle := func(t *testing.T, stored InboxMessage, status int, newThread bool) (*SendMessageResponse, error) {
		t.Helper()
		mail, ok := plainChosenMail(ours.row.SignedPayload, newThread)
		if !ok {
			t.Fatal("our own payload is no mail")
		}
		return readServing(t, status, stored).settleChosenMail(context.Background(), mail, idTaken())
	}
	conflict := func(t *testing.T, err error, differs string) {
		t.Helper()
		var c *MessageIDConflictError
		if !errors.As(err, &c) || c.Differs != differs || c.MessageID != chosenTestID {
			t.Fatalf("%v, want a conflict of the %s", err, differs)
		}
	}

	t.Run("the same mail was sent before", func(t *testing.T) {
		resp, err := settle(t, ours.row, http.StatusOK, false)
		if err != nil || resp.Result != SendResultSentBefore || resp.ConversationID != chosenTestConversation ||
			resp.MessageID != chosenTestID || resp.DeliveredAt != ours.row.CreatedAt {
			t.Fatalf("%+v, %v", resp, err)
		}
	})
	t.Run("a person's mail names its sender by the stable ID", func(t *testing.T) {
		person := func(e *MessageEnvelope) { e.FromStableID = "did:aw:person" }
		ours = signedChosenTestMail(t, key, person)
		defer func() { ours = signedChosenTestMail(t, key, nil) }()
		row := ours.row
		row.FromDID = "did:aw:person"
		if resp, err := settle(t, row, http.StatusOK, false); err != nil || resp.Result != SendResultSentBefore {
			t.Fatalf("%+v, %v", resp, err)
		}
		row.FromDID = "did:aw:someone-else"
		var unknown *SendOutcomeUnknownError
		if _, err := settle(t, row, http.StatusOK, false); !errors.As(err, &unknown) {
			t.Fatalf("a row of another sender than it signed: %v, want the outcome unknown", err)
		}
	})
	t.Run("another body", func(t *testing.T) {
		_, err := settle(t, signedChosenTestMail(t, key, func(e *MessageEnvelope) { e.Body = "Something else" }).row, http.StatusOK, false)
		conflict(t, err, "body")
	})
	t.Run("another conversation", func(t *testing.T) {
		_, err := settle(t, signedChosenTestMail(t, key, func(e *MessageEnvelope) { e.ConversationID = chosenTestOther }).row, http.StatusOK, false)
		conflict(t, err, "conversation")
	})
	t.Run("another sender", func(t *testing.T) {
		_, err := settle(t, signedChosenTestMail(t, otherKey, nil).row, http.StatusOK, false)
		conflict(t, err, "sender")
	})
	t.Run("another act", func(t *testing.T) {
		asked := func(choices ...string) func(*MessageEnvelope) {
			return func(e *MessageEnvelope) { e.ThreadAct = &ThreadAct{Act: ThreadAsk, Choices: choices} }
		}
		ours = signedChosenTestMail(t, key, asked("Yes", "No"))
		defer func() { ours = signedChosenTestMail(t, key, nil) }()
		if resp, err := settle(t, ours.row, http.StatusOK, false); err != nil || resp.Result != SendResultSentBefore {
			t.Fatalf("the same question: %+v, %v", resp, err)
		}
		_, err := settle(t, signedChosenTestMail(t, key, asked("Yes", "Later")).row, http.StatusOK, false)
		conflict(t, err, "act")
		_, err = settle(t, signedChosenTestMail(t, key, nil).row, http.StatusOK, false)
		conflict(t, err, "act")
	})
	t.Run("a new thread is compared by its recipient and subject", func(t *testing.T) {
		elsewhere := signedChosenTestMail(t, key, func(e *MessageEnvelope) { e.ConversationID = chosenTestOther }).row
		resp, err := settle(t, elsewhere, http.StatusOK, true)
		if err != nil || resp.Result != SendResultSentBefore || resp.ConversationID != chosenTestOther {
			t.Fatalf("a new thread sent before: %+v, %v; want its stored conversation", resp, err)
		}
		_, err = settle(t, signedChosenTestMail(t, key, func(e *MessageEnvelope) { e.Subject = "Other plans" }).row, http.StatusOK, true)
		conflict(t, err, "subject")
		_, err = settle(t, signedChosenTestMail(t, key, func(e *MessageEnvelope) { e.To, e.ToDID = "carol", "did:key:z6MkCarol" }).row, http.StatusOK, true)
		conflict(t, err, "recipient")
	})
	t.Run("a read that cannot tell", func(t *testing.T) {
		var unknown *SendOutcomeUnknownError
		for name, c := range map[string]struct {
			row    InboxMessage
			status int
		}{
			"a 404":      {InboxMessage{}, http.StatusNotFound},
			"a 500":      {InboxMessage{}, http.StatusInternalServerError},
			"another ID": {InboxMessage{MessageID: chosenTestOther}, http.StatusOK},
			"a broken signature": {func() InboxMessage {
				r := ours.row
				r.Signature = signedChosenTestMail(t, otherKey, nil).row.Signature
				return r
			}(), http.StatusOK},
			"no signature": {func() InboxMessage { r := ours.row; r.Signature, r.SignedPayload = "", ""; return r }(), http.StatusOK},
		} {
			if _, err := settle(t, c.row, c.status, false); !errors.As(err, &unknown) {
				t.Errorf("%s: %v, want the outcome unknown", name, err)
			}
		}
	})
}

// An encrypted stored mail is compared by its sender and its conversation;
// its body is not.
func TestSettleChosenMailEncrypted(t *testing.T) {
	alice := newE2EETestIdentity(t, "example.com/alice")
	bob := newE2EETestIdentity(t, "example.com/bob")
	carol := newE2EETestIdentity(t, "example.com/carol")
	encrypt := func(t *testing.T, from e2eeTestIdentity, conversation, body string) *E2EEMessageEnvelope {
		t.Helper()
		env, err := EncryptE2EEMail(E2EEEncryptMailParams{
			Sender:     E2EESenderKey{Address: from.address, DID: from.did, StableID: from.stableID, EncryptionKey: from.assertion, SigningKey: from.priv},
			Recipients: []E2EERecipientKey{{Address: bob.address, DID: bob.did, StableID: bob.stableID, EncryptionKey: bob.assertion}},
			Subject:    "Plans", Body: body, MessageID: chosenTestID, ConversationID: conversation, CreatedAt: time.Now().UTC().Truncate(time.Second),
		})
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	row := func(env *E2EEMessageEnvelope) InboxMessage {
		return InboxMessage{MessageID: env.MessageID, ConversationID: env.ConversationID, FromDID: env.From.DID, ContentMode: ContentModeEncryptedV2, MessageVersion: E2EEMessageVersion, Encrypted: env, CreatedAt: "2026-12-20T10:00:01Z"}
	}
	ours := encryptedChosenMail(encrypt(t, alice, chosenTestConversation, "What next?"), "Plans", "What next?", false)

	resp, err := readServing(t, http.StatusOK, row(encrypt(t, alice, chosenTestConversation, "Another body"))).settleChosenMail(context.Background(), ours, idTaken())
	if err != nil || resp.Result != SendResultSentBeforeBodyNotCompared || resp.ConversationID != chosenTestConversation {
		t.Fatalf("an encrypted mail sent before: %+v, %v", resp, err)
	}
	var conflict *MessageIDConflictError
	if _, err := readServing(t, http.StatusOK, row(encrypt(t, carol, chosenTestConversation, "What next?"))).settleChosenMail(context.Background(), ours, idTaken()); !errors.As(err, &conflict) || conflict.Differs != "sender" {
		t.Fatalf("another sender's encrypted mail: %v", err)
	}
	if _, err := readServing(t, http.StatusOK, row(encrypt(t, alice, chosenTestOther, "What next?"))).settleChosenMail(context.Background(), ours, idTaken()); !errors.As(err, &conflict) || conflict.Differs != "conversation" {
		t.Fatalf("an encrypted mail in another conversation: %v", err)
	}
	tampered := encrypt(t, alice, chosenTestConversation, "What next?")
	tampered.ConversationID = chosenTestOther
	var unknown *SendOutcomeUnknownError
	if _, err := readServing(t, http.StatusOK, row(tampered)).settleChosenMail(context.Background(), ours, idTaken()); !errors.As(err, &unknown) {
		t.Fatalf("an envelope whose signature fails: %v", err)
	}
	notAdmitted := &APIError{StatusCode: http.StatusForbidden, Body: `{"detail":"the recipient does not admit the sender"}`}
	resp, err = readServing(t, http.StatusOK, row(encrypt(t, alice, chosenTestConversation, "What next?"))).settleChosenMail(context.Background(), ours, notAdmitted)
	if err != nil || resp.Result != SendResultSentBeforeBodyNotCompared {
		t.Fatalf("a refused retry of an encrypted mail that is stored: %+v, %v", resp, err)
	}
	if _, err := readServing(t, http.StatusOK, row(encrypt(t, carol, chosenTestConversation, "What next?"))).settleChosenMail(context.Background(), ours, notAdmitted); err != error(notAdmitted) {
		t.Fatalf("a refused send whose ID another sender holds: %v; want the refusal as it is", err)
	}
}
