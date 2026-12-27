package awid

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// A send that never makes a second message (docs/mail-and-chat.md): a caller that
// chooses a mail's message ID (SendMessageRequest.SettleByMessageID) can send
// it again under that ID, from a new command, and never makes a second
// message. Nothing is kept between two sends: a retry signs, or encrypts, a
// new artifact, which the service refuses as a different message under a
// taken ID, and the read of the message by its ID tells what is true.

// The results of a send that settles by its message ID.
const (
	// SendResultSent: this send made the message.
	SendResultSent = "sent"
	// SendResultSentBefore: the service refused the ID as taken, and the
	// stored message is the same: the same sender, the same conversation
	// (for a new thread: the same recipient and subject) and the same body,
	// and for a question the same choices.
	SendResultSentBefore = "sent_before"
	// SendResultSentBeforeBodyNotCompared: as SendResultSentBefore, but the
	// stored message is encrypted and this client cannot open its own copy
	// of it, so its body was not compared.
	SendResultSentBeforeBodyNotCompared = "sent_before_body_not_compared"
)

// MessageIDConflictError is a send whose chosen message ID names another
// message: another sender, conversation, recipient, subject, body or act.
// Nothing was sent, and a retry under the same ID cannot send this message.
type MessageIDConflictError struct {
	MessageID string
	// ConversationID is the conversation of the stored message.
	ConversationID string
	// Differs names what differs: "sender", "conversation", "recipient",
	// "subject", "act" (a question's choices, or another act) or "body".
	Differs string
}

func (e *MessageIDConflictError) Error() string {
	return fmt.Sprintf("message ID %s is taken by another message (another %s); nothing was sent; send this message under a new message ID", e.MessageID, e.Differs)
}

// SendOutcomeUnknownError is a send whose outcome cannot be told: the service
// did not answer, refused the ID as taken, or refused a second try after a first
// one that may be stored, and the read that must tell failed or showed nothing
// that could be checked. The same mail under the same ID may be tried again: it
// never makes a second message.
type SendOutcomeUnknownError struct {
	MessageID string
	// Chat: a chat message, which no command sends again under its ID.
	Chat bool
	// ConversationID is the conversation the mail continues, when it
	// continues one; empty for a new thread.
	ConversationID string
	Err            error
}

func (e *SendOutcomeUnknownError) Error() string {
	next := "send it again under the same message ID"
	if e.Chat {
		next = "look in the conversation before you send it again"
	}
	return fmt.Sprintf("the outcome of message %s cannot be told now: %v; %s", e.MessageID, e.Err, next)
}

func (e *SendOutcomeUnknownError) Unwrap() error { return e.Err }

// unknownAfterRefusal is a send whose first try may be stored and whose later
// one was refused. The refusal is about the later one alone, so its words, which
// may say that nothing was sent, are not repeated.
func unknownAfterRefusal(messageID, path string, refused *APIError) error {
	why := fmt.Sprintf("HTTP %d", refused.StatusCode)
	if code := RefusalCode(refused); code != "" {
		why = code
	}
	return &SendOutcomeUnknownError{
		MessageID: messageID, Chat: isChatSendPath(path),
		Err: fmt.Errorf("the first try got no answer, and a later one was refused (%s)", why),
	}
}

// unknownAfterNoAnswer is a send that may be stored, though no try of it got an answer.
func unknownAfterNoAnswer(messageID, path string, err error) error {
	return &SendOutcomeUnknownError{
		MessageID: messageID, Chat: isChatSendPath(path),
		Err: fmt.Errorf("the service did not answer the send: %w", err),
	}
}

// chosenMail is what a mail under a chosen ID says, as far as a retry
// compares it: what this client signed or encrypted, or what the service
// stored.
type chosenMail struct {
	messageID string
	// newThread: the mail starts a thread, whose conversation a retry does
	// not know; its recipient and subject are compared instead.
	newThread             bool
	fromDID, fromStableID string
	to, toDID, toStableID string
	conversationID        string
	subject, body         string
	act                   string // the signed thread_act, as signed; "" for none
	line                  string // the signed thread_line, as signed; "" for none
	encrypted             bool
	// opened: an encrypted stored mail whose subject and body this client
	// read from its own copy of it; unopened says why it could not.
	opened                        bool
	unopened                      string
	createdAt                     string
	recipientDID, recipientStable string
}

// plainChosenMail is the mail of a payload this client signed.
func plainChosenMail(signedPayload string, newThread bool) (chosenMail, bool) {
	fields := canonicalMailFields(canonicalFields(signedPayload))
	if fields == nil || fields.text("type") != "mail" || fields.text("message_id") == "" {
		return chosenMail{}, false
	}
	return chosenMail{
		messageID:      fields.text("message_id"),
		newThread:      newThread,
		fromDID:        fields.text("from_did"),
		fromStableID:   fields.text("from_stable_id"),
		to:             fields.text("to"),
		toDID:          fields.text("to_did"),
		toStableID:     fields.text("to_stable_id"),
		conversationID: fields.text("conversation_id"),
		subject:        fields.text("subject"),
		body:           fields.text("body"),
		act:            string(fields["thread_act"]),
		line:           string(fields["thread_line"]),
	}, true
}

// encryptedChosenMail is the mail of an envelope this client encrypted, with
// the subject and body it encrypted.
func encryptedChosenMail(envelope *E2EEMessageEnvelope, subject, body string, newThread bool) chosenMail {
	mail := chosenMail{newThread: newThread, subject: subject, body: body, encrypted: true}
	if envelope == nil {
		return mail
	}
	mail.messageID = envelope.MessageID
	mail.fromDID, mail.fromStableID = envelope.From.DID, envelope.From.StableID
	mail.conversationID = envelope.ConversationID
	mail.to, mail.toDID, mail.toStableID = envelope.Routing.To, envelope.Routing.ToDID, envelope.Routing.ToStableID
	if len(envelope.Recipients) == 1 {
		mail.toDID = firstNonEmptyString(envelope.Recipients[0].DID, mail.toDID)
		mail.toStableID = firstNonEmptyString(envelope.Recipients[0].StableID, mail.toStableID)
	}
	return mail
}

// storedChosenMail is the mail the service stored, when its artifact proves
// what it says: a plain mail whose signature verifies under its sender's
// key, or an encrypted mail whose envelope does. ok is false for a row that
// proves nothing: it cannot tell what is true.
func storedChosenMail(row InboxMessage) (chosenMail, bool) {
	switch rowForm(row.ContentMode, row.MessageVersion, row.Encrypted, row.SignedPayload, row.Signature) {
	case receivedMixed:
		return chosenMail{}, false
	case receivedEncrypted:
		envelope := row.Encrypted
		if envelope == nil || envelope.Kind != "mail" || envelope.MessageID != row.MessageID ||
			VerifyE2EEMessageEnvelopeSignature(envelope) != nil {
			return chosenMail{}, false
		}
		mail := encryptedChosenMail(envelope, "", "", false)
		mail.createdAt = row.CreatedAt
		mail.recipientDID, mail.recipientStable = mail.toDID, mail.toStableID
		return mail, true
	}
	mail, ok := plainChosenMail(row.SignedPayload, false)
	// The row names its sender by the signed key, or, for a person, by the
	// signed stable ID.
	if !ok || mail.messageID != row.MessageID || mail.fromDID == "" ||
		(row.FromDID != mail.fromDID && (mail.fromStableID == "" || row.FromDID != mail.fromStableID)) ||
		(row.ConversationID != "" && mail.conversationID != row.ConversationID) {
		return chosenMail{}, false
	}
	if status, err := VerifySignedPayload(row.SignedPayload, row.Signature, mail.fromDID, row.SigningKeyID); err != nil || status != Verified {
		return chosenMail{}, false
	}
	mail.createdAt = row.CreatedAt
	mail.recipientDID, mail.recipientStable = mail.toDID, mail.toStableID
	return mail, true
}

// sameParty reports whether two signed parties are one identity: by the
// stable ID, which outlives a key, where both name one, else by the key.
func sameParty(aDID, aStable, bDID, bStable string) bool {
	if aStable != "" && bStable != "" {
		return aStable == bStable
	}
	return aDID != "" && aDID == bDID
}

// differs names what differs between the mail this client would send and
// the stored one, "" for nothing that is compared. The body (and so the
// subject) of an encrypted stored mail that this client cannot open is not
// compared.
func (ours chosenMail) differs(stored chosenMail) string {
	switch {
	case !sameParty(ours.fromDID, ours.fromStableID, stored.fromDID, stored.fromStableID):
		return "sender"
	case !ours.newThread && ours.conversationID != stored.conversationID:
		return "conversation"
	case ours.newThread && !sameRecipient(ours, stored):
		return "recipient"
	case stored.encrypted && !stored.opened:
		return ""
	case ours.newThread && ours.subject != stored.subject:
		return "subject"
	case ours.act != stored.act:
		return "act"
	case ours.line != stored.line:
		return "line"
	case ours.body != stored.body:
		return "body"
	}
	return ""
}

func sameRecipient(a, b chosenMail) bool {
	switch {
	case a.toStableID != "" && b.toStableID != "":
		return a.toStableID == b.toStableID
	case a.toDID != "" && b.toDID != "":
		return a.toDID == b.toDID
	}
	return a.to != "" && a.to == b.to
}

// isMessageIDTaken reports whether err is the service's refusal of a message
// ID that is taken by a different artifact (message_replay.py), and not
// another refusal with the same status: conversation_exists, or a chat's
// stored participants. For a federated send the recipient's service refuses,
// and the sender's service relays that refusal as its own fixed words around
// the federation reason (federation/mail.py FederatedMailDeliveryError).
func isMessageIDTaken(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		return false
	}
	_, text := responseDetail(apiErr.Body)
	text = strings.TrimSpace(text)
	return strings.HasPrefix(text, "message_id already exists for a different signed message") ||
		(strings.HasPrefix(text, "Federated mail delivery to ") && strings.HasSuffix(text, " failed: federation_message_replay_conflict"))
}

// sendOutcomeUnknown reports whether a send that failed with err may have
// been stored: no answer came (a transport failure, a timeout), or the
// service or a proxy before it failed (5xx). A refusal of the service, a
// registry's answer and a member standing that could not be read before the
// send all say that nothing was sent.
func sendOutcomeUnknown(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode >= http.StatusInternalServerError && !RecipientRegistryUnavailable(err)
	}
	var registryErr *RegistryError
	var standing *MemberStandingError
	var resolution *RecipientResolutionError
	if errors.As(err, &registryErr) || errors.As(err, &standing) || errors.As(err, &resolution) {
		return false
	}
	return true
}

// settleChosenMail tells what a send of ours under its chosen ID came to,
// from the error the send failed with. A refusal that is not about the ID is
// returned as it is.
func (c *Client) settleChosenMail(ctx context.Context, ours chosenMail, sendErr error) (*SendMessageResponse, error) {
	known := ours.conversationID
	if ours.newThread {
		known = ""
	}
	unknown := func(err error) error {
		return &SendOutcomeUnknownError{MessageID: ours.messageID, ConversationID: known, Err: err}
	}
	var refusedLater *SendOutcomeUnknownError
	if errors.As(sendErr, &refusedLater) {
		sendErr = refusedLater.Err
	} else if !isMessageIDTaken(sendErr) {
		if sendOutcomeUnknown(sendErr) {
			return nil, unknown(fmt.Errorf("the service did not answer the send: %w", sendErr))
		}
		// A refusal says nothing about an earlier send under the ID: the
		// service checks admission before the ID, so a retry is refused
		// when the recipient no longer admits the sender, also when the
		// first send was stored. One read by the ID settles it when it
		// shows this mail; any other outcome keeps the refusal as it is.
		if isDefinitiveRefusal(sendErr) {
			if stored, err := c.readChosenMail(ctx, ours.messageID); err == nil && ours.differs(stored) == "" {
				return sentBefore(ours.messageID, stored), nil
			}
		}
		return nil, sendErr
	}
	// A 404 does not show that the send failed: the read answers 404 for a
	// message outside the caller's readable scope too.
	stored, err := c.readChosenMail(ctx, ours.messageID)
	if err != nil {
		if refusedLater == nil {
			sendErr = errors.New("the service refused the ID as taken")
		}
		return nil, unknown(fmt.Errorf("%w, and %w", sendErr, err))
	}
	if what := ours.differs(stored); what != "" {
		return nil, &MessageIDConflictError{MessageID: ours.messageID, ConversationID: stored.conversationID, Differs: what}
	}
	return sentBefore(ours.messageID, stored), nil
}

// readChosenMail reads the message id by its ID, and checks that the
// stored row is that message, as its sender signed it.
func (c *Client) readChosenMail(ctx context.Context, id string) (chosenMail, error) {
	var row InboxMessage
	if err := c.Get(ctx, "/v1/messages/"+urlPathEscape(id), &row); err != nil {
		return chosenMail{}, fmt.Errorf("the read of the message by its ID failed: %w", err)
	}
	if row.MessageID != id {
		return chosenMail{}, errors.New("the read of the message by its ID gave another message")
	}
	stored, ok := storedChosenMail(row)
	if !ok {
		return chosenMail{}, errors.New("the stored message's signature cannot be checked")
	}
	// The sender's envelope wraps its key for the sender too: this client
	// reads what it stored, and a retry is compared with it (aweb-aegn.18).
	if stored.encrypted {
		plain, err := c.DecryptE2EEEnvelopeWithContext(ctx, row.Encrypted)
		switch {
		case err != nil:
			stored.unopened = err.Error()
		case plain.MessageID != id || plain.ConversationID != stored.conversationID:
			stored.unopened = "its content names another message"
		default:
			stored.subject, stored.body, stored.opened = plain.Subject, plain.Body, true
		}
	}
	return stored, nil
}

// sentBefore is the answer for the message id that the read showed stored:
// sent before, and with its body not compared when the stored message is
// encrypted and this client could not open it. It has no status: the service
// gave none for this send.
func sentBefore(id string, stored chosenMail) *SendMessageResponse {
	result := SendResultSentBefore
	if stored.encrypted && !stored.opened {
		result = SendResultSentBeforeBodyNotCompared
	}
	return &SendMessageResponse{
		MessageID:         id,
		ConversationID:    stored.conversationID,
		DeliveredAt:       stored.createdAt,
		RecipientDID:      stored.recipientDID,
		RecipientStableID: stored.recipientStable,
		Result:            result,
		BodyNotCompared:   stored.unopened,
	}
}

// isDefinitiveRefusal reports whether err is the service's refusal of the
// send: a 4xx answer, but not a timeout (408) or a rate limit (429), which
// say "later", not "no". The refusal of a recipient whom the registry could
// not name counts too: it says that this send was not made.
func isDefinitiveRefusal(err error) bool {
	if RecipientRegistryUnavailable(err) {
		return true
	}
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500 &&
		apiErr.StatusCode != http.StatusRequestTimeout && apiErr.StatusCode != http.StatusTooManyRequests
}
