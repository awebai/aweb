package awid

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// PlaintextIntoEncryptedNotice is what aw says when --plaintext sends into a
// conversation that carries end-to-end encrypted messages.
const PlaintextIntoEncryptedNotice = "sending server-readable plaintext into an end-to-end encrypted conversation (--plaintext)"

// ConversationEncryption is what a conversation's stored rows show about its
// end-to-end encryption.
type ConversationEncryption string

const (
	// ConversationEncrypted: a stored row is end-to-end encrypted.
	ConversationEncrypted ConversationEncryption = "encrypted"
	// ConversationPlaintext: every stored row was read and none is encrypted.
	ConversationPlaintext ConversationEncryption = "plaintext"
	// ConversationEncryptionUnknown: the rows that would show it cannot be
	// read, or the widest page the server returns is full without an
	// encrypted row, so an older one may be.
	ConversationEncryptionUnknown ConversationEncryption = "unknown"
)

// ConversationEncryptionReading is a conversation's encryption and, when it
// is unknown, why.
type ConversationEncryptionReading struct {
	State  ConversationEncryption
	Reason string
	// Unanswered is why nobody answered the read, nil when somebody did.
	Unanswered error
}

// The widest page of a mail conversation's latest rows that every released
// server returns.
const mailEncryptionPage = 500

// routeMissingBody is FastAPI's answer for a route that it does not have
// (capital F); a hidden or absent conversation is answered in other words.
const routeMissingBody = `{"detail":"Not Found"}`

// storedEncryptionRow is the part of a stored mail row that shows
// whether it is end-to-end encrypted.
type storedEncryptionRow struct {
	ContentMode    string               `json:"content_mode"`
	MessageVersion int                  `json:"message_version"`
	Encrypted      *E2EEMessageEnvelope `json:"encrypted_envelope"`
}

// storedEncryptionPage is a history answer. Messages is nil when the answer
// carries no message list, which the route always returns on success.
// Encrypted is the mail conversation route's answer for the whole
// conversation, nil from a server that predates it.
type storedEncryptionPage struct {
	Messages  *[]storedEncryptionRow `json:"messages"`
	HasMore   bool                   `json:"has_more"`
	Encrypted *bool                  `json:"encrypted"`
}

// StoredRowEncrypted reports whether a stored chat or mail row is end-to-end
// encrypted, from the row as the server returns it.
func StoredRowEncrypted(contentMode string, messageVersion int, envelope *E2EEMessageEnvelope) bool {
	return contentMode == ContentModeEncryptedV2 || messageVersion == E2EEMessageVersion || envelope != nil
}

// ChatSessionEncryption reads whether a chat session is end-to-end encrypted,
// from the service's own answer for the whole session. A continuation inherits
// it. The send itself needs the same read, so one that fails is an error.
func (c *Client) ChatSessionEncryption(ctx context.Context, sessionID string) (ConversationEncryption, error) {
	session, err := c.chatSessionMembers(ctx, sessionID)
	if err != nil {
		return ConversationEncryptionUnknown, err
	}
	if *session.Encrypted {
		return ConversationEncrypted, nil
	}
	return ConversationPlaintext, nil
}

// MailConversationEncryption reads whether a mail conversation is end-to-end
// encrypted. It asks for one row: the server's `encrypted` field answers for
// every mail of the conversation, however long it is. Only a server that
// predates the field is asked again for its latest stored rows (order=desc;
// a server that predates the order parameter ignores it and answers its
// oldest page, which is encrypted if it holds an encrypted row and
// otherwise, when full, unknown). A server that answers the route itself
// as not found predates the conversation route (server-v1.19.0) and so
// end-to-end encryption (server-v1.26.0): its conversations are plaintext.
func (c *Client) MailConversationEncryption(ctx context.Context, conversationID string) (ConversationEncryptionReading, error) {
	path := "/v1/messages/conversations/" + urlPathEscape(strings.TrimSpace(conversationID)) + "?order=desc&limit="
	reading, widerPage, err := c.readStoredEncryption(ctx, path+"1", 1)
	if err != nil || !widerPage {
		return reading, err
	}
	reading, _, err = c.readStoredEncryption(ctx, path+itoa(mailEncryptionPage), mailEncryptionPage)
	return reading, err
}

// readStoredEncryption reads one history page. widerPage says the answer
// was a full page without the `encrypted` field and without an encrypted
// row, so a wider page may say more; a failed read never asks again.
func (c *Client) readStoredEncryption(ctx context.Context, path string, page int) (ConversationEncryptionReading, bool, error) {
	var out storedEncryptionPage
	if err := c.Get(ctx, path, &out); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ConversationEncryptionReading{}, false, ctxErr
		}
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			switch {
			// FastAPI's {"detail":"Not Found"} (capital F) comes only from a
			// missing route: the conversation route answers a hidden or absent
			// conversation with RESOURCE_NOT_FOUND_DETAIL "Not found", and no
			// server from server-v1.19.0 to now raises a bare 404 there
			// (checked by Antares, ddb76502).
			case apiErr.StatusCode == http.StatusNotFound && strings.TrimSpace(apiErr.Body) == routeMissingBody:
				return ConversationEncryptionReading{State: ConversationPlaintext}, false, nil
			case apiErr.StatusCode == http.StatusForbidden:
				return ConversationEncryptionReading{State: ConversationEncryptionUnknown, Reason: "the server does not let this identity read the conversation (HTTP 403)"}, false, nil
			case apiErr.StatusCode == http.StatusNotFound:
				return ConversationEncryptionReading{State: ConversationEncryptionUnknown, Reason: "the server does not show this identity the conversation (HTTP 404)"}, false, nil
			}
		}
		reading := ConversationEncryptionReading{State: ConversationEncryptionUnknown, Reason: "reading the conversation failed (" + err.Error() + ")"}
		if RegistryUnavailable(err) {
			reading.Unanswered = &UnansweredReadError{Err: err}
		}
		return reading, false, nil
	}
	if out.Encrypted != nil {
		if *out.Encrypted {
			return ConversationEncryptionReading{State: ConversationEncrypted}, false, nil
		}
		return ConversationEncryptionReading{State: ConversationPlaintext}, false, nil
	}
	if out.Messages == nil {
		return ConversationEncryptionReading{State: ConversationEncryptionUnknown, Reason: "the server's answer carries no message list"}, false, nil
	}
	rows := *out.Messages
	for _, row := range rows {
		if StoredRowEncrypted(row.ContentMode, row.MessageVersion, row.Encrypted) {
			return ConversationEncryptionReading{State: ConversationEncrypted}, false, nil
		}
	}
	if out.HasMore || len(rows) >= page {
		return ConversationEncryptionReading{State: ConversationEncryptionUnknown, Reason: "the " + itoa(len(rows)) + " messages the server returns are plaintext and the rest cannot be read"}, true, nil
	}
	return ConversationEncryptionReading{State: ConversationPlaintext}, false, nil
}

// E2EEChoice is how a continuation chooses end-to-end encryption.
type E2EEChoice int

const (
	// E2EEInherit continues an encrypted conversation encrypted when the
	// sender can encrypt, and otherwise sends plaintext with a notice.
	E2EEInherit E2EEChoice = iota
	// E2EERequired encrypts, failing closed when keys are missing (--e2ee).
	E2EERequired
	// E2EEPlaintext sends server-readable plaintext (--plaintext).
	E2EEPlaintext
)

// ContinuationDecision is how a message into an existing conversation is
// sent. Inherited says the encryption came from the conversation; Notice, if
// set, is the line to show the sender.
type ContinuationDecision struct {
	Encrypt   bool
	Inherited bool
	Notice    string
}

// EncryptedNeedsKeyError refuses a message that its sender cannot encrypt, in a
// conversation that is end-to-end encrypted.
type EncryptedNeedsKeyError struct {
	// Reason is why the sender cannot encrypt.
	Reason string
}

func (e *EncryptedNeedsKeyError) Error() string {
	return "this conversation is end-to-end encrypted, and " + e.Reason + ", so this message cannot be encrypted; nothing was sent. --plaintext sends server-readable text into it on purpose"
}

// ContinuationEncryption is the one continuation rule for chat and mail.
// --e2ee encrypts and --plaintext sends plaintext, announcing a plaintext
// send into an encrypted conversation. Otherwise an encrypted conversation
// is continued encrypted, and a sender that cannot encrypt is refused
// (EncryptedNeedsKeyError): a message never falls back to plaintext there.
// Only when the conversation's encryption cannot be told is plaintext sent
// with a notice. cannotEncrypt is why the sender cannot encrypt, empty when it
// can (Client.E2EESendUnavailable).
func ContinuationEncryption(conversation ConversationEncryptionReading, choice E2EEChoice, cannotEncrypt string) (ContinuationDecision, error) {
	switch choice {
	case E2EERequired:
		return ContinuationDecision{Encrypt: true}, nil
	case E2EEPlaintext:
		if conversation.State == ConversationEncrypted {
			return ContinuationDecision{Notice: PlaintextIntoEncryptedNotice}, nil
		}
		return ContinuationDecision{}, nil
	}
	switch conversation.State {
	case ConversationEncrypted:
		if cannotEncrypt != "" {
			return ContinuationDecision{}, &EncryptedNeedsKeyError{Reason: cannotEncrypt}
		}
		return ContinuationDecision{Encrypt: true, Inherited: true}, nil
	case ConversationPlaintext:
		return ContinuationDecision{}, nil
	}
	return ContinuationDecision{Notice: "cannot tell whether this conversation is end-to-end encrypted: " + conversation.Reason + "; " + plaintextFallbackNotice + " (pass --e2ee to encrypt)"}, nil
}

const plaintextFallbackNotice = "sending server-readable plaintext"
