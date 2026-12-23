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
}

// The widest page of a conversation's latest rows that every released server
// returns: chat history has accepted limit up to 2000 since server-v1.0.0,
// and the mail conversation route up to 500 since it shipped.
const (
	chatEncryptionPage = 2000
	mailEncryptionPage = 500
)

// storedEncryptionRow is the part of a stored chat or mail row that shows
// whether it is end-to-end encrypted.
type storedEncryptionRow struct {
	ContentMode    string               `json:"content_mode"`
	MessageVersion int                  `json:"message_version"`
	Encrypted      *E2EEMessageEnvelope `json:"encrypted_envelope"`
}

// storedEncryptionPage is a history answer. Messages is nil when the answer
// carries no message list, which both routes always return on success.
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

// ChatSessionEncryption reads a chat session's latest stored rows to learn
// whether it is end-to-end encrypted, decrypting nothing, so it needs no
// key. A continuation inherits the answer.
func (c *Client) ChatSessionEncryption(ctx context.Context, sessionID string) (ConversationEncryptionReading, error) {
	path := "/v1/chat/sessions/" + urlPathEscape(strings.TrimSpace(sessionID)) + "/messages?limit=" + itoa(chatEncryptionPage)
	return c.readConversationEncryption(ctx, path, chatEncryptionPage, false)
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
	reading, told, err := c.MailConversationEncryptionInOneRead(ctx, conversationID)
	if err != nil || told {
		return reading, err
	}
	return c.readConversationEncryption(ctx, mailEncryptionPath(conversationID)+itoa(mailEncryptionPage), mailEncryptionPage, true)
}

// MailConversationEncryptionInOneRead is MailConversationEncryption with its
// first read alone. told is false when that read says nothing: a server that
// predates the `encrypted` field gave one plaintext row of a longer
// conversation, and only its latest rows may say more. It is for a sender
// that cannot encrypt, who asks before each mail only whether to refuse it.
func (c *Client) MailConversationEncryptionInOneRead(ctx context.Context, conversationID string) (reading ConversationEncryptionReading, told bool, err error) {
	reading, widerPage, err := c.readStoredEncryption(ctx, mailEncryptionPath(conversationID)+"1", 1, true)
	return reading, !widerPage, err
}

func mailEncryptionPath(conversationID string) string {
	return "/v1/messages/conversations/" + urlPathEscape(strings.TrimSpace(conversationID)) + "?order=desc&limit="
}

func (c *Client) readConversationEncryption(ctx context.Context, path string, page int, routeMissingIsPlaintext bool) (ConversationEncryptionReading, error) {
	reading, _, err := c.readStoredEncryption(ctx, path, page, routeMissingIsPlaintext)
	return reading, err
}

// readStoredEncryption reads one history page. widerPage says the answer
// was a full page without the `encrypted` field and without an encrypted
// row, so a wider page may say more; a failed read never asks again.
func (c *Client) readStoredEncryption(ctx context.Context, path string, page int, routeMissingIsPlaintext bool) (ConversationEncryptionReading, bool, error) {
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
			case routeMissingIsPlaintext && apiErr.StatusCode == http.StatusNotFound && strings.TrimSpace(apiErr.Body) == `{"detail":"Not Found"}`:
				return ConversationEncryptionReading{State: ConversationPlaintext}, false, nil
			case apiErr.StatusCode == http.StatusForbidden:
				return ConversationEncryptionReading{State: ConversationEncryptionUnknown, Reason: "the server does not let this identity read the conversation (HTTP 403)"}, false, nil
			case apiErr.StatusCode == http.StatusNotFound:
				return ConversationEncryptionReading{State: ConversationEncryptionUnknown, Reason: "the server does not show this identity the conversation (HTTP 404)"}, false, nil
			}
		}
		return ConversationEncryptionReading{State: ConversationEncryptionUnknown, Reason: "reading the conversation failed (" + err.Error() + ")"}, false, nil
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

// ContinuationEncryption is the one continuation rule for chat and mail.
// --e2ee encrypts and --plaintext sends plaintext, announcing a plaintext
// send into an encrypted conversation. Otherwise an encrypted conversation
// is continued encrypted, and plaintext is sent, as released aw sends it,
// with a notice, when the conversation's encryption is unknown or the sender
// cannot encrypt. cannotEncrypt is why the sender cannot encrypt, empty when
// it can (Client.E2EESendUnavailable). Encryption is never forced on a
// sender that did not ask for it.
func ContinuationEncryption(conversation ConversationEncryptionReading, choice E2EEChoice, cannotEncrypt string) ContinuationDecision {
	switch choice {
	case E2EERequired:
		return ContinuationDecision{Encrypt: true}
	case E2EEPlaintext:
		if conversation.State == ConversationEncrypted {
			return ContinuationDecision{Notice: PlaintextIntoEncryptedNotice}
		}
		return ContinuationDecision{}
	}
	switch conversation.State {
	case ConversationEncrypted:
		if cannotEncrypt != "" {
			return ContinuationDecision{Notice: "this conversation is end-to-end encrypted, but " + cannotEncrypt + "; " + plaintextFallbackNotice + " (pass --e2ee to require encryption)"}
		}
		return ContinuationDecision{Encrypt: true, Inherited: true}
	case ConversationPlaintext:
		return ContinuationDecision{}
	}
	return ContinuationDecision{Notice: "cannot tell whether this conversation is end-to-end encrypted: " + conversation.Reason + "; " + plaintextFallbackNotice + " (pass --e2ee to encrypt)"}
}

const plaintextFallbackNotice = "sending server-readable plaintext"
