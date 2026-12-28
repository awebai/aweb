package awid

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type MessagePriority string

const (
	PriorityLow    MessagePriority = "low"
	PriorityNormal MessagePriority = "normal"
	PriorityHigh   MessagePriority = "high"
	PriorityUrgent MessagePriority = "urgent"

	ContentModeLegacyPlaintextV1 = "legacy_plaintext_v1"
	ContentModeEncryptedV2       = "encrypted_v2"
)

type SendMessageRequest struct {
	ToAgentID        string               `json:"to_agent_id,omitempty"`
	ToAlias          string               `json:"to_alias,omitempty"`
	ToDID            string               `json:"to_did,omitempty"`
	ToStableID       string               `json:"to_stable_id,omitempty"`
	ToAddress        string               `json:"to_address,omitempty"`
	ConversationID   string               `json:"conversation_id,omitempty"`
	Subject          string               `json:"subject,omitempty"`
	Body             string               `json:"body"`
	ContentMode      string               `json:"content_mode,omitempty"`
	MessageVersion   int                  `json:"message_version,omitempty"`
	Encrypted        *E2EEMessageEnvelope `json:"encrypted_envelope,omitempty"`
	Priority         MessagePriority      `json:"priority,omitempty"`
	MessageID        string               `json:"message_id,omitempty"`
	Timestamp        string               `json:"timestamp,omitempty"`
	FromDID          string               `json:"from_did,omitempty"`
	Signature        string               `json:"signature,omitempty"`
	SignedPayload    string               `json:"signed_payload,omitempty"`
	ReplyToMessageID string               `json:"-"`
	EncryptE2EE      bool                 `json:"-"`
	// E2EEInherited marks EncryptE2EE as inherited from the thread rather
	// than requested, and E2EEAsked as asked for with `--encrypt`. Neither is
	// a request for end to end (docs/e2e-messaging-contract.md, "Mail with a
	// person"): a person's key that a service holds is encrypted to, and
	// named to the sender first (Client.SetHeldPersonNotice); a recipient
	// with no key, or with a held key and not known to be a person, is
	// refused. Nothing falls back to plaintext.
	E2EEInherited bool              `json:"-"`
	E2EEAsked     bool              `json:"-"`
	E2EERecipient *E2EERecipientKey `json:"-"`
	// ConfirmedRecipient is what the sender's team roster names for ToAlias;
	// it is signed, never sent as a selector.
	ConfirmedRecipient *ConfirmedRecipient `json:"-"`
	// ThreadAct is what the mail does in its thread; only a plain mail that
	// this client signs carries one.
	ThreadAct *ThreadAct `json:"-"`
	// ThreadLine is a fact of the thread that the mail states, under the same
	// rule, with its body saying it (ThreadLine.BodyLine). Nil: the line that
	// the body says (ThreadLineOfBody), when the mail is plain, this identity
	// signs it, and it has no act. An encrypted mail carries none: its line
	// would be a fact the service could read.
	ThreadLine *ThreadLine `json:"-"`

	NewConversation bool `json:"new_conversation,omitempty"`

	// SettleByMessageID says that the caller chose MessageID so that a retry
	// under it never makes a second message (docs/mail-and-chat.md, "A send
	// that never makes a second message"). The answer's Result says what is
	// true: this send made the message, or the service refused the ID as
	// taken and the read of the message by its ID shows the same message. Another
	// message under the ID is a *MessageIDConflictError; a send whose outcome
	// cannot be told is a *SendOutcomeUnknownError. An encrypted mail may
	// choose its ID only with it.
	SettleByMessageID bool `json:"-"`

	// conversationAddressed says that this request's conversation was already
	// asked for its recipient (AddressMailConversation, or
	// AddressMailConversationFrom on its row).
	conversationAddressed bool
	// conversationParticipants are the IDs of its other participants, when known.
	conversationParticipants []string
}

// ConfirmedRecipient is the identity the sender's team roster names for the
// one alias a message is sent to. The message signs it as its recipient
// binding and still routes by the alias: the server refuses a signed binding
// that names another member (docs/aweb-sot.md:1036-1047).
type ConfirmedRecipient struct {
	// DID is the member's current did:key.
	DID string
	// StableID is the member's did:aw, when it has one.
	StableID string
}

type SendMessageResponse struct {
	RecipientDID      string `json:"recipient_did,omitempty"`
	RecipientStableID string `json:"recipient_stable_id,omitempty"`
	MessageID         string `json:"message_id"`
	ConversationID    string `json:"conversation_id,omitempty"`
	// Status and DeliveredAt are the service's answer to this send. A send
	// that was made before (Result) has the stored message's time as
	// DeliveredAt, and no status.
	Status      string `json:"status,omitempty"`
	DeliveredAt string `json:"delivered_at,omitempty"`
	// Result is set for a send with SettleByMessageID: SendResultSent,
	// SendResultSentBefore or SendResultSentBeforeBodyNotCompared.
	Result string `json:"result,omitempty"`
	// BodyNotCompared says why, for SendResultSentBeforeBodyNotCompared: why
	// this client could not open its own copy of the stored mail.
	BodyNotCompared string `json:"-"`
}

func (c *Client) SendMessage(ctx context.Context, req *SendMessageRequest) (*SendMessageResponse, error) {
	return c.sendMessage(ctx, req, false)
}

func (c *Client) SendMessageByIdentity(ctx context.Context, req *SendMessageRequest) (*SendMessageResponse, error) {
	return c.sendMessage(ctx, req, true)
}

func (r *SendMessageRequest) namesRecipient() bool {
	return strings.TrimSpace(r.ToAlias) != "" ||
		strings.TrimSpace(r.ToAgentID) != "" ||
		strings.TrimSpace(r.ToDID) != "" ||
		strings.TrimSpace(r.ToStableID) != "" ||
		strings.TrimSpace(r.ToAddress) != ""
}

// AddressMailConversation gives a request that continues a conversation and
// names no recipient the recipient that its conversation has, read from the
// service. Sending the request does this first, once. A caller that has
// another read to make before the send calls it beside that read; the send
// then reads nothing again. req.EncryptE2EE must already be what the send
// will use: it chooses how the recipient is named.
func (c *Client) AddressMailConversation(ctx context.Context, req *SendMessageRequest) error {
	if req == nil || req.conversationAddressed || req.namesRecipient() || strings.TrimSpace(req.ConversationID) == "" {
		return nil
	}
	target, err := c.targetForMailConversation(ctx, strings.TrimSpace(req.ConversationID), req.EncryptE2EE)
	if err != nil {
		if RegistryUnavailable(err) {
			return NotSent("Who takes part in this thread could not be checked now.", &UnansweredReadError{Err: err})
		}
		return err
	}
	req.addressTo(target)
	return nil
}

// AddressMailConversationFrom is AddressMailConversation for a caller that
// already holds the conversation's row of its list of conversations
// (ListConversationsWithParams): it reads nothing. It reports whether item
// names the recipient. When it does not, the request is left as it was, and
// AddressMailConversation, or the send, reads for the recipient as before.
func (c *Client) AddressMailConversationFrom(req *SendMessageRequest, item ConversationItem) (bool, error) {
	if req == nil || req.conversationAddressed || req.namesRecipient() {
		return true, nil
	}
	conversationID := strings.TrimSpace(req.ConversationID)
	if conversationID == "" || strings.TrimSpace(item.ConversationID) != conversationID {
		return false, nil
	}
	target := c.mailConversationItemTarget(item, req.EncryptE2EE)
	if target.err != nil {
		return false, target.err
	}
	if target.value == "" && target.recipient == nil {
		return false, nil
	}
	// As targetForMailConversation: an encrypted send does not go by a bare
	// key that the row names.
	if req.EncryptE2EE && target.kind == "did" && strings.HasPrefix(strings.TrimSpace(target.value), "did:key:") {
		return false, nil
	}
	req.addressTo(target)
	return true, nil
}

// addressTo names target as the recipient of r's conversation.
func (r *SendMessageRequest) addressTo(target mailConversationTarget) {
	switch target.kind {
	case "address":
		r.ToAddress = target.value
	case "did":
		if strings.HasPrefix(target.value, "did:aw:") {
			r.ToStableID = target.value
		} else {
			r.ToDID = target.value
		}
	case "alias":
		r.ToAlias = target.value
	case "learned_e2ee":
		r.E2EERecipient = target.recipient
	}
	r.conversationAddressed, r.conversationParticipants = true, target.participants
}

func (c *Client) sendMessage(ctx context.Context, req *SendMessageRequest, identityTarget bool) (*SendMessageResponse, error) {
	if req == nil {
		return nil, errors.New("aweb: request is required")
	}
	payload := *req
	if err := c.AddressMailConversation(ctx, &payload); err != nil {
		return nil, err
	}
	hasRecipient := payload.namesRecipient()
	initialConversationID := strings.TrimSpace(payload.ConversationID)
	if c.canAttachPlainMessageSignature() && initialConversationID == "" && hasRecipient {
		conversationID, err := GenerateUUID4()
		if err != nil {
			return nil, err
		}
		payload.ConversationID = conversationID
	}

	to := payload.ToAlias
	if to == "" {
		to = payload.ToAgentID
	}
	toStableID := strings.TrimSpace(payload.ToStableID)
	toDID := strings.TrimSpace(payload.ToDID)
	if toStableID != "" {
		to = toStableID
	} else if toDID != "" {
		to = toDID
	}
	if strings.TrimSpace(payload.ToAddress) != "" {
		to = strings.TrimSpace(payload.ToAddress)
	}
	signedToDID, signedToStableID := toDID, toStableID
	confirmedAlias := payload.ConfirmedRecipient != nil && strings.TrimSpace(payload.ToAlias) != "" &&
		toDID == "" && toStableID == "" && strings.TrimSpace(payload.ToAddress) == ""
	if confirmedAlias {
		signedToDID = strings.TrimSpace(payload.ConfirmedRecipient.DID)
		signedToStableID = strings.TrimSpace(payload.ConfirmedRecipient.StableID)
	}
	if payload.ThreadAct != nil && (!payload.ThreadAct.Valid() || payload.EncryptE2EE || !c.canSignMessages() && c.threadActSigner() == nil) {
		return nil, errors.New("aweb: a thread act is sent only in a plain mail this identity signs; nothing was sent")
	}
	signsLine := payload.ThreadAct == nil && !payload.EncryptE2EE && c.canSignMessages()
	if payload.ThreadLine != nil && (!signsLine || !payload.ThreadLine.Valid() || !payload.ThreadLine.AgreesWithBody(payload.Body)) {
		return nil, errors.New("aweb: a thread line is sent only in a plain mail this identity signs, with no thread act, and with the body saying it; nothing was sent")
	}
	if payload.ThreadLine == nil && signsLine {
		if line, ok := ThreadLineOfBody(payload.Body); ok {
			payload.ThreadLine = &line
		}
	}
	// A chosen message ID is for a mail that replaces its live drafts: a
	// plain mail that this identity signs. Anything else would send the mail
	// under another ID, and the drafts would stay.
	chosenMessageID := strings.TrimSpace(req.MessageID)
	if chosenMessageID != "" {
		if !IsUUID(chosenMessageID) {
			return nil, errors.New("aweb: the chosen message ID is not a UUID; nothing was sent")
		}
		// An encrypted mail chooses its ID only to settle a retry by it
		// (SettleByMessageID): live drafts are plaintext.
		if (payload.EncryptE2EE && !req.SettleByMessageID) || (!payload.EncryptE2EE && !c.canAttachPlainMessageSignature()) {
			return nil, errors.New("aweb: a message ID is chosen only for a plain mail this identity signs; nothing was sent")
		}
	}
	newThread := payload.NewConversation || initialConversationID == ""
	if payload.EncryptE2EE {
		if err := c.prepareE2EEMail(ctx, &payload, identityTarget, initialConversationID, hasRecipient); err != nil {
			return nil, err
		}
		var out SendMessageResponse
		if err := c.Post(ctx, "/v1/messages", &payload, &out); err != nil {
			if req.SettleByMessageID || errors.As(err, new(*SendOutcomeUnknownError)) {
				ours := encryptedChosenMail(payload.Encrypted, req.Subject, req.Body, newThread)
				return c.settleChosenMail(ctx, ours, serverCustodialRefusal(err, payload.Encrypted))
			}
			return nil, serverCustodialRefusal(err, payload.Encrypted)
		}
		if req.SettleByMessageID {
			out.Result = SendResultSent
		}
		return &out, nil
	}
	from := c.address
	if c.canAttachPlainMessageSignature() {
		from = c.signedPayloadFrom(identityTarget, payload.ToAlias != "" && !strings.Contains(payload.ToAlias, "/"))
		// A mail to another organisation signs the name the service gives
		// this sender there; a mail inside the organisation is unchanged.
		if teamAddress := c.teamAddressOutsideNamespace(payload.ToAddress); teamAddress != "" {
			from = teamAddress
		}
	}
	env := &MessageEnvelope{
		From:                          from,
		To:                            to,
		ToDID:                         signedToDID,
		ToStableID:                    signedToStableID,
		Type:                          "mail",
		Priority:                      signedMailPriority(payload.Priority),
		Subject:                       payload.Subject,
		Body:                          payload.Body,
		ConversationID:                strings.TrimSpace(payload.ConversationID),
		ThreadAct:                     payload.ThreadAct,
		ThreadLine:                    payload.ThreadLine,
		ChosenMessageID:               chosenMessageID,
		RequireRecipientBinding:       strings.TrimSpace(payload.ToAddress) != "" && c.requireRecipientBinding,
		AllowStoredRouteGlobalBinding: initialConversationID != "" && !payload.NewConversation,
	}
	sf, err := c.signEnvelope(ctx, env)
	if err != nil {
		return nil, err
	}
	if c.canAttachPlainMessageSignature() {
		payload.FromDID = sf.FromDID
		if !confirmedAlias {
			payload.ToDID = sf.ToDID
			payload.ToStableID = sf.ToStableID
		}
		payload.Signature = sf.Signature
		payload.MessageID = sf.MessageID
		payload.Timestamp = sf.Timestamp
		payload.SignedPayload = sf.SignedPayload
	}

	var out SendMessageResponse
	if err := c.Post(ctx, "/v1/messages", &payload, &out); err != nil {
		if req.SettleByMessageID || errors.As(err, new(*SendOutcomeUnknownError)) {
			ours, ok := plainChosenMail(sf.SignedPayload, newThread)
			if !ok {
				// A chosen ID with no payload that this client signed:
				// canAttachPlainMessageSignature refused that above.
				return nil, err
			}
			return c.settleChosenMail(ctx, ours, err)
		}
		return nil, err
	}
	// These are the exact recipient claims signed by this send, not a later
	// address lookup. Bridges bind subsequent replies to this identity.
	out.RecipientDID, out.RecipientStableID = sf.ToDID, sf.ToStableID
	if req.SettleByMessageID {
		out.Result = SendResultSent
	}
	return &out, nil
}

// VerifyInboxResponse verifies rows with the same rules as the ordinary mail
// reader, including local or configured custody decryption.
func (c *Client) VerifyInboxResponse(ctx context.Context, out *InboxResponse) (*InboxResponse, error) {
	return c.normalizeInboxResponse(ctx, out)
}

// VerifyManagedMailConversation verifies mail returned by the authenticated
// managed bridge for conversationID. Only this reader accepts a provider-opened
// encrypted mail projection. The client must know its gateway stable identity.
func (c *Client) VerifyManagedMailConversation(ctx context.Context, out *InboxResponse, conversationID string) (*InboxResponse, error) {
	if strings.TrimSpace(conversationID) == "" {
		return nil, errors.New("aweb: managed mail verification requires the requested conversation ID")
	}
	return c.normalizeMailRows(ctx, out, conversationID, true, true)
}

func (c *Client) prepareE2EEMail(ctx context.Context, payload *SendMessageRequest, identityTarget bool, initialConversationID string, hasRecipient bool) error {
	if c == nil || payload == nil {
		return errors.New("aweb: request is required")
	}
	if _, refusal := c.e2eeSenderGap(); refusal != nil {
		return refusal
	}
	custody := c.e2eeCustody()
	recipient, err := c.e2eeMailRecipient(ctx, payload)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	managed := payload.E2EEInherited || payload.E2EEAsked
	if err := refuseCustodialRecipients([]E2EERecipientKey{recipient}, now, managed); err != nil {
		return err
	}
	if managed && c.heldPersonNotice != nil && recipientKeyIsHosted(recipient, now) {
		c.heldPersonNotice(recipientName(recipient))
	}
	messageID := strings.TrimSpace(payload.MessageID)
	if messageID == "" {
		messageID, err = GenerateUUID4()
		if err != nil {
			return err
		}
	}
	conversationID := strings.TrimSpace(payload.ConversationID)
	if conversationID == "" && initialConversationID == "" && hasRecipient {
		conversationID, err = GenerateUUID4()
		if err != nil {
			return err
		}
		payload.ConversationID = conversationID
	}
	if conversationID == "" {
		return errors.New("E2E mail requires a conversation_id or explicit recipient")
	}
	fromAddress := c.e2eeAddress()
	if custody != nil {
		audience, err := c.custodyAudience(ctx)
		if err != nil {
			return err
		}
		req := &E2EEEnvelopeCreateRequest{
			Version:             1,
			Operation:           "create_e2ee_envelope",
			GrantID:             strings.TrimSpace(c.grantID),
			SessionDIDKey:       strings.TrimSpace(c.did),
			TeamID:              firstNonEmptyString(c.custodySubject.TeamID, c.teamID),
			SubjectDIDAW:        firstNonEmptyString(c.custodySubject.DIDAW, c.stableID),
			SubjectDIDKey:       strings.TrimSpace(c.custodySubject.DIDKey),
			Audience:            audience,
			Kind:                "mail",
			Subject:             payload.Subject,
			Body:                payload.Body,
			MessageID:           messageID,
			ConversationID:      conversationID,
			ReplyToMessageID:    payload.ReplyToMessageID,
			Recipients:          []E2EERecipientKey{recipient},
			DeliveryOrigin:      recipient.DeliveryOrigin,
			ObservedInboundMode: recipient.InboundMode,
		}
		if err := SignE2EECreateCustodyProof(c.signingKey, req); err != nil {
			return err
		}
		out, err := custody.CreateE2EEEnvelope(ctx, req)
		if err != nil {
			var refusal *CustodyError
			if payload.ReplyToMessageID != "" && recipient.Address == "" && errors.As(err, &refusal) && refusal.Code == CustodyRecipientBindingUnavailable {
				return fmt.Errorf("%w; custody host must be aw >= 1.36.30 for replies to addressless senders", err)
			}
			return err
		}
		if out == nil || out.EncryptedEnvelope == nil {
			return errors.New("custody returned no encrypted envelope")
		}
		envelope := out.EncryptedEnvelope
		payload.MessageID = envelope.MessageID
		payload.Timestamp = envelope.CreatedAt
		payload.FromDID = envelope.From.DID
		payload.ToDID = envelope.Routing.ToDID
		payload.ToStableID = envelope.Routing.ToStableID
		payload.ConversationID = envelope.ConversationID
		payload.ContentMode = ContentModeEncryptedV2
		payload.MessageVersion = E2EEMessageVersion
		payload.Encrypted = envelope
		payload.Subject = ""
		payload.Body = ""
		payload.Signature = ""
		payload.SignedPayload = ""
		return nil
	}
	sender := E2EESenderKey{
		Address:       fromAddress,
		DID:           c.did,
		StableID:      c.stableID,
		TeamID:        c.teamID,
		EncryptionKey: c.e2eeEncryptionKey,
		SigningKey:    c.signingKey,
	}
	if c.interactiveSigner != nil {
		// A person's key signs through their session, which describes the
		// signature to them; the body is not named, only its digest.
		sum := sha256.Sum256([]byte(payload.Body))
		c.interactiveMailContext = fmt.Sprintf("encrypted mail to %q; subject %q; body sha256 %.12x", recipientName(recipient), payload.Subject, sum)
		sender.SigningKey = nil
		sender.Sign = func(signed []byte) (string, []byte, error) {
			return c.interactiveSigner(signed, c.interactiveMailContext+"; sign encrypted message")
		}
	}
	envelope, err := EncryptE2EEMail(E2EEEncryptMailParams{
		Sender:              sender,
		Managed:             managed,
		Recipients:          []E2EERecipientKey{recipient},
		Subject:             payload.Subject,
		Body:                payload.Body,
		MessageID:           messageID,
		ConversationID:      conversationID,
		ReplyToMessageID:    payload.ReplyToMessageID,
		CreatedAt:           now,
		DeliveryOrigin:      recipient.DeliveryOrigin,
		ObservedInboundMode: recipient.InboundMode,
	})
	if err != nil {
		return err
	}
	payload.MessageID = envelope.MessageID
	payload.Timestamp = envelope.CreatedAt
	payload.FromDID = c.did
	payload.ToDID = envelope.Routing.ToDID
	payload.ToStableID = envelope.Routing.ToStableID
	payload.ConversationID = envelope.ConversationID
	payload.ContentMode = ContentModeEncryptedV2
	payload.MessageVersion = E2EEMessageVersion
	payload.Encrypted = envelope
	payload.Subject = ""
	payload.Body = ""
	payload.Signature = ""
	payload.SignedPayload = ""
	return nil
}

// personRecipient is the key that mail to the person stableID is encrypted to
// now, and whether the team says that stableID is a person's. A person has no
// address to find a key by, and may have a later key than the one that their
// mails carry, with another custody: the team's keyed lookup leads to the
// current one. An identity with no stable ID is not a person's, and costs no
// lookup.
func (c *Client) personRecipient(ctx context.Context, stableID string) (E2EERecipientKey, bool, error) {
	stableID = strings.TrimSpace(stableID)
	if c.TeamID() == "" || stableID == "" {
		return E2EERecipientKey{}, false, nil
	}
	member, found, err := c.TeamMemberByDID(ctx, stableID)
	if err != nil || !found || !member.IsPerson() {
		return E2EERecipientKey{}, false, err
	}
	recipient, err := c.e2eeRecipientFromAgent(ctx, member)
	return recipient, true, err
}

// MailReplyRecipient binds an encrypted reply to this source message's sender.
// Conversation participant lists and display aliases are not key authority.
func (c *Client) MailReplyRecipient(ctx context.Context, source InboxMessage) (E2EERecipientKey, error) {
	signed, err := VerifySignedE2EEEnvelope(source.Encrypted)
	if err != nil {
		return E2EERecipientKey{}, fmt.Errorf("cannot reply to unverified encrypted mail: %w", err)
	}
	envelope := signed.Envelope()
	plain, err := c.decryptE2EEEnvelope(ctx, envelope, signed)
	if err != nil {
		return E2EERecipientKey{}, fmt.Errorf("cannot reply to unverified encrypted mail: %w", err)
	}
	if envelope.Kind != "mail" || source.MessageID != plain.MessageID || source.ConversationID != plain.ConversationID {
		return E2EERecipientKey{}, errors.New("cannot reply: source message does not match its verified envelope")
	}
	from := envelope.From
	if strings.TrimSpace(from.Address) == "" {
		// A person's key now may be a later one than their mail carries. The mail
		// says whose it is only when it is confirmed (replyKey).
		if source.VerificationStatus.Trusted() {
			if recipient, person, err := c.personRecipient(ctx, from.StableID); err != nil || person {
				return recipient, err
			}
		}
		recipient, err := replyKey(source.VerificationStatus, source.checked, envelope)
		var unconfirmed *SenderNotConfirmedError
		if errors.As(err, &unconfirmed) {
			return E2EERecipientKey{}, err
		}
		if err != nil {
			return E2EERecipientKey{}, fmt.Errorf("cannot reply: sender's key in the original message is missing, expired or invalid; ask them to send a new message before you reply: %w", err)
		}
		return recipient, nil
	}
	identity, err := c.resolveSealedRecipient(ctx, "mail", strings.TrimSpace(from.Address))
	if err != nil {
		return E2EERecipientKey{}, err
	}
	if (from.StableID != "" && identity.StableID != from.StableID) ||
		(from.StableID == "" && identity.DID != from.DID) {
		return E2EERecipientKey{}, errors.New("cannot reply: resolved address does not match the source sender identity")
	}
	if identity.EncryptionKey == nil {
		return E2EERecipientKey{}, errors.New("recipient has no published E2E encryption key; ask them to publish one (`aweb id encryption-key setup`, or their own client's equivalent) before replying")
	}
	if err := VerifyEncryptionKeyAssertion(identity.EncryptionKey, identity.DID, identity.StableID, time.Now()); err != nil {
		return E2EERecipientKey{}, fmt.Errorf("cannot reply: recipient encryption key is invalid: %w", err)
	}
	return E2EERecipientKey{
		Address: strings.TrimSpace(from.Address), DID: identity.DID, StableID: identity.StableID,
		EncryptionKey: identity.EncryptionKey, DeliveryOrigin: identity.DeliveryOrigin,
	}, nil
}

// e2eeMailRecipient is the recipient of an encrypted mail with their key. In a
// conversation it is a participant that the conversation names by ID.
func (c *Client) e2eeMailRecipient(ctx context.Context, payload *SendMessageRequest) (E2EERecipientKey, error) {
	recipient, err := c.findE2EEMailRecipient(ctx, payload)
	if err == nil && len(payload.conversationParticipants) > 0 && !namesIdentity(payload.conversationParticipants, recipient.DID, recipient.StableID) {
		return E2EERecipientKey{}, fmt.Errorf("%w: %w", &SenderNotConfirmedError{}, errNotTheParticipant)
	}
	return recipient, err
}

func (c *Client) findE2EEMailRecipient(ctx context.Context, payload *SendMessageRequest) (E2EERecipientKey, error) {
	if payload.E2EERecipient != nil {
		return *payload.E2EERecipient, nil
	}
	if strings.TrimSpace(payload.ToAlias) != "" || strings.TrimSpace(payload.ToAgentID) != "" {
		agent, err := c.e2eeRecipientAgent(ctx, strings.TrimSpace(payload.ToAgentID), strings.TrimSpace(payload.ToAlias))
		if err != nil {
			return E2EERecipientKey{}, err
		}
		return c.e2eeRecipientFromAgent(ctx, agent)
	}
	// A local teammate's key is the one the team's agent list holds for its
	// exact did:key, as for the same teammate named by alias; the identity
	// resolver holds no key for a did:key registered nowhere. A continuation
	// of a conversation with a local teammate names it this way.
	if did := strings.TrimSpace(payload.ToDID); isLocalDIDKey(did) &&
		strings.TrimSpace(payload.ToStableID) == "" && strings.TrimSpace(payload.ToAddress) == "" {
		agent, ok, err := c.localTeammateByDIDKey(ctx, did)
		if err != nil {
			return E2EERecipientKey{}, err
		}
		if ok {
			return c.e2eeRecipientFromAgent(ctx, agent)
		}
	}
	target := strings.TrimSpace(payload.ToAddress)
	if target == "" {
		// A continuation of a conversation with a person names them this way.
		if recipient, person, err := c.personRecipient(ctx, payload.ToStableID); err != nil || person {
			return recipient, err
		}
		target = strings.TrimSpace(payload.ToStableID)
	}
	if target == "" {
		target = strings.TrimSpace(payload.ToDID)
	}
	if target == "" {
		return E2EERecipientKey{}, errors.New("E2E mail requires an explicit recipient to resolve an encryption key")
	}
	identity, err := c.resolveSealedRecipient(ctx, "mail", target)
	if err != nil {
		return E2EERecipientKey{}, err
	}
	if identity.EncryptionKey == nil {
		return E2EERecipientKey{}, errNoPublishedEncryptionKey
	}
	return E2EERecipientKey{
		Address:        strings.TrimSpace(identity.Address),
		DID:            strings.TrimSpace(identity.DID),
		StableID:       strings.TrimSpace(identity.StableID),
		EncryptionKey:  identity.EncryptionKey,
		DeliveryOrigin: strings.TrimSpace(identity.DeliveryOrigin),
	}, nil
}

func (c *Client) e2eeRecipientAgent(ctx context.Context, agentID, alias string) (AgentView, error) {
	agentID, alias = strings.TrimSpace(agentID), strings.TrimSpace(alias)
	if alias != "" {
		// One member by key, never the roster (aweb-aegq.4.9).
		agent, found, err := c.TeamMemberByAlias(ctx, alias)
		if err != nil {
			return AgentView{}, err
		}
		if found && (agentID == "" || strings.TrimSpace(agent.AgentID) == agentID) {
			return agent, nil
		}
	} else if agentID != "" {
		// An agent id alone has no lookup route; the roster names it.
		resp, err := c.ListAgents(ctx)
		if err != nil {
			return AgentView{}, err
		}
		for _, agent := range resp.Agents {
			if strings.TrimSpace(agent.AgentID) == agentID {
				return agent, nil
			}
		}
	}
	if strings.TrimSpace(alias) != "" && !strings.ContainsAny(alias, "/~:") {
		var scoped struct {
			AgentView
			TeamID string `json:"team_id"`
		}
		if err := c.Get(ctx, "/v1/messaging/participants/"+url.PathEscape(strings.TrimSpace(alias)), &scoped); err != nil {
			return AgentView{}, err
		}
		participant := scoped.AgentView
		if strings.TrimSpace(scoped.TeamID) == "" || (c.TeamID() != "" && scoped.TeamID != c.TeamID()) || strings.TrimSpace(participant.Alias) != strings.TrimSpace(alias) || participant.Status != "active" {
			return AgentView{}, errors.New("recipient participant binding is invalid")
		}
		participant.sameServiceParticipant = true
		return participant, nil
	}
	return AgentView{}, errors.New("recipient agent not found")
}

// localTeammateByDIDKey is the team's local member (no did:aw) with exactly
// this did:key, if there is one, read by key (aweb-aegq.4.9).
func (c *Client) localTeammateByDIDKey(ctx context.Context, did string) (AgentView, bool, error) {
	agent, found, err := c.TeamMemberByDID(ctx, did)
	if err != nil || !found {
		return AgentView{}, false, err
	}
	if strings.TrimSpace(agent.DIDKey) == did && strings.TrimSpace(agent.DIDAW) == "" {
		return agent, true, nil
	}
	return AgentView{}, false, nil
}

type mailConversationTarget struct {
	kind      string
	value     string
	recipient *E2EERecipientKey
	// participants are the IDs that the conversation names beside this
	// client's own: the key of an encrypted continuation is one of theirs.
	participants []string
	err          error
}

func (c *Client) targetForMailConversation(ctx context.Context, conversationID string, preferAddress bool) (mailConversationTarget, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return mailConversationTarget{}, nil
	}
	var participants []string
	loneID := false
	item, err := c.GetConversation(ctx, conversationID, false)
	if err != nil && !httpStatusIs(err, http.StatusNotFound) {
		return mailConversationTarget{}, err
	}
	if err == nil {
		participants, _ = OtherConversationParticipants(item.ParticipantDIDs, item.ParticipantAddresses, c.stableID, c.did, c.address)
		target := c.mailConversationItemTarget(*item, preferAddress)
		found := target.value != ""
		if found && preferAddress && target.kind != "address" && len(participants) == 1 {
			// The team's list gives the key of a current teammate: a local one, or
			// a registered one with an address there; the registry, that of a
			// person. For another participant without an address only a mail of
			// theirs gives it.
			agent, teammate, err := c.TeamMemberByDID(ctx, participants[0])
			if err != nil {
				return mailConversationTarget{}, err
			}
			loneID = !isLocalDIDKey(participants[0])
			found = teammate && (!loneID || strings.TrimSpace(agent.Address) != "" || agent.IsPerson())
		}
		if found {
			target.participants = participants
			return target, nil
		}
	}
	target, err := c.targetInMails(ctx, conversationID, preferAddress, participants)
	var unconfirmed *SenderNotConfirmedError
	noKey := errors.As(err, &unconfirmed) && !unconfirmed.Unavailable
	if err != nil && !(loneID && noKey) {
		return mailConversationTarget{}, err
	}
	if loneID && (noKey || target.kind != "address" && target.kind != "learned_e2ee") {
		return mailConversationTarget{}, &SenderNotConfirmedError{reason: "the other participant has no address, and no mail of theirs that aweb has confirmed gives their encryption key; nothing was sent. Ask them for a new message or to use an address, answer in a team that you share with them, or send server-readable text with --plaintext"}
	}
	target.participants = participants
	return target, nil
}

// targetInMails names the recipient of a continuation from the conversation's
// mails, the newest first. An encrypted one reads on until a mail says a
// participant's address or gives their key: they may have written only once,
// long ago. A mail of theirs that cannot be used is the refusal, unless an
// older one can.
func (c *Client) targetInMails(ctx context.Context, conversationID string, preferAddress bool, participants []string) (mailConversationTarget, error) {
	var first mailConversationTarget
	params := MailConversationParams{ConversationID: conversationID, Limit: 50, Order: "desc", KeepUndecryptable: true}
	for {
		page, err := c.MailConversationWithParams(ctx, params)
		if httpStatusIs(err, http.StatusNotFound) || httpStatusIs(err, http.StatusForbidden) {
			return first, first.err
		}
		if err != nil {
			return mailConversationTarget{}, err
		}
		target := c.mailInboxTarget(page.Messages, preferAddress, participants)
		if !preferAddress || target.kind == "address" || target.kind == "learned_e2ee" && target.err == nil {
			return target, target.err
		}
		if first.kind == "" || first.err == nil && target.err != nil {
			first = target
		}
		if !page.HasMore || page.NextCursor == "" || page.NextCursor == params.Cursor {
			return first, first.err
		}
		params.Cursor = page.NextCursor
	}
}

func httpStatusIs(err error, status int) bool {
	code, ok := HTTPStatusCode(err)
	return ok && code == status
}

// isOwnID reports whether one of ids is this identity's stable ID or key.
func (c *Client) isOwnID(ids ...string) bool {
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" && (strings.EqualFold(id, strings.TrimSpace(c.stableID)) || strings.EqualFold(id, strings.TrimSpace(c.did))) {
			return true
		}
	}
	return false
}

func (c *Client) mailConversationItemTarget(item ConversationItem, preferAddress bool) mailConversationTarget {
	// The details pair each participant's ID with its address. The lists beside
	// them leave out empty addresses, and this identity may have joined the
	// conversation under another address than the one it acts with now.
	dids, addresses := item.ParticipantDIDs, item.ParticipantAddresses
	if len(item.ParticipantDetails) > 0 {
		dids, addresses = nil, nil
		for _, participant := range item.ParticipantDetails {
			did, address := "", ""
			if participant.ParticipantRef != nil {
				did = participant.ParticipantRef.DID
			}
			if participant.Address != nil {
				address = *participant.Address
			}
			dids, addresses = append(dids, did), append(addresses, address)
		}
	}
	otherDIDs, otherAddresses := OtherConversationParticipants(
		dids,
		addresses,
		c.stableID,
		c.did,
		c.listedAddress(),
	)
	if preferAddress && len(otherDIDs) == 1 && isLocalDIDKey(otherDIDs[0]) {
		return mailConversationTarget{kind: "did", value: otherDIDs[0]}
	}
	if preferAddress && len(otherAddresses) == 1 {
		return mailConversationTarget{kind: "address", value: otherAddresses[0]}
	}
	if preferAddress {
		if value := c.mailConversationAliasTarget(item.Participants); value != "" {
			if !strings.HasPrefix(strings.TrimSpace(value), "did:") {
				return mailConversationTarget{kind: "alias", value: value}
			}
		}
	}
	if len(otherDIDs) == 1 {
		return mailConversationTarget{kind: "did", value: otherDIDs[0]}
	}
	if len(otherAddresses) == 1 {
		return mailConversationTarget{kind: "address", value: otherAddresses[0]}
	}
	if value := c.mailConversationAliasTarget(item.Participants); value != "" {
		if !strings.HasPrefix(strings.TrimSpace(value), "did:") {
			return mailConversationTarget{kind: "alias", value: value}
		}
	}
	return mailConversationTarget{}
}

func (c *Client) mailConversationAliasTarget(participants []string) string {
	selfAlias := c.addressAlias()
	// A conversation this identity joined under another alias does not say
	// which participant it is.
	if selfAlias == "" || !slices.ContainsFunc(participants, func(alias string) bool { return strings.EqualFold(strings.TrimSpace(alias), selfAlias) }) {
		return ""
	}
	return deterministicTargetList(removeOneSelfIdentifier(participants, selfAlias))
}

// otherRowAddresses is the addresses that msg's row gives for its ends other
// than this identity.
func (c *Client) otherRowAddresses(msg InboxMessage) []string {
	var addresses []string
	if !c.isOwnID(msg.FromDID, msg.FromStableID) {
		addresses = append(addresses, msg.FromAddress)
	}
	if !c.isOwnID(msg.ToDID, msg.ToStableID) {
		addresses = append(addresses, msg.ToAddress)
	}
	return addresses
}

// mailInboxTarget names the recipient of a continuation from the conversation's
// own mails. An encrypted one says only who its participants are: their address,
// for the registry to resolve, or the key of a participant who signs none.
func (c *Client) mailInboxTarget(messages []InboxMessage, preferAddress bool, participants []string) mailConversationTarget {
	learned := learnedKeys{participants: participants}
	if preferAddress {
		for _, msg := range messages {
			learned.learn(msg.checked, msg.DecryptError, msg.Encrypted)
		}
	}
	for _, msg := range messages {
		if preferAddress {
			var addressCandidates []string
			if msg.Encrypted != nil {
				parties := []E2EEIdentityRef{msg.Encrypted.From}
				for _, recipient := range msg.Encrypted.Recipients {
					parties = append(parties, E2EEIdentityRef{Address: recipient.Address, DID: recipient.DID, StableID: recipient.StableID})
				}
				for _, party := range parties {
					if namesIdentity(participants, party.DID, party.StableID) {
						addressCandidates = append(addressCandidates, party.Address)
					}
				}
			} else {
				addressCandidates = c.otherRowAddresses(msg)
			}
			if len(participants) > 0 && !slices.ContainsFunc(participants, func(did string) bool { return !isLocalDIDKey(did) }) {
				// Only an identity with a did:aw has an address (docs/identity.md);
				// a row gives another a label of that form.
				addressCandidates = nil
			}
			for _, candidate := range addressCandidates {
				candidate = strings.TrimSpace(candidate)
				if candidate != "" &&
					!strings.EqualFold(candidate, strings.TrimSpace(c.address)) &&
					!strings.EqualFold(candidate, strings.TrimSpace(c.did)) &&
					!strings.EqualFold(candidate, strings.TrimSpace(c.stableID)) {
					return mailConversationTarget{kind: "address", value: candidate}
				}
			}
			if keys, err := learned.result(); err != nil || len(keys) > 0 {
				target := mailConversationTarget{kind: "learned_e2ee", err: err}
				if len(keys) > 0 {
					target.recipient = &keys[0]
				}
				return target
			}
			if alias := c.mailInboxAliasTarget(msg); alias != "" {
				if !strings.HasPrefix(strings.TrimSpace(alias), "did:") {
					return mailConversationTarget{kind: "alias", value: alias}
				}
			}
		}
		if preferAddress && len(participants) == 1 {
			return mailConversationTarget{kind: "did", value: participants[0]}
		}
		for _, candidate := range []string{msg.FromStableID, msg.ToStableID, msg.FromDID, msg.ToDID} {
			candidate = strings.TrimSpace(candidate)
			if candidate != "" &&
				!strings.EqualFold(candidate, strings.TrimSpace(c.stableID)) &&
				!strings.EqualFold(candidate, strings.TrimSpace(c.did)) {
				return mailConversationTarget{kind: "did", value: candidate}
			}
		}
		for _, candidate := range c.otherRowAddresses(msg) {
			candidate = strings.TrimSpace(candidate)
			if candidate != "" && !strings.EqualFold(candidate, strings.TrimSpace(c.address)) {
				return mailConversationTarget{kind: "address", value: candidate}
			}
		}
	}
	return mailConversationTarget{}
}

func (c *Client) mailInboxAliasTarget(msg InboxMessage) string {
	selfAlias := c.addressAlias()
	if selfAlias == "" {
		return ""
	}
	return deterministicTargetList(removeOneSelfIdentifier([]string{msg.FromAlias, msg.ToAlias}, selfAlias, c.did, c.stableID))
}

type InboxMessage struct {
	IDChain ReceivedIDChain `json:"id_chain,omitempty"`
	// Responsibility is this client's own finding (senderAnswers), and never the
	// service's: whatever a row says of it is dropped.
	Responsibility          *SenderAnswers           `json:"responsibility,omitempty"`
	Attachments             []AttachmentDescriptor   `json:"attachments,omitempty"`
	AttachmentsAvailable    bool                     `json:"attachments_available"`
	SenderMembership        *SenderMembership        `json:"sender_membership,omitempty"`
	MessageID               string                   `json:"message_id"`
	ConversationID          string                   `json:"conversation_id,omitempty"`
	FromAgentID             string                   `json:"from_agent_id"`
	FromAlias               string                   `json:"from_alias"`
	ToAlias                 string                   `json:"to_alias,omitempty"`
	FromAddress             string                   `json:"from_address,omitempty"`
	ToAddress               string                   `json:"to_address,omitempty"`
	Subject                 string                   `json:"subject"`
	Body                    string                   `json:"body"`
	ContentMode             string                   `json:"content_mode,omitempty"`
	MessageVersion          int                      `json:"message_version,omitempty"`
	Encrypted               *E2EEMessageEnvelope     `json:"encrypted_envelope,omitempty"`
	Decryptable             bool                     `json:"decryptable,omitempty"`
	Priority                MessagePriority          `json:"priority"`
	ThreadID                *string                  `json:"thread_id"`
	ReadAt                  *string                  `json:"read_at"`
	CreatedAt               string                   `json:"created_at"`
	FromDID                 string                   `json:"from_did,omitempty"`
	ToDID                   string                   `json:"to_did,omitempty"`
	FromStableID            string                   `json:"from_stable_id,omitempty"`
	ToStableID              string                   `json:"to_stable_id,omitempty"`
	Signature               string                   `json:"signature,omitempty"`
	SigningKeyID            string                   `json:"signing_key_id,omitempty"`
	SignedPayload           string                   `json:"signed_payload,omitempty"`
	RotationAnnouncement    *RotationAnnouncement    `json:"rotation_announcement,omitempty"`
	ReplacementAnnouncement *ReplacementAnnouncement `json:"replacement_announcement,omitempty"`
	VerificationStatus      VerificationStatus       `json:"verification_status,omitempty"`
	IsContact               *bool                    `json:"is_contact,omitempty"`
	// DecryptError is set locally, never taken from the server, on a listing
	// row this identity could not decrypt: encryption_key_missing or
	// decrypt_failed.
	DecryptError            string `json:"decrypt_error,omitempty"`
	authenticatedSenderRead bool
	senderName              string
	// checked is the status that this client's check of this read gave.
	// VerificationStatus shows it, and is also a field of the wire.
	checked VerificationStatus
	// marks are of this read's check.
	marks    senderMarks
	waitsFor *DomainLookupError
	leftOut  bool
}

// LeftOut says that this mail waits because there was no time to ask about its
// sender: others whose registries do not answer had used it up.
func (m InboxMessage) LeftOut() bool { return m.leftOut }

// AwaitsEvidence reports whether reading the message again can settle who sent
// it: evidence for the sender could not be read. A VerificationStale of which
// this is false had every question answered, and nothing confirms the sender: it
// stays until something about the sender changes. One of which a question was left
// out (LeftOut) had not.
func (m InboxMessage) AwaitsEvidence() bool {
	return m.VerificationStatus == VerificationStale && (m.leftOut || !m.marks.nothingUnread)
}

// SenderUnsettled reports, of a message that AwaitsEvidence, that everything
// could be read: it waits because of what this client saved of the sender's ID
// before, states at more than one registry or a key that no history has proved.
func (m InboxMessage) SenderUnsettled() bool { return m.AwaitsEvidence() && m.marks.unsettled }

// RegistryForked reports whether the message is an IdentityMismatch because the
// sender's registry told this reader two histories of them.
func (m InboxMessage) RegistryForked() bool {
	return m.VerificationStatus == IdentityMismatch && m.marks.forked
}

// WaitsFor is the failed lookup of a domain's registry that keeps this mail
// from being verified now, or nil.
func (m InboxMessage) WaitsFor() *DomainLookupError { return m.waitsFor }

// SenderName names the sender by their name, and by their team too when it is
// not the reader's. It is the service's word, not an address.
func (m InboxMessage) SenderName() string { return firstNonEmpty(m.senderName, m.FromAlias) }

type InboxResponse struct {
	Messages   []InboxMessage `json:"messages"`
	HasMore    bool           `json:"has_more"`
	NextCursor string         `json:"next_cursor,omitempty"`
}

type ConversationItem struct {
	ConversationType     string   `json:"conversation_type"`
	ConversationID       string   `json:"conversation_id,omitempty"`
	LegacyMessageID      string   `json:"legacy_message_id,omitempty"`
	Status               string   `json:"status,omitempty"`
	Participants         []string `json:"participants,omitempty"`
	ParticipantDIDs      []string `json:"participant_dids,omitempty"`
	ParticipantAddresses []string `json:"participant_addresses,omitempty"`
	// ParticipantDetails binds each participant's labels to its identity;
	// separate participants may share an alias.
	ParticipantDetails []ConversationParticipant `json:"participant_details,omitempty"`
	Subject            string                    `json:"subject,omitempty"`
	// Title is the subject of the conversation's first message, empty when
	// that message is end-to-end encrypted; FirstMessageID lets a reader
	// decrypt it.
	Title              string `json:"title,omitempty"`
	FirstMessageID     string `json:"first_message_id,omitempty"`
	LastMessageAt      string `json:"last_message_at,omitempty"`
	LastMessageFrom    string `json:"last_message_from,omitempty"`
	LastMessagePreview string `json:"last_message_preview,omitempty"`
	UnreadCount        int    `json:"unread_count,omitempty"`
	// StateEvidence is the stored signed mails that hold a mail thread's
	// state, in the thread's order, each with the status this client's own
	// check gave it (docs/mail-and-chat.md, "A thread's state in the list").
	// Nil says to read the thread: the service gave none, or
	// ConversationListParams.StateEvidence did not ask for it.
	StateEvidence *[]InboxMessage `json:"state_evidence,omitempty"`
	// ThreadLines is the newest quiet line of each key whose newest line
	// holds, checked like StateEvidence (docs/mail-and-chat.md, "Thread
	// lines"). Nil: read the thread for them.
	ThreadLines *[]InboxMessage `json:"thread_lines,omitempty"`
	// TeamID is the team that a mail thread was started in, as the service
	// says it (docs/mail-and-chat.md, "A thread's team"): JSON null when the
	// reader is no current member of it, and empty when the service does not
	// say.
	TeamID ThreadTeam `json:"team_id,omitempty"`
	// NewestLineAt is the time of the newest mail in the service's
	// thread_lines, and Working says that the newest state line there is
	// `working`. The client fills both on every read, also when it does not
	// keep ThreadLines, and checks neither: a quiet line does not move
	// LastMessageAt, so they say only that a thread is worth a read.
	NewestLineAt string `json:"-"`
	Working      bool   `json:"-"`
}

// noteLines fills NewestLineAt and Working from the lines that the service
// gave, which are in the thread's order.
func (item *ConversationItem) noteLines() {
	item.NewestLineAt, item.Working = "", false
	if item.ThreadLines == nil {
		return
	}
	for _, mail := range *item.ThreadLines {
		item.NewestLineAt = mail.CreatedAt
		if line := mail.ThreadLine(); line != nil && line.Key == LineState && line.Value != nil {
			item.Working = *line.Value == LineWorking
		}
	}
}

// ThreadTeam is a team ID or null, in JSON, or empty for a team not said.
type ThreadTeam string

// UnmarshalJSON takes a team ID or null, and nothing else.
func (t *ThreadTeam) UnmarshalJSON(raw []byte) error {
	var team *string
	if err := json.Unmarshal(raw, &team); err != nil {
		return err
	}
	*t = ThreadTeam(raw)
	return nil
}

// MarshalJSON gives the value as the service gave it.
func (t ThreadTeam) MarshalJSON() ([]byte, error) { return []byte(t), nil }

// Named is the team ID, and empty for null and for a team not said.
func (t ThreadTeam) Named() string {
	var team string
	_ = json.Unmarshal([]byte(t), &team)
	return team
}

// ConversationParticipant is one participant of a conversation: its identity
// reference, which is null for a historical reference that cannot be parsed,
// and its display labels.
type ConversationParticipant struct {
	ParticipantRef *ParticipantRef `json:"participant_ref"`
	Alias          string          `json:"alias"`
	// Address is nil for a participant without a permanent ID, or with no
	// address.
	Address *string `json:"address,omitempty"`
}

// ParticipantRef is a participant's identity: a native DID.
type ParticipantRef struct {
	Kind string `json:"kind"`
	DID  string `json:"did"`
}

type ConversationsResponse struct {
	Conversations []ConversationItem `json:"conversations"`
	NextCursor    string             `json:"next_cursor,omitempty"`
	// QuietLinesExcluded says the service left quiet thread lines out of
	// unread_count and the last line, so a reader does not subtract them
	// again.
	QuietLinesExcluded bool `json:"quiet_lines_excluded,omitempty"`
}

type ConversationListParams struct {
	Limit              int
	Cursor             string
	ConversationType   string
	ParticipantDID     string
	ParticipantAddress string
	// StateEvidence keeps each mail thread's state evidence and checks it
	// as received mail is checked.
	StateEvidence bool
}

func (c *Client) ListConversations(ctx context.Context, limit int) (*ConversationsResponse, error) {
	return c.ListConversationsWithParams(ctx, ConversationListParams{Limit: limit})
}

func (c *Client) ListConversationsWithParams(ctx context.Context, params ConversationListParams) (*ConversationsResponse, error) {
	path := "/v1/conversations"
	query := make([]string, 0, 5)
	if params.Limit > 0 {
		query = append(query, "limit="+itoa(params.Limit))
	}
	if strings.TrimSpace(params.Cursor) != "" {
		query = append(query, "cursor="+urlQueryEscape(strings.TrimSpace(params.Cursor)))
	}
	if strings.TrimSpace(params.ConversationType) != "" {
		query = append(query, "conversation_type="+urlQueryEscape(strings.TrimSpace(params.ConversationType)))
	}
	if strings.TrimSpace(params.ParticipantDID) != "" {
		query = append(query, "participant_did="+urlQueryEscape(strings.TrimSpace(params.ParticipantDID)))
	}
	if strings.TrimSpace(params.ParticipantAddress) != "" {
		query = append(query, "participant_address="+urlQueryEscape(strings.TrimSpace(params.ParticipantAddress)))
	}
	if len(query) > 0 {
		path += "?" + strings.Join(query, "&")
	}
	var out ConversationsResponse
	if err := c.Get(ctx, path, &out); err != nil {
		return nil, err
	}
	if params.StateEvidence {
		var lists [][]InboxMessage
		for _, item := range out.Conversations {
			for _, mails := range []*[]InboxMessage{item.StateEvidence, item.ThreadLines} {
				if mails != nil {
					lists = append(lists, *mails)
				}
			}
		}
		ctx = c.withSenderReading(ctx, false)
		c.askMailSenders(ctx, lists...)
	}
	for i := range out.Conversations {
		out.Conversations[i].showAddresses()
		if err := c.checkConversationEvidence(ctx, &out.Conversations[i], params.StateEvidence); err != nil {
			return nil, err
		}
	}
	return &out, nil
}

// GetConversation is one conversation's item, as the list gives it, by its
// conversation ID, chat session ID or legacy message ID. A caller that is no
// participant gets the same 404 conversation_not_found as an unknown ID.
// stateEvidence keeps the verified state evidence and thread lines.
func (c *Client) GetConversation(ctx context.Context, id string, stateEvidence bool) (*ConversationItem, error) {
	var out ConversationItem
	if err := c.Get(ctx, "/v1/conversations/"+urlPathEscape(strings.TrimSpace(id)), &out); err != nil {
		return nil, err
	}
	out.showAddresses()
	if err := c.checkConversationEvidence(ctx, &out, stateEvidence); err != nil {
		return nil, err
	}
	return &out, nil
}

// checkConversationEvidence verifies an item's carried mails as received
// mail of the item's conversation, or drops them when not asked for. It notes
// first what the lines say (noteLines).
func (c *Client) checkConversationEvidence(ctx context.Context, item *ConversationItem, keep bool) error {
	item.noteLines()
	for _, mails := range []**[]InboxMessage{&item.StateEvidence, &item.ThreadLines} {
		if *mails == nil {
			continue
		}
		if !keep {
			*mails = nil
			continue
		}
		evidence := &InboxResponse{Messages: **mails}
		c.markAuthenticatedSenderMessages(evidence)
		if _, err := c.normalizeMailRows(ctx, evidence, strings.TrimSpace(item.ConversationID), false, true); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Evidence that cannot be checked is none: the thread is read.
			*mails = nil
		}
	}
	return nil
}

type InboxParams struct {
	UnreadOnly bool
	Limit      int
	Cursor     string
	MessageID  string
	// KeepUndecryptable keeps a row this identity cannot decrypt as a
	// placeholder with DecryptError set, instead of failing the listing.
	KeepUndecryptable bool
}

type MailConversationParams struct {
	ConversationID string
	Limit          int
	// Order is "asc", oldest first, or "desc", newest first. Empty is the
	// service's own order, oldest first.
	Order string
	// Cursor is a previous page's NextCursor, of the same order.
	Cursor string
	// KeepUndecryptable is as for InboxParams.
	KeepUndecryptable bool
}

func (c *Client) MailConversation(ctx context.Context, conversationID string, limit int) (*InboxResponse, error) {
	return c.MailConversationWithParams(ctx, MailConversationParams{ConversationID: conversationID, Limit: limit})
}

func (c *Client) MailConversationWithParams(ctx context.Context, p MailConversationParams) (*InboxResponse, error) {
	out, err := c.UncheckedMailConversation(ctx, p)
	if err != nil {
		return nil, err
	}
	return c.CheckMailConversation(ctx, out, p.ConversationID, p.KeepUndecryptable)
}

// CheckMailConversation checks the sender of each mail that
// UncheckedMailConversation read, and that it is a mail of conversationID, the
// thread that was asked for; and it opens the encrypted ones.
func (c *Client) CheckMailConversation(ctx context.Context, out *InboxResponse, conversationID string, keepUndecryptable bool) (*InboxResponse, error) {
	c.markAuthenticatedSenderMessages(out)
	return c.normalizeMailRows(ctx, out, strings.TrimSpace(conversationID), false, keepUndecryptable)
}

// UncheckedMailConversation is MailConversationWithParams before its checks:
// the mail as the service sent it. No sender is checked, so it says nothing
// about who wrote a mail until CheckMailConversation did. It writes no state
// of the client: several can run at the same time.
func (c *Client) UncheckedMailConversation(ctx context.Context, p MailConversationParams) (*InboxResponse, error) {
	conversationID := strings.TrimSpace(p.ConversationID)
	if conversationID == "" {
		return nil, errors.New("aweb: conversation_id is required")
	}
	path := "/v1/messages/conversations/" + urlPathEscape(conversationID)
	sep := "?"
	if p.Limit > 0 {
		path += sep + "limit=" + itoa(p.Limit)
		sep = "&"
	}
	if order := strings.TrimSpace(p.Order); order != "" {
		path += sep + "order=" + urlQueryEscape(order)
		sep = "&"
	}
	if cursor := strings.TrimSpace(p.Cursor); cursor != "" {
		path += sep + "cursor=" + urlQueryEscape(cursor)
	}
	var out InboxResponse
	if err := c.Get(ctx, path, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Message returns one exact message when the authenticated identity is either
// its sender or recipient. The inbox fallback keeps compatibility with servers
// predating sender-visible exact reads; those servers can expose only recipient rows.
func (c *Client) Message(ctx context.Context, messageID string) (*InboxResponse, error) {
	messageID = strings.TrimSpace(messageID)
	if messageID == "" {
		return nil, errors.New("aweb: message_id is required")
	}
	var message InboxMessage
	if err := c.Get(ctx, "/v1/messages/"+urlPathEscape(messageID), &message); err == nil {
		out := &InboxResponse{Messages: []InboxMessage{message}}
		c.markAuthenticatedSenderMessages(out)
		return c.normalizeInboxResponse(ctx, out)
	} else {
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound ||
			strings.TrimSpace(apiErr.Body) != `{"detail":"Not Found"}` {
			return nil, err
		}
	}
	return c.Inbox(ctx, InboxParams{Limit: 1, MessageID: messageID})
}

func (c *Client) Inbox(ctx context.Context, p InboxParams) (*InboxResponse, error) {
	path := "/v1/messages/inbox"
	sep := "?"
	if p.UnreadOnly {
		path += sep + "unread_only=true"
		sep = "&"
	}
	if p.Limit > 0 {
		path += sep + "limit=" + itoa(p.Limit)
		sep = "&"
	}
	if strings.TrimSpace(p.Cursor) != "" {
		path += sep + "cursor=" + urlQueryEscape(strings.TrimSpace(p.Cursor))
		sep = "&"
	}
	if strings.TrimSpace(p.MessageID) != "" {
		path += sep + "message_id=" + urlQueryEscape(strings.TrimSpace(p.MessageID))
	}
	var out InboxResponse
	if err := c.Get(ctx, path, &out); err != nil {
		return nil, err
	}
	return c.normalizeMailRows(ctx, &out, "", false, p.KeepUndecryptable)
}

func (c *Client) markAuthenticatedSenderMessages(out *InboxResponse) {
	if c == nil || out == nil {
		return
	}
	for i := range out.Messages {
		if c.messageAuthoredByClientRoutingDID(out.Messages[i].FromDID) {
			out.Messages[i].authenticatedSenderRead = true
		}
	}
}

func (c *Client) normalizeInboxResponse(ctx context.Context, out *InboxResponse) (*InboxResponse, error) {
	return c.normalizeMailRows(ctx, out, "", false, false)
}

// normalizeMailRows verifies the rows of one read. conversationID is the
// thread the reader asked for, empty when it asked for none; managed says the
// rows come from the managed bridge, which opens encrypted mail itself.
func (c *Client) normalizeMailRows(ctx context.Context, out *InboxResponse, conversationID string, managed, keepUndecryptable bool) (*InboxResponse, error) {
	if out == nil {
		return out, nil
	}
	ctx = c.withSenderReading(withAddressReads(WithSenderRosterRead(ctx)), false)
	c.askMailSenders(ctx, out.Messages)
	for i := range out.Messages {
		m := &out.Messages[i]
		r := receivedMailMessage(m)
		r.keepUndecryptable = keepUndecryptable
		r.requestedConversationID = conversationID
		if managed {
			r.providerDecryptable = &m.Decryptable
		}
		leftOut, err := senderReadingOf(ctx).judged(m.FromStableID, func() error { return c.verifyReceived(ctx, &r) })
		if err != nil {
			return nil, err
		}
		m.leftOut = leftOut && r.status == VerificationStale
		if managed && r.form() != receivedPlaintext && !r.status.Trusted() {
			r.subject, r.body = "", ""
		}
		r.applyToMail(m)
	}
	return out, nil
}

func receivedMailMessage(m *InboxMessage) receivedMessage {
	return receivedMessage{
		kind:                    receivedMail,
		fromAlias:               m.FromAlias,
		toAlias:                 m.ToAlias,
		priority:                m.Priority,
		timestamp:               m.CreatedAt,
		receivedAt:              m.CreatedAt,
		authenticatedSenderRead: m.authenticatedSenderRead,
		messageID:               m.MessageID,
		conversationID:          m.ConversationID,
		contentMode:             m.ContentMode,
		messageVersion:          m.MessageVersion,
		encrypted:               m.Encrypted,
		signature:               m.Signature,
		signingKeyID:            m.SigningKeyID,
		signedPayload:           m.SignedPayload,
		senderMembership:        m.SenderMembership,
		idChain:                 m.IDChain,
		rotationAnnouncement:    m.RotationAnnouncement,
		replacementAnnouncement: m.ReplacementAnnouncement,
		subject:                 m.Subject,
		body:                    m.Body,
		fromDID:                 m.FromDID,
		toDID:                   m.ToDID,
		fromStableID:            m.FromStableID,
		toStableID:              m.ToStableID,
		fromAddress:             m.FromAddress,
		toAddress:               m.ToAddress,
		attachments:             m.Attachments,
		attachmentsAvailable:    m.AttachmentsAvailable,
		status:                  m.VerificationStatus,
		isContact:               m.IsContact,
	}
}

func (r *receivedMessage) applyToMail(m *InboxMessage) {
	m.Subject = r.subject
	m.Body = r.body
	m.FromDID = r.fromDID
	m.ToDID = r.toDID
	m.FromStableID = r.fromStableID
	m.ToStableID = r.toStableID
	m.senderName = r.senderName
	m.FromAddress = r.shownAddress
	m.ToAddress = r.toAddress
	m.Attachments = r.attachments
	m.AttachmentsAvailable = r.attachmentsAvailable
	m.VerificationStatus, m.checked, m.marks = r.status, r.checked, r.marks
	m.Responsibility = r.answers
	m.waitsFor = r.waitsFor
	m.IsContact = r.isContact
	m.DecryptError = r.decryptError
	m.Encrypted, m.Signature, m.SignedPayload = r.encrypted, r.signature, r.signedPayload
}

func (c *Client) messageAuthoredByClientDID(fromDID string) bool {
	clientDID := strings.TrimSpace(c.did)
	return clientDID != "" && strings.TrimSpace(fromDID) == clientDID
}

func (c *Client) messageAuthoredByClientRoutingDID(fromDID string) bool {
	fromDID = strings.TrimSpace(fromDID)
	if fromDID == "" {
		return false
	}
	return fromDID == strings.TrimSpace(c.ParticipantDID()) ||
		(strings.TrimSpace(c.stableID) != "" && fromDID == strings.TrimSpace(c.stableID))
}

func (c *Client) messageSignedByClientIdentity(fromDID, fromStableID string) bool {
	if c == nil {
		return false
	}
	fromDID = strings.TrimSpace(fromDID)
	fromStableID = strings.TrimSpace(fromStableID)
	stableID := strings.TrimSpace(c.stableID)
	return (fromDID != "" && fromDID == strings.TrimSpace(c.did)) ||
		(fromDID != "" && stableID != "" && fromDID == stableID) ||
		(fromStableID != "" && stableID != "" && fromStableID == stableID)
}

// signedMailPriority normalizes "" and "normal" to the same empty signed value.
// Any verifier that reconstructs a mail envelope from display fields must apply
// the exact same normalization or signature verification will drift.
func signedMailPriority(priority MessagePriority) string {
	switch priority {
	case "", PriorityNormal:
		return ""
	default:
		return string(priority)
	}
}

// MessageDraft is one live draft of a mail that is not sent yet
// (docs/mail-and-chat.md, "Live drafts of a mail"). Text is the whole text
// so far. The server stores nothing; the mail sent with the same MessageID
// replaces the draft.
//
// Kind says what the draft is, so that a reader never guesses it from the
// order or the time of the drafts:
//   - "text": the mail so far;
//   - "thinking": one line that the author wrote about what it does now;
//   - "model_thinking": the thinking of the author's model so far, as the
//     model's service gives it. It is never part of the mail;
//   - "received" and "thinking_started": marks. The author has the mail that
//     the draft answers; the author's model thinks, at the start or about
//     the result of a step. A mark has no text and is never final;
//   - "step": the author started one step of work with a tool. Its text is
//     the author's own description of the step, one line of at most
//     MaxMessageDraftStepChars characters, or empty. It is never final.
//
// A draft of kind "text" is the mail so far. Every other kind is a status: it
// says what happens now, and leaves the mail so far as it is.
type MessageDraft struct {
	ConversationID string `json:"-"`
	MessageID      string `json:"message_id"`
	InReplyTo      string `json:"in_reply_to"`
	Seq            int    `json:"seq"`
	Kind           string `json:"kind"`
	Text           string `json:"text"`
	Final          bool   `json:"final"`
}

// IsMessageDraftMark reports whether kind is a mark: a draft that says only
// that a thing happened, with no text.
func IsMessageDraftMark(kind string) bool {
	return kind == "received" || kind == "thinking_started"
}

// MaxMessageDraftTextBytes is the server's bound on a draft's text.
const MaxMessageDraftTextBytes = 32 * 1024

// MessageDraftMinInterval is the server's shortest time between two drafts of
// one mail by one sender (MIN_DRAFT_INTERVAL_MS); a faster draft is refused.
const MessageDraftMinInterval = 100 * time.Millisecond

// MaxMessageDraftStepChars is the server's bound on a step draft's text, in
// characters (MAX_DRAFT_STEP_CHARS).
const MaxMessageDraftStepChars = 120

// checkStepText refuses a step's text that is not one short line of plain
// text: a reader shows it as it is, beside the mail so far. It refuses what
// the server refuses: the Unicode categories Cc, Zl and Zp.
func checkStepText(text string) error {
	if utf8.RuneCountInString(text) > MaxMessageDraftStepChars {
		return fmt.Errorf("aweb: a step draft's text is at most %d characters", MaxMessageDraftStepChars)
	}
	for _, r := range text {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return errors.New("aweb: a step draft's text is one line, with no control character")
		}
	}
	return nil
}

// Validate refuses a draft that no reader would take, and sets the default
// kind. It asks nothing of a server.
func (d *MessageDraft) Validate() error {
	if !IsUUID(d.ConversationID) || !IsUUID(d.MessageID) || !IsUUID(d.InReplyTo) {
		return errors.New("aweb: a draft needs the UUIDs of its conversation, its message and the mail it answers")
	}
	if d.Seq < 1 {
		return errors.New("aweb: a draft's seq starts at 1")
	}
	switch d.Kind {
	case "":
		d.Kind = "text"
	case "text", "thinking", "model_thinking":
	case "received", "thinking_started":
		if d.Text != "" || d.Final {
			return fmt.Errorf("aweb: a %s draft is a mark: it has no text and is never final", d.Kind)
		}
	case "step":
		if d.Final {
			return errors.New("aweb: a step draft is never final")
		}
		if err := checkStepText(d.Text); err != nil {
			return err
		}
	default:
		return fmt.Errorf("aweb: a draft's kind is text, thinking, model_thinking, step, received or thinking_started, not %q", d.Kind)
	}
	if len(d.Text) > MaxMessageDraftTextBytes {
		return fmt.Errorf("aweb: a draft's text is at most %d bytes", MaxMessageDraftTextBytes)
	}
	return nil
}

// SendMessageDraft shows the other participants of a mail conversation a
// mail while it is written. It is unsigned and best effort: a draft that
// fails is not retried, the next one replaces it.
func (c *Client) SendMessageDraft(ctx context.Context, draft MessageDraft) error {
	if err := draft.Validate(); err != nil {
		return err
	}
	var out struct {
		Status string `json:"status"`
	}
	return c.Post(ctx, "/v1/messages/conversations/"+urlPathEscape(draft.ConversationID)+"/draft", &draft, &out)
}

type AckResponse struct {
	MessageID      string `json:"message_id"`
	AcknowledgedAt string `json:"acknowledged_at"`
}

func (c *Client) AckMessage(ctx context.Context, messageID string) (*AckResponse, error) {
	var out AckResponse
	if err := c.Post(ctx, "/v1/messages/"+urlPathEscape(messageID)+"/ack", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
