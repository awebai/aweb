package awid

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (c *Client) namespaceSlug() string {
	parts := strings.SplitN(c.address, "/", 2)
	if len(parts) == 2 && parts[0] != "" {
		return parts[0]
	}
	return ""
}

func (c *Client) toAddressForAliases(aliases []string) string {
	return deterministicTargetList(aliases)
}

func deterministicTargetList(values []string) string {
	if len(values) == 0 {
		return ""
	}
	clean := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			clean = append(clean, value)
		}
	}
	if len(clean) == 0 {
		return ""
	}
	sort.Strings(clean)
	var b strings.Builder
	for i, value := range clean {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(value)
	}
	return b.String()
}

func removeOneSelfIdentifier(values []string, selfIDs ...string) []string {
	if len(values) == 0 {
		return nil
	}
	filtered := make([]string, 0, len(values))
	removedSelf := false
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if !removedSelf {
			for _, selfID := range selfIDs {
				selfID = strings.TrimSpace(selfID)
				if selfID != "" && strings.EqualFold(value, selfID) {
					removedSelf = true
					value = ""
					break
				}
			}
		}
		if value != "" {
			filtered = append(filtered, value)
		}
	}
	return filtered
}

// sessionParticipant is another member of a chat session: its DID, by which
// the service holds and checks it, its name in the team, and the address that
// the session lists for it, or that name when it lists none.
type sessionParticipant struct {
	did, alias, name string
}

// otherSessionParticipants are the members of a session the caller is in, all
// but the caller. A message is signed for exactly these and encrypted to exactly
// these, so a session that names one of them with no DID is an error.
func (c *Client) otherSessionParticipants(ctx context.Context, sessionID string) ([]sessionParticipant, error) {
	session, err := c.chatSessionMembers(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if len(session.ParticipantDIDs) != len(session.Participants) {
		return nil, fmt.Errorf("the service does not say who all the members of chat %s are; nothing was sent", sessionID)
	}
	others := make([]sessionParticipant, 0, len(session.ParticipantDIDs))
	for i, did := range session.ParticipantDIDs {
		did = strings.TrimSpace(did)
		if did == "" {
			return nil, fmt.Errorf("the service gives no ID for %s in chat %s; nothing was sent", session.Participants[i], sessionID)
		}
		if did == strings.TrimSpace(c.stableID) || did == strings.TrimSpace(c.did) {
			continue
		}
		alias := strings.TrimSpace(session.Participants[i])
		name := alias
		if len(session.ParticipantAddresses) == len(session.ParticipantDIDs) {
			if address := strings.TrimSpace(session.ParticipantAddresses[i]); address != "" {
				name = address
			}
		}
		others = append(others, sessionParticipant{did: did, alias: alias, name: name})
	}
	if len(others) == 0 {
		return nil, fmt.Errorf("chat %s has no other member; nothing was sent", sessionID)
	}
	return others, nil
}

// chatSessionMembers is what a sender needs to know of one of the caller's
// sessions: its other members, and whether it is end-to-end encrypted.
type chatSessionMembers struct {
	SessionID            string   `json:"session_id"`
	Participants         []string `json:"participants"`
	ParticipantDIDs      []string `json:"participant_dids"`
	ParticipantAddresses []string `json:"participant_addresses"`
	Encrypted            *bool    `json:"encrypted"`
}

func (c *Client) chatSessionMembers(ctx context.Context, sessionID string) (chatSessionMembers, error) {
	sessionID = strings.TrimSpace(sessionID)
	var session chatSessionMembers
	err := c.Get(ctx, "/v1/chat/sessions/"+urlPathEscape(sessionID)+"/participants", &session)
	if body, ok := HTTPErrorBody(err); ok && httpStatusIs(err, http.StatusNotFound) && strings.TrimSpace(body) == routeMissingBody {
		return session, fmt.Errorf("the service cannot say who is in chat %s: it is older than this client and has to be updated; nothing was sent: %w", sessionID, err)
	}
	if err != nil {
		return session, err
	}
	if !strings.EqualFold(session.SessionID, sessionID) || session.Encrypted == nil {
		return session, fmt.Errorf("the service does not answer for chat %s; nothing was sent", sessionID)
	}
	return session, nil
}

// OtherConversationParticipants removes the caller's single participant row
// from the DID and address participant lists and returns the remaining
// values. The service lists the addresses without the empty ones, so the two
// lists pair by position only when they are equally long; otherwise the
// caller is removed from each list on its own, by its DIDs and by its address.
func OtherConversationParticipants(participantDIDs, participantAddresses []string, selfStableID, selfDID, selfAddress string) ([]string, []string) {
	if len(participantDIDs) != len(participantAddresses) {
		dids, _ := OtherConversationParticipants(participantDIDs, make([]string, len(participantDIDs)), selfStableID, selfDID, "")
		_, addresses := OtherConversationParticipants(make([]string, len(participantAddresses)), participantAddresses, "", "", selfAddress)
		return dids, addresses
	}
	selfDIDs := []string{selfStableID, selfDID}
	selfAddress = strings.TrimSpace(selfAddress)
	maxLen := len(participantDIDs)
	if len(participantAddresses) > maxLen {
		maxLen = len(participantAddresses)
	}
	otherDIDs := make([]string, 0, len(participantDIDs))
	otherAddresses := make([]string, 0, len(participantAddresses))
	removedSelf := false
	for i := 0; i < maxLen; i++ {
		did := ""
		if i < len(participantDIDs) {
			did = strings.TrimSpace(participantDIDs[i])
		}
		address := ""
		if i < len(participantAddresses) {
			address = strings.TrimSpace(participantAddresses[i])
		}
		isSelf := false
		if !removedSelf && selfAddress != "" && address != "" && strings.EqualFold(address, selfAddress) {
			isSelf = true
		}
		if !removedSelf && !isSelf {
			for _, selfDID := range selfDIDs {
				selfDID = strings.TrimSpace(selfDID)
				if selfDID != "" && did != "" && strings.EqualFold(did, selfDID) {
					isSelf = true
					break
				}
			}
		}
		if isSelf {
			removedSelf = true
			continue
		}
		if did != "" {
			otherDIDs = append(otherDIDs, did)
		}
		if address != "" {
			otherAddresses = append(otherAddresses, address)
		}
	}
	return otherDIDs, otherAddresses
}

type ChatCreateSessionRequest struct {
	SessionID      string               `json:"session_id,omitempty"`
	ToAliases      []string             `json:"to_aliases,omitempty"`
	ToDIDs         []string             `json:"to_dids,omitempty"`
	ToAddresses    []string             `json:"to_addresses,omitempty"`
	Message        string               `json:"message"`
	ContentMode    string               `json:"content_mode,omitempty"`
	MessageVersion int                  `json:"message_version,omitempty"`
	Encrypted      *E2EEMessageEnvelope `json:"encrypted_envelope,omitempty"`
	Leaving        bool                 `json:"leaving,omitempty"`
	WaitSeconds    *int                 `json:"wait_seconds,omitempty"`
	ReplyTo        string               `json:"reply_to,omitempty"`
	FromDID        string               `json:"from_did,omitempty"`
	Signature      string               `json:"signature,omitempty"`
	Timestamp      string               `json:"timestamp,omitempty"`
	MessageID      string               `json:"message_id,omitempty"`
	SignedPayload  string               `json:"signed_payload,omitempty"`
	EncryptE2EE    bool                 `json:"-"`
	// ConfirmedRecipient is what the sender's team roster names for the one
	// alias in ToAliases; it is signed, never sent as a selector.
	ConfirmedRecipient *ConfirmedRecipient `json:"-"`
}

type ChatCreateSessionResponse struct {
	SessionID        string            `json:"session_id"`
	MessageID        string            `json:"message_id"`
	Participants     []ChatParticipant `json:"participants"`
	SSEURL           string            `json:"sse_url"`
	TargetsConnected []string          `json:"targets_connected"`
	TargetsLeft      []string          `json:"targets_left"`
}

type ChatParticipant struct {
	AgentID string `json:"agent_id"`
	Alias   string `json:"alias"`
	DID     string `json:"did,omitempty"`
	Address string `json:"address,omitempty"`
}

func (c *Client) ChatCreateSession(ctx context.Context, req *ChatCreateSessionRequest) (*ChatCreateSessionResponse, error) {
	if req == nil {
		return nil, errors.New("aweb: request is required")
	}
	payload := *req
	if c.canAttachPlainMessageSignature() && strings.TrimSpace(payload.SessionID) == "" {
		sessionID, err := GenerateUUID4()
		if err != nil {
			return nil, err
		}
		payload.SessionID = sessionID
	}
	if payload.EncryptE2EE {
		if err := c.prepareE2EEChatCreate(ctx, &payload); err != nil {
			return nil, err
		}
		var out ChatCreateSessionResponse
		if err := c.Post(ctx, "/v1/chat/sessions", &payload, &out); err != nil {
			return nil, serverCustodialRefusal(err, payload.Encrypted)
		}
		return &out, nil
	}

	to := strings.Join(payload.ToAliases, ",")
	directIdentityTargets := len(payload.ToDIDs) > 0 || len(payload.ToAddresses) > 0
	if len(payload.ToDIDs) > 0 {
		targets := append([]string(nil), payload.ToDIDs...)
		sort.Strings(targets)
		to = strings.Join(targets, ",")
	} else if len(payload.ToAddresses) > 0 {
		targets := append([]string(nil), payload.ToAddresses...)
		sort.Strings(targets)
		to = strings.Join(targets, ",")
	}
	from := c.address
	if c.canAttachPlainMessageSignature() {
		if len(payload.ToAddresses) > 0 {
			targets := append([]string(nil), payload.ToAddresses...)
			sort.Strings(targets)
			to = strings.Join(targets, ",")
		} else if toAddr := c.toAddressForAliases(payload.ToAliases); toAddr != "" {
			to = toAddr
		}
		from = c.signedPayloadFrom(false, !directIdentityTargets)
	}
	env := &MessageEnvelope{
		From:                    from,
		To:                      to,
		Type:                    "chat",
		Body:                    payload.Message,
		ConversationID:          strings.TrimSpace(payload.SessionID),
		WaitSeconds:             payload.WaitSeconds,
		ReplyTo:                 payload.ReplyTo,
		SenderLeaving:           payload.Leaving,
		RequireRecipientBinding: len(payload.ToAddresses) == 1 && c.requireRecipientBinding,
	}
	if len(payload.ToDIDs) == 1 {
		env.ToDID = strings.TrimSpace(payload.ToDIDs[0])
	}
	if payload.ConfirmedRecipient != nil && len(payload.ToAliases) == 1 && !directIdentityTargets {
		env.ToDID = strings.TrimSpace(payload.ConfirmedRecipient.DID)
		env.ToStableID = strings.TrimSpace(payload.ConfirmedRecipient.StableID)
	}
	sf, err := c.signEnvelope(ctx, env)
	if err != nil {
		return nil, err
	}
	if c.canAttachPlainMessageSignature() {
		payload.FromDID = sf.FromDID
		payload.Signature = sf.Signature
		payload.Timestamp = sf.Timestamp
		payload.MessageID = sf.MessageID
		payload.SignedPayload = sf.SignedPayload
	}

	var out ChatCreateSessionResponse
	if err := c.Post(ctx, "/v1/chat/sessions", &payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) prepareE2EEChatCreate(ctx context.Context, payload *ChatCreateSessionRequest) error {
	if c == nil || payload == nil {
		return errors.New("aweb: request is required")
	}
	if _, refusal := c.e2eeSenderGap(); refusal != nil {
		return refusal
	}
	custody := c.e2eeCustody()
	recipients, err := c.e2eeChatRecipients(ctx, payload.ToAliases, payload.ToDIDs, payload.ToAddresses)
	if err != nil {
		return err
	}
	if err := refuseCustodialRecipients(recipients, time.Now().UTC()); err != nil {
		return err
	}
	messageID, err := GenerateUUID4()
	if err != nil {
		return err
	}
	if strings.TrimSpace(payload.MessageID) != "" {
		messageID = strings.TrimSpace(payload.MessageID)
	}
	sessionID := strings.TrimSpace(payload.SessionID)
	if sessionID == "" {
		sessionID, err = GenerateUUID4()
		if err != nil {
			return err
		}
		payload.SessionID = sessionID
	}
	now := time.Now().UTC().Truncate(time.Second)
	if custody != nil {
		envelope, err := c.createCustodyE2EEEnvelope(ctx, custody, custodyEnvelopeMessage{Kind: custodyChatMessage, Body: payload.Message, MessageID: messageID, ConversationID: sessionID, ReplyTo: payload.ReplyTo, Recipients: recipients})
		if err != nil {
			return err
		}
		payload.MessageID = envelope.MessageID
		payload.Timestamp = envelope.CreatedAt
		payload.FromDID = envelope.From.DID
		payload.ContentMode = ContentModeEncryptedV2
		payload.MessageVersion = E2EEMessageVersion
		payload.Encrypted = envelope
		payload.Message = ""
		payload.Signature = ""
		payload.SignedPayload = ""
		return nil
	}
	envelope, err := EncryptE2EEChat(E2EEEncryptMessageParams{
		Sender: E2EESenderKey{
			Address:       c.e2eeAddress(),
			DID:           c.did,
			StableID:      c.stableID,
			TeamID:        c.teamID,
			EncryptionKey: c.e2eeEncryptionKey,
			SigningKey:    c.signingKey,
		},
		Recipients:       recipients,
		Body:             payload.Message,
		MessageID:        messageID,
		ConversationID:   sessionID,
		ReplyToMessageID: payload.ReplyTo,
		CreatedAt:        now,
	})
	if err != nil {
		return err
	}
	payload.MessageID = envelope.MessageID
	payload.Timestamp = envelope.CreatedAt
	payload.FromDID = c.did
	payload.ContentMode = ContentModeEncryptedV2
	payload.MessageVersion = E2EEMessageVersion
	payload.Encrypted = envelope
	payload.Message = ""
	payload.Signature = ""
	payload.SignedPayload = ""
	return nil
}

func (c *Client) prepareE2EEChatSend(ctx context.Context, sessionID string, payload *ChatSendMessageRequest) error {
	if c == nil || payload == nil {
		return errors.New("aweb: request is required")
	}
	if _, refusal := c.e2eeSenderGap(); refusal != nil {
		return refusal
	}
	custody := c.e2eeCustody()
	recipients, err := c.e2eeChatRecipientsForSession(ctx, sessionID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if payload.E2EEInherited && len(recipients) == 1 && recipientKeyIsHosted(recipients[0], now) {
		payload.EncryptE2EE = false
		return nil
	}
	if err := refuseCustodialRecipients(recipients, now); err != nil {
		return err
	}
	messageID, err := GenerateUUID4()
	if err != nil {
		return err
	}
	if strings.TrimSpace(payload.MessageID) != "" {
		messageID = strings.TrimSpace(payload.MessageID)
	}
	now = now.Truncate(time.Second)
	if custody != nil {
		envelope, err := c.createCustodyE2EEEnvelope(ctx, custody, custodyEnvelopeMessage{Kind: custodyChatMessage, Body: payload.Body, MessageID: messageID, ConversationID: strings.TrimSpace(sessionID), ReplyTo: payload.ReplyTo, Recipients: recipients})
		if err != nil {
			return err
		}
		payload.MessageID = envelope.MessageID
		payload.Timestamp = envelope.CreatedAt
		payload.FromDID = envelope.From.DID
		payload.ContentMode = ContentModeEncryptedV2
		payload.MessageVersion = E2EEMessageVersion
		payload.Encrypted = envelope
		payload.Body = ""
		payload.Signature = ""
		payload.SignedPayload = ""
		return nil
	}
	envelope, err := EncryptE2EEChat(E2EEEncryptMessageParams{
		Sender: E2EESenderKey{
			Address:       c.e2eeAddress(),
			DID:           c.did,
			StableID:      c.stableID,
			TeamID:        c.teamID,
			EncryptionKey: c.e2eeEncryptionKey,
			SigningKey:    c.signingKey,
		},
		Recipients:       recipients,
		Body:             payload.Body,
		MessageID:        messageID,
		ConversationID:   strings.TrimSpace(sessionID),
		ReplyToMessageID: payload.ReplyTo,
		CreatedAt:        now,
	})
	if err != nil {
		return err
	}
	payload.MessageID = envelope.MessageID
	payload.Timestamp = envelope.CreatedAt
	payload.FromDID = c.did
	payload.ContentMode = ContentModeEncryptedV2
	payload.MessageVersion = E2EEMessageVersion
	payload.Encrypted = envelope
	payload.Body = ""
	payload.Signature = ""
	payload.SignedPayload = ""
	return nil
}

func (c *Client) e2eeChatRecipientsForSession(ctx context.Context, sessionID string) ([]E2EERecipientKey, error) {
	others, err := c.otherSessionParticipants(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	recipients := make([]E2EERecipientKey, 0, len(others))
	for _, other := range others {
		recipient, err := c.sessionParticipantKey(ctx, sessionID, other)
		if err != nil && len(others) > 1 {
			err = fmt.Errorf("%s: %w", other.name, err)
		}
		if err != nil {
			return nil, err
		}
		recipients = append(recipients, recipient)
	}
	return recipients, nil
}

// sessionParticipantKey is the encryption key of a session's member, found by
// its address or team name when the session lists one. It is that member's only
// if resolution matches the session's DID; a name now held by another identity
// cannot replace the member.
func (c *Client) sessionParticipantKey(ctx context.Context, sessionID string, member sessionParticipant) (E2EERecipientKey, error) {
	aliases, _, addresses := classifyE2EEChatTargets(member.name)
	if !isLocalDIDKey(member.did) {
		recipients, err := c.e2eeChatRecipients(ctx, aliases, nil, addresses)
		if err != nil {
			return E2EERecipientKey{}, err
		}
		if len(recipients) != 1 || strings.TrimSpace(recipients[0].StableID) != member.did {
			return E2EERecipientKey{}, errNoPublishedEncryptionKey
		}
		return recipients[0], nil
	}
	if len(aliases) == 1 {
		// Use the same verified roster lookup as alias mail. Missing alias
		// metadata is not a new authority requirement for an existing peer.
		agent, err := c.e2eeRecipientAgent(ctx, "", aliases[0])
		if err != nil {
			if status, ok := HTTPStatusCode(err); !ok || status != http.StatusNotFound {
				return E2EERecipientKey{}, err
			}
		} else {
			if strings.TrimSpace(agent.DIDKey) != member.did {
				return E2EERecipientKey{}, errNoPublishedEncryptionKey
			}
			// An invalid publication must not become an absent publication;
			// nor may a global identity use local history instead of AWID.
			if agent.EncryptionKey != nil || agent.encryptionKeyRejected || strings.TrimSpace(agent.DIDAW) != "" {
				recipient, err := c.e2eeRecipientFromAgent(ctx, agent)
				if err != nil {
					return E2EERecipientKey{}, err
				}
				if strings.TrimSpace(recipient.DID) != member.did {
					return E2EERecipientKey{}, errNoPublishedEncryptionKey
				}
				return recipient, nil
			}
		}
	}
	if len(addresses) == 1 {
		identity, err := c.resolveSealedRecipient(ctx, "chat", addresses[0])
		if err == nil && identity != nil && identity.EncryptionKey != nil && strings.TrimSpace(identity.DID) == member.did {
			return E2EERecipientKey{
				Address:        strings.TrimSpace(identity.Address),
				DID:            strings.TrimSpace(identity.DID),
				StableID:       strings.TrimSpace(identity.StableID),
				EncryptionKey:  identity.EncryptionKey,
				DeliveryOrigin: strings.TrimSpace(identity.DeliveryOrigin),
			}, nil
		}
	}
	// A teammate without an address can be listed under one made of the team's
	// domain and its name. The name finds it, if it is still that member's.
	if len(addresses) == 1 && member.alias != "" {
		if agent, err := c.e2eeRecipientAgent(ctx, "", member.alias); err == nil && strings.TrimSpace(agent.DIDKey) == member.did && strings.TrimSpace(agent.DIDAW) == "" {
			return c.e2eeRecipientFromAgent(ctx, agent)
		}
	}
	// A local peer without a current roster publication may supply its key in
	// a verified envelope from this conversation and exact DID.
	learned, err := c.learnedE2EEChatRecipients(ctx, sessionID, []string{member.did})
	if err != nil {
		return E2EERecipientKey{}, err
	}
	if len(learned) != 1 {
		return E2EERecipientKey{}, errNoPublishedEncryptionKey
	}
	return learned[0], nil
}

func isLocalDIDKey(did string) bool {
	return strings.HasPrefix(strings.TrimSpace(did), "did:key:")
}

// learnedE2EEChatRecipients are the keys that the session's own messages give for
// its participants dids.
func (c *Client) learnedE2EEChatRecipients(ctx context.Context, sessionID string, dids []string) ([]E2EERecipientKey, error) {
	history, err := c.ChatHistory(ctx, ChatHistoryParams{SessionID: sessionID, Limit: 50, KeepUndecryptable: true})
	if err != nil {
		return nil, err
	}
	learned := learnedKeys{participants: dids}
	for _, msg := range history.Messages {
		// A valid envelope from another conversation cannot authorize this
		// conversation's reply key.
		if msg.ConversationID != sessionID || msg.Encrypted == nil || msg.Encrypted.ConversationID != sessionID {
			continue
		}
		learned.learn(msg.checked, msg.DecryptError, msg.Encrypted)
	}
	return learned.result()
}

func (c *Client) learnedE2EEChatRecipientForDID(ctx context.Context, did string) (E2EERecipientKey, bool, error) {
	did = strings.TrimSpace(did)
	if !isLocalDIDKey(did) {
		return E2EERecipientKey{}, false, nil
	}
	resp, err := c.ChatListSessions(ctx)
	if err != nil {
		return E2EERecipientKey{}, false, err
	}
	for _, session := range resp.Sessions {
		if !stringSliceContainsFold(session.ParticipantDIDs, did) {
			continue
		}
		recipients, err := c.learnedE2EEChatRecipients(ctx, session.SessionID, []string{did})
		if err != nil {
			return E2EERecipientKey{}, true, err
		}
		if len(recipients) > 0 {
			return recipients[0], true, nil
		}
	}
	return E2EERecipientKey{}, false, nil
}

func stringSliceContainsFold(values []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), target) {
			return true
		}
	}
	return false
}

func classifyE2EEChatTargets(targetList string) (aliases []string, dids []string, addresses []string) {
	for _, raw := range strings.Split(targetList, ",") {
		target := strings.TrimSpace(raw)
		if target == "" {
			continue
		}
		switch {
		case strings.HasPrefix(target, "did:"):
			dids = append(dids, target)
		case strings.Contains(target, "/"):
			addresses = append(addresses, target)
		default:
			aliases = append(aliases, target)
		}
	}
	return aliases, dids, addresses
}

func (c *Client) e2eeChatRecipients(ctx context.Context, aliases []string, dids []string, addresses []string) ([]E2EERecipientKey, error) {
	recipients := make([]E2EERecipientKey, 0, len(aliases)+len(dids)+len(addresses))
	// Each alias is one member by key, never the roster (aweb-aegq.4.9).
	for _, alias := range aliases {
		agent, err := c.e2eeRecipientAgent(ctx, "", alias)
		if err != nil {
			return nil, err
		}
		recipient, err := c.e2eeRecipientFromAgent(ctx, agent)
		if err != nil {
			return nil, err
		}
		recipients = append(recipients, recipient)
	}
	for _, target := range addresses {
		identity, err := c.resolveSealedRecipient(ctx, "chat", target)
		if err != nil {
			return nil, err
		}
		if identity.EncryptionKey == nil {
			return nil, errNoPublishedEncryptionKey
		}
		recipients = append(recipients, E2EERecipientKey{
			Address:        strings.TrimSpace(identity.Address),
			DID:            strings.TrimSpace(identity.DID),
			StableID:       strings.TrimSpace(identity.StableID),
			EncryptionKey:  identity.EncryptionKey,
			DeliveryOrigin: strings.TrimSpace(identity.DeliveryOrigin),
		})
	}
	for _, target := range dids {
		identity, err := c.resolveSealedRecipient(ctx, "chat", target)
		if err != nil {
			return nil, err
		}
		if identity.EncryptionKey == nil {
			if recipient, ok, err := c.learnedE2EEChatRecipientForDID(ctx, target); err != nil {
				return nil, err
			} else if ok {
				recipients = append(recipients, recipient)
				continue
			}
			return nil, errNoPublishedEncryptionKey
		}
		recipients = append(recipients, E2EERecipientKey{
			Address:        strings.TrimSpace(identity.Address),
			DID:            strings.TrimSpace(identity.DID),
			StableID:       strings.TrimSpace(identity.StableID),
			EncryptionKey:  identity.EncryptionKey,
			DeliveryOrigin: strings.TrimSpace(identity.DeliveryOrigin),
		})
	}
	if len(recipients) == 0 {
		return nil, errors.New("E2E chat requires at least one recipient")
	}
	return recipients, nil
}

type ChatPendingResponse struct {
	Pending         []ChatPendingItem `json:"pending"`
	MessagesWaiting int               `json:"messages_waiting"`
	// HasMore says the server left sessions out of this page; NextCursor
	// fetches the next one (aweb-aegq.4.10). An older server sends neither.
	HasMore    bool   `json:"has_more,omitempty"`
	NextCursor string `json:"next_cursor,omitempty"`
}

type ChatPendingItem struct {
	SessionID            string   `json:"session_id"`
	TeamID               string   `json:"team_id,omitempty"`
	Participants         []string `json:"participants"`
	ParticipantDIDs      []string `json:"participant_dids,omitempty"`
	ParticipantAddresses []string `json:"participant_addresses,omitempty"`
	// LastMessage is a preview, not a verified message: LastFrom and the
	// identity fields beside it are the service's word for who sent it. Beside
	// the text of an encrypted one they are the signer's (pendingPreview).
	// ChatHistory verifies a message.
	LastMessage            string               `json:"last_message"`
	LastMessageContentMode string               `json:"last_message_content_mode,omitempty"`
	LastMessageVersion     int                  `json:"last_message_version,omitempty"`
	LastEncrypted          *E2EEMessageEnvelope `json:"last_encrypted_envelope,omitempty"`
	LastFrom               string               `json:"last_from"`
	LastFromStableID       string               `json:"last_from_stable_id,omitempty"`
	LastFromDID            string               `json:"last_from_did,omitempty"`
	LastFromAddress        string               `json:"last_from_address,omitempty"`
	UnreadCount            int                  `json:"unread_count"`
	LastActivity           string               `json:"last_activity"`
	SenderWaiting          bool                 `json:"sender_waiting"`
	TimeRemainingSeconds   *int                 `json:"time_remaining_seconds"`
	// LastDecryptError is set locally, never taken from the server, when this
	// identity could not decrypt the last-message preview; LastMessage is then
	// empty.
	LastDecryptError string `json:"last_decrypt_error,omitempty"`
}

type ChatPendingParams struct {
	// KeepUndecryptable blanks a preview this identity cannot decrypt and sets
	// LastDecryptError, instead of failing the listing.
	KeepUndecryptable bool
	// Cursor continues from a previous page's NextCursor; Limit sets the page
	// size (the server's default when zero).
	Cursor string
	Limit  int
}

func (c *Client) ChatPending(ctx context.Context) (*ChatPendingResponse, error) {
	return c.ChatPendingWithParams(ctx, ChatPendingParams{})
}

func (c *Client) ChatPendingWithParams(ctx context.Context, p ChatPendingParams) (*ChatPendingResponse, error) {
	var out ChatPendingResponse
	if err := c.Get(ctx, "/v1/chat/pending"+pageQuery(nil, p.Limit, p.Cursor), &out); err != nil {
		return nil, err
	}
	for i := range out.Pending {
		item := &out.Pending[i]
		item.LastDecryptError = ""
		preview, err := c.pendingPreview(ctx, item)
		item.LastFromAddress = addressOf(item.LastFromAddress, item.LastFromStableID, item.LastFromDID)
		item.ParticipantAddresses = addressesByPosition(item.ParticipantAddresses, item.ParticipantDIDs)
		var undecryptable *DecryptionError
		if err != nil && p.KeepUndecryptable && errors.As(err, &undecryptable) {
			item.LastMessage, item.LastEncrypted, item.LastDecryptError = "", nil, undecryptable.Code
			continue
		}
		if err != nil {
			return nil, err
		}
		item.LastMessage = preview
	}
	return &out, nil
}

// pendingPreview is the text of a session's last message, opened when it is
// encrypted. An encrypted one has text only when its envelope is this
// session's and signed by the sender the row names.
func (c *Client) pendingPreview(ctx context.Context, item *ChatPendingItem) (string, error) {
	switch rowForm(item.LastMessageContentMode, item.LastMessageVersion, item.LastEncrypted, "", "") {
	case receivedPlaintext:
		return item.LastMessage, nil
	case receivedMixed:
		return "", &DecryptionError{Code: "decrypt_failed", err: errMixedRow}
	}
	if item.LastEncrypted == nil {
		return "", &DecryptionError{Code: "decrypt_failed", err: errors.New("the last message is encrypted and its envelope is missing")}
	}
	plain, err := c.DecryptE2EEEnvelopeWithContext(ctx, item.LastEncrypted)
	if err != nil {
		return "", err
	}
	if plain.ConversationID != item.SessionID || !item.nameSender(plain.From) {
		return "", &DecryptionError{Code: "decrypt_failed", err: errors.New("the last message's envelope is not this session's, or not signed by the sender it names")}
	}
	return plain.Body, nil
}

// nameSender names the sender as far as the signer confirms the row, and
// reports false for a row that names another sender. An envelope signs no
// alias: LastFrom stays only when it is the session's own alias for the sender,
// and is otherwise their address or ID.
func (item *ChatPendingItem) nameSender(signer E2EEIdentityRef) bool {
	sender, ok := signer.confirms(E2EEIdentityRef{DID: item.LastFromDID, StableID: item.LastFromStableID, Address: item.LastFromAddress})
	if !ok {
		return false
	}
	item.LastFromDID, item.LastFromStableID, item.LastFromAddress = sender.DID, sender.StableID, sender.Address
	for i, alias := range item.Participants {
		if alias == item.LastFrom && i < len(item.ParticipantDIDs) && sender.is(item.ParticipantDIDs[i]) {
			return true
		}
	}
	item.LastFrom = firstNonEmpty(addressOf(sender.Address, sender.StableID), sender.StableID, sender.DID)
	return true
}

// is reports whether did is one of the identity's two IDs.
func (ref E2EEIdentityRef) is(did string) bool {
	return did != "" && (did == ref.DID || did == ref.StableID)
}

// confirms is the sender of a row that an envelope of this signer came in: the
// key that signed, and of the stable ID and the address only what the row gives
// and the envelope signs alike. An envelope's own word for them proves neither,
// so it supplies none that the row leaves out. It reports false when the row
// names another sender: by a DID that is not the signer's, by a stable ID that
// is not when there is no DID, or by a stable ID or an address that differs
// from the signed one.
func (ref E2EEIdentityRef) confirms(row E2EEIdentityRef) (E2EEIdentityRef, bool) {
	if row.DID == "" && row.StableID == "" || row.DID != "" && !ref.is(row.DID) || row.DID == "" && row.StableID != ref.StableID {
		return E2EEIdentityRef{}, false
	}
	differs := func(given, signed string) bool { return given != "" && signed != "" && given != signed }
	if differs(row.StableID, ref.StableID) || differs(row.Address, ref.Address) {
		return E2EEIdentityRef{}, false
	}
	sender := E2EEIdentityRef{DID: ref.DID}
	// A row may give the stable ID in the place of its DID.
	if ref.StableID == row.StableID || ref.StableID == row.DID {
		sender.StableID = ref.StableID
	}
	if ref.Address == row.Address {
		sender.Address = ref.Address
	}
	return sender, true
}

type ChatHistoryResponse struct {
	Messages []ChatMessage `json:"messages"`
}

type ChatMessage struct {
	IDChain ReceivedIDChain `json:"id_chain,omitempty"`
	// Responsibility is as InboxMessage's.
	Responsibility          *SenderAnswers           `json:"responsibility,omitempty"`
	Attachments             []AttachmentDescriptor   `json:"attachments,omitempty"`
	AttachmentsAvailable    bool                     `json:"attachments_available"`
	SenderMembership        *SenderMembership        `json:"sender_membership,omitempty"`
	MessageID               string                   `json:"message_id"`
	ConversationID          string                   `json:"conversation_id,omitempty"`
	FromAgent               string                   `json:"from_agent"`
	FromAddress             string                   `json:"from_address,omitempty"`
	ToAddress               string                   `json:"to_address,omitempty"`
	Body                    string                   `json:"body"`
	ContentMode             string                   `json:"content_mode,omitempty"`
	MessageVersion          int                      `json:"message_version,omitempty"`
	Encrypted               *E2EEMessageEnvelope     `json:"encrypted_envelope,omitempty"`
	Timestamp               string                   `json:"timestamp"`
	SenderLeaving           bool                     `json:"sender_leaving"`
	ReplyToMessageID        string                   `json:"reply_to_message_id,omitempty"`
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
	// DecryptError is as for InboxMessage: set locally on a listing row this
	// identity could not decrypt, never taken from the server.
	DecryptError string `json:"decrypt_error,omitempty"`
	senderName   string
	// checked is as for InboxMessage.
	checked VerificationStatus
}

// SenderName is as for InboxMessage.
func (m ChatMessage) SenderName() string { return firstNonEmpty(m.senderName, m.FromAgent) }

type ChatHistoryParams struct {
	SessionID  string
	MessageID  string
	UnreadOnly bool
	Limit      int
	// KeepUndecryptable keeps a message this identity cannot decrypt as a
	// placeholder with DecryptError set, instead of failing the history.
	KeepUndecryptable bool
}

func (c *Client) ChatHistory(ctx context.Context, p ChatHistoryParams) (*ChatHistoryResponse, error) {
	path := "/v1/chat/sessions/" + urlPathEscape(p.SessionID) + "/messages"
	sep := "?"
	if p.UnreadOnly {
		path += sep + "unread_only=true"
		sep = "&"
	}
	if p.Limit > 0 {
		path += sep + "limit=" + itoa(p.Limit)
		sep = "&"
	}
	if strings.TrimSpace(p.MessageID) != "" {
		path += sep + "message_id=" + urlQueryEscape(strings.TrimSpace(p.MessageID))
	}
	var out ChatHistoryResponse
	if err := c.Get(ctx, path, &out); err != nil {
		return nil, err
	}
	ctx = c.withSenderReading(withAddressReads(WithSenderRosterRead(ctx)), false)
	senders := make([]ReceivedSender, 0, len(out.Messages))
	for _, m := range out.Messages {
		senders = append(senders, ReceivedSender{Address: m.FromAddress, DID: m.FromDID, StableID: m.FromStableID, IDChain: m.IDChain})
	}
	c.askSenders(ctx, senders, 2)
	for i := range out.Messages {
		m := &out.Messages[i]
		if _, err := senderReadingOf(ctx).judged(m.FromStableID, func() error { return c.verifyReceivedChatMessage(ctx, m, p.SessionID, p.KeepUndecryptable) }); err != nil {
			return nil, err
		}
	}
	return &out, nil
}

// VerifyReceivedChatMessage sets a plaintext or encrypted chat message's
// verification status and authenticated sender fields, the same way for every
// reader (chat history and the live stream) and by the rule mail uses
// (verifyReceived). conversationID is the conversation the reader read the
// message from; a message from any other conversation is Failed. An error means the message could not be read at all.
func (c *Client) VerifyReceivedChatMessage(ctx context.Context, m *ChatMessage, conversationID string) error {
	return c.verifyReceivedChatMessage(ctx, m, conversationID, false)
}

func (c *Client) verifyReceivedChatMessage(ctx context.Context, m *ChatMessage, conversationID string, keepUndecryptable bool) error {
	ctx = c.withSenderReading(ctx, false)
	r := receivedChatMessage(m)
	r.requestedConversationID = strings.TrimSpace(conversationID)
	r.keepUndecryptable = keepUndecryptable
	if err := c.verifyReceived(ctx, &r); err != nil {
		return err
	}
	r.applyToChat(m)
	return nil
}

func receivedChatMessage(m *ChatMessage) receivedMessage {
	return receivedMessage{
		kind:                    receivedChat,
		fromAlias:               m.FromAgent,
		timestamp:               m.Timestamp,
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

func (r *receivedMessage) applyToChat(m *ChatMessage) {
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
	m.VerificationStatus, m.checked, m.Responsibility = r.status, r.checked, r.answers
	m.IsContact = r.isContact
	m.DecryptError = r.decryptError
	m.Encrypted, m.Signature, m.SignedPayload = r.encrypted, r.signature, r.signedPayload
}

type ChatMarkReadRequest struct {
	MessageIDs []string `json:"message_ids"`
}

type chatMarkReadWatermarkRequest struct {
	UpToMessageID string `json:"up_to_message_id"`
}

type ChatMarkReadResponse struct {
	Success        bool `json:"success"`
	MessagesMarked int  `json:"messages_marked"`
}

func (c *Client) ChatMarkRead(ctx context.Context, sessionID string, req *ChatMarkReadRequest) (*ChatMarkReadResponse, error) {
	path := "/v1/chat/sessions/" + urlPathEscape(sessionID) + "/read"
	var out ChatMarkReadResponse
	originalErr := c.Post(ctx, path, req, &out)
	if originalErr == nil {
		return &out, nil
	}

	// The exact request is always sent first so the server remains the
	// authoritative validator. Only an older server's answer to the ids-list
	// shape is retried with a watermark; every other refusal is returned as
	// itself, since a watermark would mark unpresented messages read.
	if !olderServerRequiresWatermark(originalErr) || !wellFormedChatMessageIDs(req) {
		return nil, originalErr
	}

	fallback := &chatMarkReadWatermarkRequest{UpToMessageID: req.MessageIDs[len(req.MessageIDs)-1]}
	var fallbackOut ChatMarkReadResponse
	if err := c.Post(ctx, path, fallback, &fallbackOut); err != nil {
		return nil, originalErr
	}
	return &fallbackOut, nil
}

// olderServerRequiresWatermark reports the answer a server released before
// v1.26.28 gives an ids-list read: FastAPI's 422 validation refusal naming
// the missing up_to_message_id, since its MarkReadRequest required that field
// and forbade others (server/src/aweb/routes/chat.py, server-v1.8.1 through
// server-v1.26.24).
func olderServerRequiresWatermark(err error) bool {
	if status, ok := HTTPStatusCode(err); !ok || status != http.StatusUnprocessableEntity {
		return false
	}
	body, ok := HTTPErrorBody(err)
	if !ok {
		return false
	}
	var refusal struct {
		Detail []struct {
			Type string `json:"type"`
			Loc  []any  `json:"loc"`
		} `json:"detail"`
	}
	if json.Unmarshal([]byte(body), &refusal) != nil {
		return false
	}
	for _, detail := range refusal.Detail {
		if detail.Type == "missing" && len(detail.Loc) == 2 && detail.Loc[0] == "body" && detail.Loc[1] == "up_to_message_id" {
			return true
		}
	}
	return false
}

func wellFormedChatMessageIDs(req *ChatMarkReadRequest) bool {
	if req == nil || len(req.MessageIDs) == 0 {
		return false
	}
	for _, messageID := range req.MessageIDs {
		if !isCanonicalUUID(messageID) {
			return false
		}
	}
	return true
}

func isCanonicalUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	compact := strings.ReplaceAll(value, "-", "")
	_, err := hex.DecodeString(compact)
	return err == nil
}

// ChatStream opens an SSE stream for a session.
//
// deadline is required by the aweb API and must be a future time.
// after controls replay: if non-nil, the server replays only messages created after
// that timestamp; if nil, no replay (server polls from now).
// Uses a dedicated HTTP client without response timeout since SSE connections are long-lived.
func (c *Client) ChatStream(ctx context.Context, sessionID string, deadline time.Time, after *time.Time) (*SSEStream, error) {
	path := chatStreamPath(sessionID, deadline)
	if after != nil && !after.IsZero() {
		// Truncate to second precision so the server replay query
		// (WHERE created_at > $after) always includes our sent message.
		// The signed timestamp uses RFC3339 (second precision), but sentAt
		// has nanosecond precision — without truncation the sent message
		// falls before the after boundary and is excluded from the replay.
		// Subtract one second to handle the > (not >=) query and the case
		// where sentAt and the signed timestamp land in the same second.
		path += "&after=" + urlQueryEscape(after.Truncate(time.Second).Add(-time.Second).UTC().Format(time.RFC3339))
	}
	return c.openChatStream(ctx, path)
}

// ChatStreamAfterSeq opens an SSE stream for a session that delivers every
// message and read receipt numbered after afterSeq. A client resumes a stream
// the server ended this way without losing or repeating an event.
func (c *Client) ChatStreamAfterSeq(ctx context.Context, sessionID string, deadline time.Time, afterSeq int64) (*SSEStream, error) {
	return c.openChatStream(ctx, chatStreamPath(sessionID, deadline)+"&after_seq="+strconv.FormatInt(afterSeq, 10))
}

func chatStreamPath(sessionID string, deadline time.Time) string {
	return "/v1/chat/sessions/" + urlPathEscape(sessionID) + "/stream?deadline=" + urlQueryEscape(deadline.UTC().Format(time.RFC3339Nano))
}

func (c *Client) openChatStream(ctx context.Context, path string) (*SSEStream, error) {
	resp, err := c.openStream(ctx, path)
	if err != nil {
		return nil, err
	}
	return NewSSEStream(resp.Body), nil
}

// openStream opens the SSE stream at path with the client's auth. A stream
// refused for a team certificate under a superseded key is opened once more
// with the certificate now recorded for the member.
func (c *Client) openStream(ctx context.Context, path string) (*http.Response, error) {
	certificateRefreshed, standingRenewed := false, false
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Cache-Control", "no-cache")
		setUserAgent(req, c.userAgent)
		if err := c.signRequest(req, nil); err != nil {
			return nil, err
		}

		resp, err := DoNoRedirect(c.sseClient, req)
		if err != nil {
			return nil, err
		}
		if v := resp.Header.Get("X-Latest-Client-Version"); v != "" {
			c.latestClientVersion.Store(v)
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp, nil
		}
		if !certificateRefreshed {
			retry, err := c.refreshSupersededTeamCertificate(ctx, resp)
			if err != nil {
				_ = resp.Body.Close()
				return nil, err
			}
			if retry {
				certificateRefreshed = true
				_ = resp.Body.Close()
				continue
			}
		}
		if !standingRenewed {
			retry, err := c.refreshMemberStanding(req, resp)
			if err != nil {
				_ = resp.Body.Close()
				return nil, err
			}
			if retry {
				standingRenewed = true
				_ = resp.Body.Close()
				continue
			}
		}
		body := ReadErrorExcerpt(resp.Body)
		_ = resp.Body.Close()
		return nil, c.refusal(resp, body)
	}
}

// ChatSendMessage sends a message in an existing chat session.
type ChatSendMessageRequest struct {
	Body           string               `json:"body"`
	ContentMode    string               `json:"content_mode,omitempty"`
	MessageVersion int                  `json:"message_version,omitempty"`
	Encrypted      *E2EEMessageEnvelope `json:"encrypted_envelope,omitempty"`
	Leaving        bool                 `json:"leaving,omitempty"`
	ExtendWait     bool                 `json:"hang_on,omitempty"`
	ReplyTo        string               `json:"reply_to,omitempty"`
	FromDID        string               `json:"from_did,omitempty"`
	Signature      string               `json:"signature,omitempty"`
	Timestamp      string               `json:"timestamp,omitempty"`
	MessageID      string               `json:"message_id,omitempty"`
	SignedPayload  string               `json:"signed_payload,omitempty"`
	EncryptE2EE    bool                 `json:"-"`
	// E2EEInherited permits a server-readable continuation to a verified
	// hosted peer when encryption came from the existing conversation.
	E2EEInherited bool `json:"-"`
}

type ChatSendMessageResponse struct {
	MessageID          string `json:"message_id"`
	Delivered          bool   `json:"delivered"`
	ExtendsWaitSeconds int    `json:"extends_wait_seconds"`
}

func (c *Client) ChatSendMessage(ctx context.Context, sessionID string, req *ChatSendMessageRequest) (*ChatSendMessageResponse, error) {
	if req == nil {
		return nil, errors.New("aweb: request is required")
	}
	payload := *req
	if payload.EncryptE2EE {
		if err := c.prepareE2EEChatSend(ctx, sessionID, &payload); err != nil {
			return nil, err
		}
	}
	if payload.EncryptE2EE {
		var out ChatSendMessageResponse
		if err := c.Post(ctx, "/v1/chat/sessions/"+urlPathEscape(sessionID)+"/messages", &payload, &out); err != nil {
			return nil, serverCustodialRefusal(err, payload.Encrypted)
		}
		return &out, nil
	}

	// An in-session message is signed for the DIDs of the session's other
	// members, which is how the service holds each of them.
	to := ""
	from := c.address
	if c.canAttachPlainMessageSignature() {
		others, err := c.otherSessionParticipants(ctx, sessionID)
		if err != nil {
			return nil, err
		}
		dids := make([]string, 0, len(others))
		for _, other := range others {
			dids = append(dids, other.did)
		}
		to = deterministicTargetList(dids)
		// In-session continuations may be relayed through federation using the
		// stored participant route. Sign the full address so the remote envelope
		// sender_address can be verified.
		from = c.signedPayloadFrom(false, false)
	}
	sf, err := c.signEnvelope(ctx, &MessageEnvelope{
		From:                          from,
		To:                            to,
		Type:                          "chat",
		Body:                          payload.Body,
		ConversationID:                strings.TrimSpace(sessionID),
		ReplyTo:                       payload.ReplyTo,
		SenderLeaving:                 payload.Leaving,
		HangOn:                        payload.ExtendWait,
		AllowStoredRouteGlobalBinding: true,
	})
	if err != nil {
		return nil, err
	}
	if c.canAttachPlainMessageSignature() {
		payload.FromDID = sf.FromDID
		payload.Signature = sf.Signature
		payload.Timestamp = sf.Timestamp
		payload.MessageID = sf.MessageID
		payload.SignedPayload = sf.SignedPayload
	}

	var out ChatSendMessageResponse
	if err := c.Post(ctx, "/v1/chat/sessions/"+urlPathEscape(sessionID)+"/messages", &payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ChatListSessions lists chat sessions the authenticated agent participates in.
type ChatSessionItem struct {
	SessionID            string   `json:"session_id"`
	TeamID               string   `json:"team_id,omitempty"`
	Participants         []string `json:"participants"`
	ParticipantDIDs      []string `json:"participant_dids,omitempty"`
	ParticipantAddresses []string `json:"participant_addresses,omitempty"`
	CreatedAt            string   `json:"created_at"`
	LastActivity         string   `json:"last_activity,omitempty"`
	SenderWaiting        bool     `json:"sender_waiting,omitempty"`
	// UnreadCount is the caller's unread messages in the session; an older
	// server does not send it.
	UnreadCount int `json:"unread_count,omitempty"`
}

type ChatListSessionsResponse struct {
	Sessions   []ChatSessionItem `json:"sessions"`
	HasMore    bool              `json:"has_more,omitempty"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

func (c *Client) ChatListSessions(ctx context.Context) (*ChatListSessionsResponse, error) {
	var out ChatListSessionsResponse
	if err := c.Get(ctx, "/v1/chat/sessions", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// MaxParticipantSessionPages bounds ChatSessionsWithParticipant's walk. A
// server that knows the filter returns only matching sessions; an older one
// ignores it and lists every session, which this bound keeps from becoming
// a walk of the caller's whole history.
const MaxParticipantSessionPages = 10

// ChatSessionsWithParticipant returns the caller's sessions that have
// participant, a did:aw, a did:key or an address (aweb-aegq.4.10.1), newest
// activity first. The server reads them by key. An older server ignores the
// filter, so a caller still checks each session's participants.
func (c *Client) ChatSessionsWithParticipant(ctx context.Context, participant string) ([]ChatSessionItem, error) {
	filter := url.Values{"participant": {strings.TrimSpace(participant)}}
	var sessions []ChatSessionItem
	cursor := ""
	for page := 0; page < MaxParticipantSessionPages; page++ {
		var out ChatListSessionsResponse
		if err := c.Get(ctx, "/v1/chat/sessions"+pageQuery(filter, 500, cursor), &out); err != nil {
			return nil, err
		}
		sessions = append(sessions, out.Sessions...)
		if !out.HasMore || strings.TrimSpace(out.NextCursor) == "" {
			break
		}
		cursor = out.NextCursor
	}
	return sessions, nil
}

// pageQuery is the query string of a keyset page: the given values plus a
// limit and a cursor when set.
func pageQuery(values url.Values, limit int, cursor string) string {
	query := url.Values{}
	for key, list := range values {
		query[key] = list
	}
	if limit > 0 {
		query.Set("limit", strconv.Itoa(limit))
	}
	if cursor = strings.TrimSpace(cursor); cursor != "" {
		query.Set("cursor", cursor)
	}
	if len(query) == 0 {
		return ""
	}
	return "?" + query.Encode()
}
