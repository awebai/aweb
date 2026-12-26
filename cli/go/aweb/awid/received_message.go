package awid

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// receivedKind is the signed envelope type of a received message. It decides
// which displayed fields the signature covers.
type receivedKind string

const (
	receivedMail receivedKind = "mail"
	receivedChat receivedKind = "chat"
)

// receivedMessage is one received mail or chat message as the reader sees it.
// verifyReceived checks it by one rule for both kinds; the first group of
// fields is read, the second is set from what verification authenticated.
type receivedMessage struct {
	kind receivedKind
	// fromAlias is the row's name for the sender.
	fromAlias string
	toAlias   string
	priority  MessagePriority
	timestamp string
	// receivedAt is a mail row's own created_at, the service's receipt time.
	receivedAt string
	// authenticatedSenderRead is a read through the server-authorized sender
	// view: the reader may be the message's author.
	authenticatedSenderRead bool
	messageID               string
	conversationID          string
	// requestedConversationID is the conversation the reader asked for, when
	// it read one: a message is shown there only if it belongs to it.
	requestedConversationID string
	// keepUndecryptable makes a listing keep a message this identity cannot
	// decrypt as a placeholder instead of failing the whole read.
	keepUndecryptable bool
	contentMode       string
	messageVersion    int
	encrypted         *E2EEMessageEnvelope
	// Only the authenticated managed mail reader can supply this projection.
	providerDecryptable     *bool
	signature               string
	signingKeyID            string
	signedPayload           string
	senderMembership        *SenderMembership
	rotationAnnouncement    *RotationAnnouncement
	replacementAnnouncement *ReplacementAnnouncement
	// idChain is the ID chain the row presents for its sender, unverified.
	idChain map[string]any

	subject      string
	body         string
	fromDID      string
	toDID        string
	fromStableID string
	toStableID   string
	fromAddress  string
	toAddress    string
	// signedFrom is the name or address that the message signs for its
	// sender, empty when it signs none.
	signedFrom string
	// claimsAnotherID: the message signs another stable ID than its row gives.
	claimsAnotherID bool
	// senderName and shownAddress are the sender as this reader is shown them.
	senderName, shownAddress string
	attachments              []AttachmentDescriptor
	attachmentsAvailable     bool
	status                   VerificationStatus
	// checked is status for whoever takes the sender's key (senderKey), and
	// Failed when marks.keyRefused.
	checked VerificationStatus
	marks   senderMarks
	// answers is who answers for the sender, nil where nobody was asked.
	answers *SenderAnswers
	// waitsFor is the failed lookup that the message waits for, or nil.
	waitsFor  *DomainLookupError
	isContact *bool
	// decryptError is the local DecryptionError code of a kept placeholder.
	decryptError string
}

// receivedForm is what a row is. A message is signed in exactly one way: a
// plaintext one by the signature over its displayed fields, an encrypted one
// by its envelope. The service stores no other row, so a row that carries
// both forms is refused.
type receivedForm int

const (
	receivedPlaintext receivedForm = iota
	receivedEncrypted
	receivedMixed
)

func (r *receivedMessage) form() receivedForm {
	return rowForm(r.contentMode, r.messageVersion, r.encrypted, r.signedPayload, r.signature)
}

// rowForm reads a row's form from how the service presents it. Any encrypted
// marker makes the row encrypted or nothing: its mode must then be the
// encrypted one, and it carries no plaintext signature of its own.
func rowForm(contentMode string, messageVersion int, envelope *E2EEMessageEnvelope, signedPayload, signature string) receivedForm {
	switch {
	case !StoredRowEncrypted(contentMode, messageVersion, envelope):
		return receivedPlaintext
	case contentMode == ContentModeEncryptedV2 && signedPayload == "" && signature == "":
		return receivedEncrypted
	default:
		return receivedMixed
	}
}

// verifyReceived sets a received message's verification status and its
// authenticated sender and recipient fields. In order: a message read from a
// conversation must belong to it; the displayed fields
// must be the signed ones before signed metadata is projected over them.
// For encrypted mail and chat, the envelope and its identifiers must verify
// before using locally decrypted content or a managed bridge's opened mail.
// The message is bound to its signed recipient, and only then is the sender's trust looked
// up, so a message signed for someone else never reaches the roster or the
// pin store. An error means the message could not be read at all.
func (c *Client) verifyReceived(ctx context.Context, r *receivedMessage) error {
	r.attachments = nil
	r.attachmentsAvailable = true
	binding := ReceivedSenderBinding{ProjectedDID: r.fromDID}
	rowStableID, rowAddress := r.fromStableID, r.fromAddress
	proof, err := c.receivedProof(ctx, r)
	if err != nil {
		return err
	}
	binding.TeamID = proof.teamID
	// The one place a received message gets its status: what its own
	// signature proves, then who its sender is to this reader.
	status := proof.status
	if !proof.settled {
		status = c.senderAnswers(ctx, r, c.receivedSenderStatus(ctx, r, status, binding))
	}
	if !status.Trusted() {
		// A claim that is not confirmed is not shown: the row's word is.
		r.fromStableID, r.fromAddress = rowStableID, rowAddress
	}
	r.status, r.checked = status, status
	if !r.marks.nothingUnread {
		r.waitsFor = c.waitsForLookup(r)
	}
	r.checked = r.checkedAs(status)
	r.show(c.readerTeam())
	return nil
}

// checkedAs is status for whoever would encrypt to the key that the message
// carries: nothing is when it was refused, and nothing yet when the sender's home
// could not be asked for it.
func (r *receivedMessage) checkedAs(status VerificationStatus) VerificationStatus {
	switch {
	case r.marks.keyRefused:
		return Failed
	case r.marks.keyWaits && status.Trusted():
		return VerificationStale
	}
	return status
}

// show sets the name and the address that a reader of readerTeam is shown for
// the sender: no address without a permanent ID.
func (r *receivedMessage) show(readerTeam string) {
	r.senderName = r.senderMembership.senderName(r.fromAlias, readerTeam)
	ids := []string{r.fromStableID, r.fromDID}
	if r.senderMembership != nil {
		ids = append(ids, r.senderMembership.MemberDIDAW)
	}
	r.shownAddress = addressOf(r.fromAddress, ids...)
	if !hasPermanentID(ids...) {
		// A contact is found by its address, and this sender has none.
		r.isContact = nil
	}
}

// receivedProof is what a row's own signature proves, before any question of
// who its sender is to this reader. settled says the row failed in a way no
// sender lookup can change: it is shown as failed, and nothing is looked up.
type receivedProof struct {
	status  VerificationStatus
	teamID  string
	settled bool
}

var receivedRefused = receivedProof{status: Failed, settled: true}

// receivedProof checks a row by its form: a plaintext row by the signature
// over its displayed fields, an encrypted row by its envelope. It sets the
// row's content and signed identifiers, never its status.
func (c *Client) receivedProof(ctx context.Context, r *receivedMessage) (receivedProof, error) {
	form := r.form()
	if form == receivedMixed {
		// Neither opened nor read by its signed payload, whatever else the row
		// says. Like any row that cannot be decrypted, it fails the read of
		// that one message and is an empty placeholder in a listing.
		if !r.keepUndecryptable {
			return receivedRefused, &DecryptionError{Code: "decrypt_failed", err: errMixedRow}
		}
		r.withhold()
		r.decryptError = "decrypt_failed"
		return receivedRefused, nil
	}
	if r.requestedConversationID != "" {
		// A message read from a conversation is checked against that
		// conversation, not only the one its row names: a row from another
		// conversation is a replay, however it is signed. A server that
		// names no conversation in the row leaves the requested one.
		if r.conversationID == "" {
			r.conversationID = r.requestedConversationID
		} else if r.conversationID != r.requestedConversationID {
			if form == receivedEncrypted {
				r.withhold()
			}
			return receivedRefused, nil
		}
	}
	if form == receivedEncrypted {
		from, ok, err := c.decryptReceived(ctx, r)
		var undecryptable *DecryptionError
		if err != nil && r.keepUndecryptable && errors.As(err, &undecryptable) {
			r.keepAsUndecryptable(undecryptable.Code)
			return receivedRefused, nil
		}
		if err != nil {
			return receivedRefused, err
		}
		if !ok {
			r.withhold()
			return receivedRefused, nil
		}
		// The v2 envelope signature was verified before decrypting.
		if !r.claimSender(from) {
			return receivedProof{status: IdentityMismatch, settled: true}, nil
		}
		return receivedProof{status: Verified, teamID: from.TeamID}, nil
	}
	if r.signedPayload != "" && !c.receivedDisplayMatches(r) {
		// Preserve the observed response so a mismatch cannot be hidden by
		// metadata overlay or subsequently promoted by trust normalization.
		return receivedRefused, nil
	}
	r.applySignedMetadata()
	status := r.signatureStatus()
	if status.Trusted() && r.claimsAnotherID {
		return receivedProof{status: IdentityMismatch, settled: true}, nil
	}
	return receivedProof{status: status}, nil
}

var errMixedRow = errors.New("the message carries both an encrypted and a plaintext form, so it is refused")

func (c *Client) receivedDisplayMatches(r *receivedMessage) bool {
	if r.kind == receivedMail {
		return c.signedMailDisplayMatches(r.signedPayload, map[string]string{
			"type": string(receivedMail), "body": r.body, "subject": r.subject,
			"message_id": r.messageID, "conversation_id": r.conversationID,
			"from_did": r.fromDID, "to_did": r.toDID,
		}, r.authenticatedSenderRead)
	}
	return signedChatDisplayMatches(r.signedPayload, chatDisplay{
		Body:           r.body,
		MessageID:      r.messageID,
		ConversationID: r.conversationID,
		FromDID:        r.fromDID,
		ToDID:          r.toDID,
	})
}

// keepAsUndecryptable leaves a row that this identity could not decrypt with
// its identifiers and position but no content, no attachments and no verified
// sender, so it can be neither read nor acted on.
func (r *receivedMessage) keepAsUndecryptable(code string) {
	r.clearContent()
	r.decryptError = code
}

// withhold empties a row with an encrypted marker that is refused: a row of
// both forms, or one whose envelope is not this message's. It shows neither
// text nor envelope nor signature.
func (r *receivedMessage) withhold() {
	r.clearContent()
	r.encrypted, r.signature, r.signedPayload = nil, "", ""
}

func (r *receivedMessage) clearContent() {
	r.subject, r.body = "", ""
	r.attachments, r.attachmentsAvailable = nil, false
	r.isContact = nil
}

// decryptReceived obtains readable encrypted content, its signed recipient and
// the sender its envelope claims, and reports whether the envelope is this
// message's.
func (c *Client) decryptReceived(ctx context.Context, r *receivedMessage) (E2EEIdentityRef, bool, error) {
	if r.providerDecryptable != nil {
		from, verified := c.verifyProviderOpenedMail(r)
		return from, verified, nil
	}
	if r.encrypted == nil {
		return E2EEIdentityRef{}, false, fmt.Errorf("encrypted %s message is missing its encrypted envelope", r.kind)
	}
	plain, err := c.DecryptE2EEEnvelopeWithContext(ctx, r.encrypted)
	if err != nil {
		return E2EEIdentityRef{}, false, err
	}
	if r.messageID != plain.MessageID || r.conversationID != plain.ConversationID {
		return E2EEIdentityRef{}, false, nil
	}
	if r.kind == receivedMail {
		r.subject = plain.Subject
	}
	r.body = plain.Body
	r.attachments, r.attachmentsAvailable = DecodeAttachmentContent(plain.Attachments)
	r.applySignedRecipient(plain.Recipients)
	return plain.From, true, nil
}

// The provider attests that it opened the displayed body under the hosted
// recipient key. The envelope independently authenticates the original sender
// and binds that encrypted message to the gateway and requested conversation.
func (c *Client) verifyProviderOpenedMail(r *receivedMessage) (E2EEIdentityRef, bool) {
	r.attachmentsAvailable = false
	envelope := r.encrypted
	if !*r.providerDecryptable || r.contentMode != ContentModeEncryptedV2 ||
		verifyE2EEMessageEnvelope(envelope) != nil || envelope.Kind != string(receivedMail) ||
		envelope.MessageID == "" || envelope.MessageID != r.messageID ||
		envelope.ConversationID != r.requestedConversationID || len(envelope.Recipients) != 1 {
		return E2EEIdentityRef{}, false
	}
	recipient := envelope.Recipients[0]
	if c.stableID == "" || recipient.StableID != c.stableID || strings.TrimSpace(recipient.DID) == "" {
		return E2EEIdentityRef{}, false
	}
	r.applySignedRecipient([]E2EEIdentityRef{{
		DID: recipient.DID, StableID: recipient.StableID, Address: recipient.Address,
	}})
	return envelope.From, true
}

// claimSender takes the sender an envelope claims, and reports false, taking
// only the key that signed, when the row names another. What the row leaves out
// stays a claim for the sender's checks: a row has no stable ID for a key that its
// owner has rotated away, and the registry then confirms it.
func (r *receivedMessage) claimSender(from E2EEIdentityRef) bool {
	row := E2EEIdentityRef{DID: r.fromDID, StableID: r.fromStableID}
	// A member name in the place of the address gives none.
	if strings.Contains(r.fromAddress, "/") {
		row.Address = r.fromAddress
	}
	_, ok := from.confirms(row)
	r.fromDID = from.DID
	if !ok {
		return false
	}
	r.fromStableID, r.signedFrom = from.StableID, from.Address
	// An authenticated empty address is meaningful; never retain a projected
	// alias/address here. Server-attested membership remains separate.
	r.fromAddress = from.Address
	return true
}

// applySignedRecipient binds the message to its recipient when the envelope
// has a single one.
func (r *receivedMessage) applySignedRecipient(recipients []E2EEIdentityRef) {
	if len(recipients) == 1 {
		recipient := recipients[0]
		r.toDID = strings.TrimSpace(recipient.DID)
		r.toStableID = strings.TrimSpace(recipient.StableID)
		if address := strings.TrimSpace(recipient.Address); address != "" {
			r.toAddress = address
		}
	}
}

func (r *receivedMessage) applySignedMetadata() {
	meta, ok := parseSignedEnvelopeMetadata(r.signedPayload)
	if !ok {
		return
	}
	if meta.FromDID != "" {
		r.fromDID = meta.FromDID
	}
	if meta.ToDID != "" {
		r.toDID = meta.ToDID
	}
	// The row has no stable ID for a key that its owner has rotated away.
	if r.fromStableID == "" {
		r.fromStableID = meta.FromStableID
	}
	r.claimsAnotherID = meta.FromStableID != "" && meta.FromStableID != r.fromStableID
	if r.toStableID == "" {
		r.toStableID = meta.ToStableID
	}
	r.signedFrom = meta.From
	// A signed member name is not a public address. Preserve an explicit
	// server projection; only suppress alias-to-address fallback.
	stableAlias := strings.HasPrefix(meta.FromStableID, "did:aw:") && !strings.Contains(meta.From, "/")
	if r.fromAddress == "" && meta.From != "" && !stableAlias {
		r.fromAddress = meta.From
	}
	if r.toAddress == "" && meta.To != "" {
		r.toAddress = meta.To
	}
}

func (r *receivedMessage) signatureStatus() VerificationStatus {
	if r.signedPayload != "" {
		status := signatureVerdict(VerifySignedPayload(r.signedPayload, r.signature, r.fromDID, r.signingKeyID))
		if status == Verified {
			status = SignedPayloadConversationStatus(r.signedPayload, r.conversationID)
		}
		return status
	}
	from := r.fromAlias
	if r.fromAddress != "" {
		from = r.fromAddress
	}
	r.signedFrom = from
	to := r.toAlias
	if r.toAddress != "" {
		to = r.toAddress
	}
	env := &MessageEnvelope{
		From:           from,
		FromDID:        r.fromDID,
		To:             to,
		ToDID:          r.toDID,
		Type:           string(r.kind),
		Priority:       signedMailPriority(r.priority),
		Subject:        r.subject,
		Body:           r.body,
		Timestamp:      r.timestamp,
		FromStableID:   r.fromStableID,
		ToStableID:     r.toStableID,
		MessageID:      r.messageID,
		ConversationID: r.conversationID,
		Signature:      r.signature,
		SigningKeyID:   r.signingKeyID,
	}
	status := signatureVerdict(VerifyMessage(env))
	if status == Failed && r.conversationID != "" {
		env.ConversationID = ""
		if signatureVerdict(VerifyMessage(env)) == Verified {
			status = VerifiedLegacy
		}
	}
	return status
}

// receivedSenderStatus is the status of a row whose own signature gave
// status: bound to its signed recipient, and only then to who its sender is to
// this reader.
func (c *Client) receivedSenderStatus(ctx context.Context, r *receivedMessage, status VerificationStatus, binding ReceivedSenderBinding) VerificationStatus {
	// Recipient binding is a receiver-side check. Sender-visible reads may establish
	// authorship from the server-authorized stored routing DID before signed metadata
	// restores a historical signing key after rotation or resident custody signing.
	senderRead := r.authenticatedSenderRead &&
		(status == Verified || status == VerifiedLegacy) &&
		c.messageSignedByClientIdentity(r.fromDID, r.fromStableID)
	if !senderRead && !c.messageAuthoredByClientDID(r.fromDID) {
		status = c.checkRecipientBinding(status, r.toDID, r.toStableID)
	}
	// Own-sent reads establish authorship, not a received sender's team trust.
	// Require the server-authorized sender view AND our stable ID AND a
	// signature by our current resident key; a claimed stable ID is not enough.
	// The mail names no address, or this identity's own: its own address adds
	// nothing to that proof, and asking the roster or the registry for
	// oneself costs a request on every read of one's own mail.
	named := strings.TrimSpace(r.fromAddress)
	own := senderRead && (named == "" || named == strings.TrimSpace(c.address)) && c.stableID != "" &&
		r.fromStableID == c.stableID && c.ParticipantDID() != "" && r.fromDID == c.ParticipantDID()
	if own {
		return status
	}
	// The address of a sender with a permanent ID, and what another signs for
	// itself, which is only compared.
	address := r.fromAddress
	if r.fromStableID == "" {
		address = r.signedFrom
	}
	status, r.isContact = c.NormalizeReceivedSender(ctx, status, ReceivedSender{
		Address: address, Alias: r.fromAlias, DID: r.fromDID, StableID: r.fromStableID,
		Membership: r.senderMembership, Rotation: r.rotationAnnouncement, Replacement: r.replacementAnnouncement, marks: &r.marks,
		IsContact: r.isContact, Binding: &binding, IDChain: r.idChain, ReceivedAt: r.receivedAt,
	})
	return status
}

// signatureVerdict is the status a signature check concludes. Its error is
// the reason a signature does not verify, so any error is Failed, whatever
// status came with it.
func signatureVerdict(status VerificationStatus, err error) VerificationStatus {
	if err != nil {
		return Failed
	}
	return status
}
