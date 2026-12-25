package awid

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The codes of a SenderNotConfirmedError.
const (
	// ErrorCodeSenderNotConfirmed is final for the message that was answered.
	ErrorCodeSenderNotConfirmed = "sender_not_confirmed"
	// ErrorCodeSenderCheckUnavailable is for now: the same send can succeed.
	ErrorCodeSenderCheckUnavailable = "sender_check_unavailable"
)

// SenderNotConfirmedError refuses to encrypt to a key that a message carries,
// because this client has not confirmed that its sender is who it names.
// Nothing was sent.
type SenderNotConfirmedError struct {
	// Unavailable: the evidence could not be read, so nothing is decided.
	Unavailable bool
	// reason replaces the general words.
	reason string
}

func (e *SenderNotConfirmedError) Error() string {
	if e.reason != "" {
		return e.reason
	}
	if e.Unavailable {
		return "aweb could not confirm who sent this message, because the evidence for its sender could not be read; nothing was sent. Try again"
	}
	return "aweb could not confirm who sent this message; nothing was sent"
}

func (e *SenderNotConfirmedError) code() string {
	if e.Unavailable {
		return ErrorCodeSenderCheckUnavailable
	}
	return ErrorCodeSenderNotConfirmed
}

// senderKey is the encryption key that a message carries for its sender. It is
// used only for a sender whom this client confirmed: checked is the status that
// its own check gave the message in this read, never one that was stored or
// that the service sent. A sender with a permanent ID must be verified. The
// did:key of a sender without one is the identity itself, and the envelope is
// signed by it, so such a sender may also be one whom nothing could check, as a
// local agent of another service.
func senderKey(checked VerificationStatus, envelope *E2EEMessageEnvelope, now time.Time) (E2EERecipientKey, error) {
	if envelope == nil {
		return E2EERecipientKey{}, fmt.Errorf("missing e2ee envelope")
	}
	from := envelope.From
	unchecked := checked == VerificationStale
	if strings.TrimSpace(from.StableID) == "" {
		unchecked = false
		if checked == VerificationStale || checked == Unverified {
			checked = Verified
		}
	}
	if !checked.Trusted() {
		return E2EERecipientKey{}, &SenderNotConfirmedError{Unavailable: unchecked}
	}
	assertion := envelope.SenderEncryptionKey
	if assertion == nil {
		return E2EERecipientKey{}, fmt.Errorf("encrypted conversation does not include the sender E2E key assertion; ask the sender to update their client so that its encrypted messages carry it, or explicitly send a server-readable upgrade note with --plaintext")
	}
	if strings.TrimSpace(from.DID) == "" {
		return E2EERecipientKey{}, fmt.Errorf("encrypted envelope sender did is missing")
	}
	if strings.TrimSpace(assertion.EncryptionKeyID) != strings.TrimSpace(from.EncryptionKeyID) {
		return E2EERecipientKey{}, fmt.Errorf("sender encryption key assertion id does not match envelope sender key id")
	}
	if err := VerifyEncryptionKeyAssertion(assertion, strings.TrimSpace(from.DID), strings.TrimSpace(from.StableID), now); err != nil {
		return E2EERecipientKey{}, err
	}
	return E2EERecipientKey{
		Address:       strings.TrimSpace(from.Address),
		DID:           strings.TrimSpace(from.DID),
		StableID:      strings.TrimSpace(from.StableID),
		TeamID:        strings.TrimSpace(from.TeamID),
		EncryptionKey: assertion,
	}, nil
}

// replyKey is senderKey for a reply to a message that reads status. One that is
// theirs, and whose key is refused for good, is signed by a key that they have
// replaced (keyRefused).
func replyKey(status, checked VerificationStatus, envelope *E2EEMessageEnvelope) (E2EERecipientKey, error) {
	recipient, err := senderKey(checked, envelope, time.Now())
	var unconfirmed *SenderNotConfirmedError
	if errors.As(err, &unconfirmed) && status.Trusted() && !unconfirmed.Unavailable {
		unconfirmed.reason = "the sender has a new key since this message; nothing was sent. Ask them for a new message"
	}
	return recipient, err
}

// learnedKeys collects, from the messages of one conversation, the keys of the
// participants that the conversation names by ID: of each, the newest one that
// is valid. A message from anybody else teaches nothing.
type learnedKeys struct {
	participants []string
	keys         []E2EERecipientKey
	refused      error
}

// learn takes the key of the message's sender, if it is a participant whose key
// only a message can give: one who signs no address. A message of theirs that
// cannot be used is the refusal, unless another one can.
// decryptError is why this client could not open it, when it could not.
func (l *learnedKeys) learn(checked VerificationStatus, decryptError string, envelope *E2EEMessageEnvelope) {
	if envelope == nil || strings.TrimSpace(envelope.From.Address) != "" || !isLocalDIDKey(envelope.From.DID) ||
		!namesIdentity(l.participants, envelope.From.DID, envelope.From.StableID) {
		return
	}
	key, err := senderKey(checked, envelope, time.Now().UTC())
	if decryptError != "" {
		// It is this client's own key that is missing, not the sender's word.
		err = &DecryptionError{Code: decryptError, err: errors.New("this client cannot open their message, so it cannot confirm it")}
	}
	if err != nil {
		if l.refused == nil {
			l.refused = fmt.Errorf("the encryption key in a message of %s cannot be used: %w", strings.TrimSpace(envelope.From.DID), err)
		}
		return
	}
	for i, known := range l.keys {
		if known.DID == key.DID {
			if madeAt(key).After(madeAt(known)) {
				l.keys[i] = key
			}
			return
		}
	}
	l.keys = append(l.keys, key)
}

func madeAt(key E2EERecipientKey) time.Time {
	at, _ := time.Parse(time.RFC3339, key.EncryptionKey.CreatedAt)
	return at
}

// result is the keys learned, or, with none, why a participant's was refused.
func (l *learnedKeys) result() ([]E2EERecipientKey, error) {
	if len(l.keys) > 0 {
		return l.keys, nil
	}
	return nil, l.refused
}

// namesIdentity reports whether one of dids is one of an identity's IDs.
func namesIdentity(dids []string, ids ...string) bool {
	return slices.ContainsFunc(dids, func(did string) bool {
		did = strings.TrimSpace(did)
		return did != "" && slices.ContainsFunc(ids, func(id string) bool { return strings.TrimSpace(id) == did })
	})
}

var errNotTheParticipant = errors.New("the key found for this conversation is not its participant's")
