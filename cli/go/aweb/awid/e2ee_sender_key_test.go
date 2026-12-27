package awid

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// An encryption key that a message carries is used only for a sender whom this
// client confirmed.
func TestSenderKeyIsOnlyAConfirmedSenders(t *testing.T) {
	registered, local, reader := newE2EETestIdentity(t, ""), newE2EETestLocalIdentity(t), newE2EETestLocalIdentity(t)
	seal := func(sender E2EESenderKey) *E2EEMessageEnvelope {
		t.Helper()
		envelope, err := EncryptE2EEMail(E2EEEncryptMailParams{Sender: sender, Recipients: []E2EERecipientKey{{DID: reader.did, EncryptionKey: reader.assertion}},
			Subject: "s", Body: "b", MessageID: "11111111-1111-4111-8111-111111111112", ConversationID: "22222222-2222-4222-8222-222222222223", CreatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return envelope
	}
	byID := seal(E2EESenderKey{DID: registered.did, StableID: registered.stableID, EncryptionKey: registered.assertion, SigningKey: registered.priv})
	byKey := seal(E2EESenderKey{DID: local.did, EncryptionKey: local.assertion, SigningKey: local.priv})
	const used = ""
	for _, c := range []struct {
		checked      VerificationStatus
		withID, none string // the refusal's code, for a sender with a permanent ID and without
	}{
		{Verified, used, used},
		{VerifiedCustodial, used, used},
		{VerificationStale, ErrorCodeSenderCheckUnavailable, used},
		{Unverified, ErrorCodeSenderNotConfirmed, used},
		{IdentityMismatch, ErrorCodeSenderNotConfirmed, ErrorCodeSenderNotConfirmed},
		{Failed, ErrorCodeSenderNotConfirmed, ErrorCodeSenderNotConfirmed},
		{VerificationStatus("pin_conflict"), ErrorCodeSenderNotConfirmed, ErrorCodeSenderNotConfirmed},
		{"", ErrorCodeSenderNotConfirmed, ErrorCodeSenderNotConfirmed},
	} {
		for envelope, want := range map[*E2EEMessageEnvelope]string{byID: c.withID, byKey: c.none} {
			key, err := senderKey(c.checked, envelope, time.Now())
			var refused *SenderNotConfirmedError
			if want == used && (err != nil || key.EncryptionKey == nil || key.DID != envelope.From.DID) ||
				want != used && (!errors.As(err, &refused) || DescribeError(err).Code != want || key.EncryptionKey != nil) {
				t.Errorf("%q, sender %+v: key %+v, %v; want %q", c.checked, envelope.From, key, err, want)
			}
		}
	}

	// The status of the wire is nobody's check.
	var stored InboxMessage
	if err := json.Unmarshal([]byte(`{"verification_status":"verified","checked":"verified"}`), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.checked != "" {
		t.Errorf("a stored status is taken as checked: %q", stored.checked)
	}
}

// Only a participant that the conversation names by ID teaches their key.
func TestAConversationLearnsOnlyItsParticipantsKeys(t *testing.T) {
	participant, stranger, reader := newE2EETestLocalIdentity(t), newE2EETestLocalIdentity(t), newE2EETestLocalIdentity(t)
	row := func(sender e2eeTestIdentity, checked VerificationStatus, sent ...time.Time) InboxMessage {
		t.Helper()
		createdAt := time.Now()
		if len(sent) > 0 {
			createdAt = sent[0]
		}
		envelope, err := EncryptE2EEMail(E2EEEncryptMailParams{Sender: E2EESenderKey{DID: sender.did, EncryptionKey: sender.assertion, SigningKey: sender.priv},
			Recipients: []E2EERecipientKey{{DID: reader.did, EncryptionKey: reader.assertion}},
			Subject:    "s", Body: "b", MessageID: "11111111-1111-4111-8111-111111111112", ConversationID: "22222222-2222-4222-8222-222222222223", CreatedAt: createdAt})
		if err != nil {
			t.Fatal(err)
		}
		return InboxMessage{Encrypted: envelope, checked: checked, FromDID: sender.did, ToDID: reader.did}
	}
	// The participant's later key, and an expired one of theirs.
	later, expired := participant, participant
	longAgo := time.Now().Add(-48 * time.Hour)
	for key, made := range map[*e2eeTestIdentity]time.Time{&later: time.Now().Add(-time.Minute), &expired: longAgo} {
		private, public, err := GenerateX25519Keypair()
		if err != nil {
			t.Fatal(err)
		}
		if key.assertion, err = BuildEncryptionKeyAssertion(key.priv, key.did, "", public, "", made); err != nil {
			t.Fatal(err)
		}
		key.xPriv, key.assertion.ExpiresAt = private, made.Add(time.Hour).UTC().Format(time.RFC3339)
		if err := SignEncryptionKeyAssertion(key.assertion, key.priv); err != nil {
			t.Fatal(err)
		}
	}
	own := row(reader, Verified)
	c := &Client{did: reader.did}
	for name, test := range map[string]struct {
		messages []InboxMessage
		kind     string
		refusal  string
		key      string
	}{
		"the newest of theirs":                   {[]InboxMessage{row(participant, Verified), row(later, Verified)}, "learned_e2ee", "", later.assertion.EncryptionKeyID},
		"the newest of theirs, given first":      {[]InboxMessage{row(later, Verified), row(participant, Verified)}, "learned_e2ee", "", later.assertion.EncryptionKeyID},
		"a valid one behind an expired one":      {[]InboxMessage{own, row(expired, Verified, longAgo), row(later, Verified)}, "learned_e2ee", "", later.assertion.EncryptionKeyID},
		"the participant's":                      {[]InboxMessage{row(participant, Verified)}, "learned_e2ee", "", participant.assertion.EncryptionKeyID},
		"a stranger's before the participant's":  {[]InboxMessage{row(stranger, Verified), row(participant, VerificationStale)}, "learned_e2ee", "", participant.assertion.EncryptionKeyID},
		"a stranger's alone":                     {[]InboxMessage{row(stranger, Verified)}, "did", "", ""},
		"the participant's name, by another key": {[]InboxMessage{row(participant, IdentityMismatch)}, "learned_e2ee", ErrorCodeSenderNotConfirmed, ""},
	} {
		target := c.mailInboxTarget(test.messages, true, []string{participant.did})
		if target.kind != test.kind || test.refusal != "" && DescribeError(target.err).Code != test.refusal || test.refusal == "" && target.err != nil {
			t.Errorf("%s: %+v, %v", name, target, target.err)
		}
		if test.key != "" && (target.recipient == nil || target.recipient.EncryptionKey.EncryptionKeyID != test.key) {
			t.Errorf("%s takes the key %+v, want %s", name, target.recipient, test.key)
		}
		if target.recipient != nil && target.recipient.DID != participant.did || strings.Contains(target.value, stranger.did) {
			t.Errorf("%s names the stranger: %+v", name, target)
		}
	}
}
