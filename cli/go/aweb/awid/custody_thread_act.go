package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// CustodySignThreadAct is the custody operation that signs a mail with an act
// in its thread (docs/identity.md, "A thread's act through custody").
const CustodySignThreadAct = "sign_thread_act"

// CustodyThreadActOp is the operation's name in the custody's status.
const CustodyThreadActOp = CustodySignThreadAct + ".v1"

// ThreadActMail is the mail that an act goes in, as the session asks for it:
// every field that is signed but the sender's and the time, which the custody
// sets.
type ThreadActMail struct {
	To             string `json:"to"`
	ToDID          string `json:"to_did"`
	ToStableID     string `json:"to_stable_id"`
	Priority       string `json:"priority,omitempty"`
	Subject        string `json:"subject"`
	Body           string `json:"body"`
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
}

// ThreadActSignRequest asks the resident's custody to sign one mail with an act.
type ThreadActSignRequest struct {
	Version       int           `json:"v"`
	Operation     string        `json:"op"`
	GrantID       string        `json:"grant_id"`
	SessionDIDKey string        `json:"session_did_key"`
	TeamID        string        `json:"team_id"`
	SubjectDIDAW  string        `json:"subject_did_aw"`
	SubjectDIDKey string        `json:"subject_did_key"`
	Audience      string        `json:"aud"`
	Nonce         string        `json:"nonce"`
	Timestamp     string        `json:"timestamp"`
	RequestDigest string        `json:"request_digest"`
	Signature     string        `json:"signature"`
	Mail          ThreadActMail `json:"mail"`
	// Act is the act in the exact bytes that are signed.
	Act json.RawMessage `json:"thread_act"`
}

// ThreadActSignResponse is what the custody signed, the act by name.
type ThreadActSignResponse struct {
	PlainMessageSignResponse
	Act json.RawMessage `json:"thread_act"`
}

// ThreadActSigner signs a mail with an act through resident custody.
type ThreadActSigner interface {
	Ops(ctx context.Context) ([]string, error)
	SignThreadAct(ctx context.Context, req *ThreadActSignRequest) (*ThreadActSignResponse, error)
}

// SignThreadAct submits one mail with an act to the resident service.
func (c *UnixCustodyClient) SignThreadAct(ctx context.Context, req *ThreadActSignRequest) (*ThreadActSignResponse, error) {
	var out ThreadActSignResponse
	if err := c.do(ctx, http.MethodPost, "/"+CustodySignThreadAct, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (r *ThreadActSignRequest) metadata() custodyProofMetadata {
	return custodyProofMetadata{GrantID: r.GrantID, SessionDIDKey: r.SessionDIDKey, TeamID: r.TeamID,
		SubjectDIDAW: r.SubjectDIDAW, SubjectDIDKey: r.SubjectDIDKey, Audience: r.Audience}
}

func (r *ThreadActSignRequest) digest() (string, error) {
	return custodyDigestValue(r.Operation, map[string]any{"v": r.Version, "grant_id": r.GrantID, "session_did_key": r.SessionDIDKey,
		"team_id": r.TeamID, "subject_did_aw": r.SubjectDIDAW, "subject_did_key": r.SubjectDIDKey, "aud": r.Audience,
		"mail": r.Mail, "thread_act": string(r.Act)})
}

// SignThreadActCustodyProof binds the request to the session key.
func SignThreadActCustodyProof(key ed25519.PrivateKey, req *ThreadActSignRequest) error {
	digest, err := req.digest()
	if err != nil {
		return err
	}
	req.RequestDigest = digest
	fields := req.metadata()
	return signCustodyProofFields(key, custodyProofSigning{Version: req.Version, Operation: req.Operation, Metadata: &fields,
		RequestDigest: digest, Nonce: &req.Nonce, Timestamp: &req.Timestamp, Signature: &req.Signature})
}

// VerifyThreadActCustodyProof checks the request's digest and session signature.
func VerifyThreadActCustodyProof(req *ThreadActSignRequest) error {
	if req.Operation != CustodySignThreadAct {
		return errors.New("unsupported_operation")
	}
	digest, err := req.digest()
	if err != nil {
		return err
	}
	return verifyCustodyProofFields(custodyProofVerification{Proof: custodyProofData{Version: req.Version, Operation: req.Operation,
		Metadata: req.metadata(), Nonce: req.Nonce, Timestamp: req.Timestamp, RequestDigest: req.RequestDigest},
		Signature: req.Signature, ExpectedDigest: digest})
}

// errThreadActMail is a mail or an act that a custody does not sign.
var errThreadActMail = errors.New("message_not_allowed")

// Envelope is the message that the custody signs for this request, with no
// sender and no time yet: a mail to one stable ID, in a conversation, with one
// act that an agent may do. An answer is a person's word, never an agent's.
func (r *ThreadActSignRequest) Envelope() (*MessageEnvelope, error) {
	act, ok := ParseThreadAct(r.Act)
	if !ok || !slices.Contains([]string{ThreadAsk, ThreadAnsweredBy, ThreadWithdraw, ThreadResolve, ThreadReopen}, act.Act) {
		return nil, errThreadActMail
	}
	mail := r.Mail
	if !RegisteredIDValid(mail.ToStableID) || mail.To != mail.ToStableID || !IsUUID(mail.MessageID) || !IsUUID(mail.ConversationID) ||
		mail.Priority != signedMailPriority(MessagePriority(mail.Priority)) {
		return nil, errThreadActMail
	}
	// A mail that goes on in a conversation may name no key: the service
	// takes the one of the stored route.
	if mail.ToDID != "" {
		if _, err := ExtractPublicKey(mail.ToDID); err != nil {
			return nil, errThreadActMail
		}
	}
	return &MessageEnvelope{To: mail.To, ToDID: mail.ToDID, ToStableID: mail.ToStableID, Type: "mail", Priority: mail.Priority,
		Subject: mail.Subject, Body: mail.Body, MessageID: mail.MessageID, ConversationID: mail.ConversationID, ThreadAct: &act}, nil
}

// SignsThreadActs reports whether this identity can send a thread's act: it
// signs its own mail, or its custody says that it signs one.
func (c *Client) SignsThreadActs(ctx context.Context) (bool, error) {
	if c.canSignMessages() {
		return true, nil
	}
	signer := c.threadActSigner()
	if signer == nil {
		return false, nil
	}
	ops, err := signer.Ops(ctx)
	return slices.Contains(ops, CustodyThreadActOp), err
}

func (c *Client) threadActSigner() ThreadActSigner {
	if c == nil || strings.TrimSpace(c.grantID) == "" {
		return nil
	}
	signer, _ := c.plainMessageSigner.(ThreadActSigner)
	return signer
}

// signThreadActViaCustody has the resident's custody sign env, a mail with an
// act, and gives nothing on that isn't exactly env, signed by the resident.
func (c *Client) signThreadActViaCustody(ctx context.Context, env *MessageEnvelope) (signedFields, error) {
	fields, _ := env.ThreadAct.fields()
	act, err := CanonicalJSONValue(fields)
	if err != nil {
		return signedFields{}, err
	}
	audience, err := c.custodyAudience(ctx)
	if err != nil {
		return signedFields{}, err
	}
	req := &ThreadActSignRequest{
		Version: 1, Operation: CustodySignThreadAct, GrantID: strings.TrimSpace(c.grantID), SessionDIDKey: strings.TrimSpace(c.did),
		TeamID:       firstNonEmptyString(c.custodySubject.TeamID, c.teamID),
		SubjectDIDAW: firstNonEmptyString(c.custodySubject.DIDAW, c.stableID), SubjectDIDKey: strings.TrimSpace(c.custodySubject.DIDKey),
		Audience: audience, Act: json.RawMessage(act),
		Mail: ThreadActMail{To: env.To, ToDID: env.ToDID, ToStableID: env.ToStableID, Priority: env.Priority, Subject: env.Subject,
			Body: env.Body, MessageID: env.MessageID, ConversationID: env.ConversationID},
	}
	if err := SignThreadActCustodyProof(c.signingKey, req); err != nil {
		return signedFields{}, err
	}
	out, err := c.threadActSigner().SignThreadAct(ctx, req)
	if err != nil {
		return signedFields{}, err
	}
	signed := *env
	signed.From, signed.FromDID, signed.FromStableID = c.address, req.SubjectDIDKey, req.SubjectDIDAW
	signed.Timestamp, signed.Signature, signed.SigningKeyID = out.Timestamp, out.Signature, out.SigningKeyID
	if status, err := VerifyMessage(&signed); err != nil || status != Verified || string(out.Act) != act || out.SignedPayload != CanonicalJSON(&signed) {
		return signedFields{}, fmt.Errorf("the custody signed another mail than this one; nothing was sent")
	}
	return signedFields{FromDID: signed.FromDID, ToDID: signed.ToDID, ToStableID: signed.ToStableID, FromStableID: signed.FromStableID,
		Signature: signed.Signature, SigningKeyID: signed.SigningKeyID, Timestamp: signed.Timestamp, MessageID: signed.MessageID,
		SignedPayload: out.SignedPayload}, nil
}
