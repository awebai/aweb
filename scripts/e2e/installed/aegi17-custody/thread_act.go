package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	nativeawid "github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// handleSignThreadAct signs a mail of a permanent agent's run that carries an
// act in its thread (docs/identity.md, "A thread's act through custody"). aw's
// own handler signs the fields that it knows, and an act isn't one.
func (b residentBinding) handleSignThreadAct(custody *custodyService) http.HandlerFunc {
	return func(out http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(out, "unsupported_operation", http.StatusMethodNotAllowed)
			return
		}
		var request nativeawid.ThreadActSignRequest
		decoder := json.NewDecoder(http.MaxBytesReader(out, req.Body, 1<<20))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
			writeCustodyError(out, http.StatusBadRequest, "bad_request")
			return
		}
		signed, err := b.signThreadAct(req.Context(), custody, &request)
		if err != nil {
			writeCustodyError(out, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(out, signed)
	}
}

// signThreadAct keeps the order of aw's signPlainMessage: the session's proof,
// what may be signed, this service's admission of the grant, the nonce, then
// the bytes that it builds itself, with the resident as the sender.
func (b residentBinding) signThreadAct(ctx context.Context, custody *custodyService, req *nativeawid.ThreadActSignRequest) (*nativeawid.ThreadActSignResponse, error) {
	if err := nativeawid.VerifyThreadActCustodyProof(req); err != nil {
		return nil, err
	}
	env, err := req.Envelope()
	if err != nil {
		return nil, err
	}
	if _, err := custody.admitCustodyRequest(ctx, custodyAdmission{grantID: req.GrantID, sessionDIDKey: req.SessionDIDKey, teamID: req.TeamID, subjectDIDAW: req.SubjectDIDAW, subjectDIDKey: req.SubjectDIDKey, audience: req.Audience, timestamp: req.Timestamp, scope: custodyMailSend}); err != nil {
		return nil, err
	}
	_, resident, err := b.read()
	if err != nil {
		return nil, errors.New("thread_act_sign_failed")
	}
	if env.ThreadAct.Act == nativeawid.ThreadAsk && env.ToStableID != personOf(resident) {
		return nil, errors.New("not_your_person")
	}
	key, cached, err := reserveCustodyReplay[nativeawid.ThreadActSignResponse](custody, custodyReplayRequest{grantID: req.GrantID, sessionDIDKey: req.SessionDIDKey, nonce: req.Nonce, digest: req.RequestDigest})
	if err != nil {
		return nil, err
	}
	defer custody.releaseFailedCustodyReplay(key)
	if cached != nil {
		return cached, nil
	}
	env.From, env.FromDID, env.FromStableID = b.Address, b.DID, b.StableID
	env.Timestamp = custody.now().UTC().Format(time.RFC3339)
	signature, err := nativeawid.SignMessage(resident.SigningKey, env)
	if err != nil {
		return nil, errors.New("thread_act_sign_failed")
	}
	signed := &nativeawid.ThreadActSignResponse{Act: req.Act, PlainMessageSignResponse: nativeawid.PlainMessageSignResponse{
		FromDID: env.FromDID, SigningKeyID: env.FromDID, FromStableID: env.FromStableID, ToDID: env.ToDID, ToStableID: env.ToStableID,
		MessageID: env.MessageID, Timestamp: env.Timestamp, Signature: signature, SignedPayload: nativeawid.CanonicalJSON(env),
	}}
	custody.cacheCustodyReplayResult(key, signed)
	return signed, nil
}

// personOf is the person whom the resident answers to: the nearest above it in
// its own chain, or "" when that names none.
func personOf(resident standinghome.SignedService) string {
	chain, err := nativeawid.IDChainFromBundle(resident.Chain)
	if err != nil {
		return ""
	}
	above := chain.Certificates()
	for i := len(above) - 2; i >= 0; i-- {
		if above[i].Kind() == nativeawid.IDCertificateKindHuman {
			return above[i].ID()
		}
	}
	return ""
}
