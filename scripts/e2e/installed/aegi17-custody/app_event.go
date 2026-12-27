package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	nativeawid "github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/grantapps"
)

// The scopes a grant needs for its agent's subscriptions: those that its
// stream of app events asks for already.
const (
	custodyEventsRead custodyAdmissionScope = "events.read"
	coordRead                               = "coord.read"
)

// handleAppEventSubscription signs a run's request about its resident's own
// app event subscriptions (docs/identity.md, "App event subscriptions through
// custody").
func (b residentBinding) handleAppEventSubscription(custody *custodyService) http.HandlerFunc {
	return func(out http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(out, "unsupported_operation", http.StatusMethodNotAllowed)
			return
		}
		var request nativeawid.AppEventSubscriptionSignRequest
		decoder := json.NewDecoder(http.MaxBytesReader(out, req.Body, 1<<16))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
			writeCustodyError(out, http.StatusBadRequest, "bad_request")
			return
		}
		signed, err := b.signAppEventSubscription(req.Context(), custody, &request)
		if err != nil {
			writeCustodyError(out, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(out, signed)
	}
}

// signAppEventSubscription keeps signThreadAct's order: the session's proof,
// what may be signed, this service's admission of the grant, the nonce, then
// the request that it builds itself, to the resident's own service, with the
// resident's key, certificate, chain and standing.
func (b residentBinding) signAppEventSubscription(ctx context.Context, custody *custodyService, req *nativeawid.AppEventSubscriptionSignRequest) (*nativeawid.AppRequestSignResponse, error) {
	if err := nativeawid.VerifyAppEventSubscriptionCustodyProof(req); err != nil {
		return nil, err
	}
	method, path, body, err := req.Request()
	if err != nil {
		return nil, err
	}
	grant, err := custody.admitCustodyRequest(ctx, custodyAdmission{grantID: req.GrantID, sessionDIDKey: req.SessionDIDKey, teamID: req.TeamID, subjectDIDAW: req.SubjectDIDAW, subjectDIDKey: req.SubjectDIDKey, audience: req.Audience, timestamp: req.Timestamp, scope: custodyEventsRead})
	if err != nil {
		return nil, err
	}
	if !slices.Contains(grant.Scopes, coordRead) {
		return nil, errors.New("grant_scope_denied")
	}
	failed := errors.New("app_event_subscription_sign_failed")
	home, resident, err := b.read()
	if err != nil {
		return nil, failed
	}
	key, cached, err := reserveCustodyReplay[nativeawid.AppRequestSignResponse](custody, custodyReplayRequest{grantID: req.GrantID, sessionDIDKey: req.SessionDIDKey, nonce: req.Nonce, digest: req.RequestDigest})
	if err != nil {
		return nil, err
	}
	defer custody.releaseFailedCustodyReplay(key)
	if cached != nil {
		return cached, nil
	}
	target, err := url.Parse(b.Base + path)
	if err != nil {
		return nil, failed
	}
	resolver, err := privateStandingResolver()
	if err != nil {
		return nil, failed
	}
	standing, err := nativeawid.StandingClaims(ctx, selectedMemberStanding(home, resident, resolver))
	if err != nil {
		return nil, failed
	}
	headers := make(http.Header)
	if err := grantapps.SignResidentRequest(headers, method, target, resident, body, custody.now().UTC().Format(time.RFC3339), standing); err != nil {
		return nil, failed
	}
	if resident.Chain != nil {
		chain, err := nativeawid.EncodeIDChainHeader(resident.Chain)
		if err != nil {
			return nil, failed
		}
		headers.Set(nativeawid.HeaderIDChain, chain)
	}
	signed := &nativeawid.AppRequestSignResponse{Method: method, URL: target.String(), Body: base64.StdEncoding.EncodeToString(body), Headers: map[string]string{}}
	for name := range headers {
		signed.Headers[name] = headers.Get(name)
	}
	custody.cacheCustodyReplayResult(key, signed)
	return signed, nil
}
