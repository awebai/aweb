package awid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"
)

// CustodyAppEventSubscription is the custody operation that signs a permanent
// agent's request about its own app event subscriptions (docs/identity.md,
// "App event subscriptions through custody").
const CustodyAppEventSubscription = "app_event_subscription"

// CustodyAppEventSubscriptionOp is the operation's name in the custody's status.
const CustodyAppEventSubscriptionOp = CustodyAppEventSubscription + ".v1"

// The actions of an AppEventSubscriptionCall.
const (
	AppEventSubscribe   = "subscribe"
	AppEventUnsubscribe = "unsubscribe"
	AppEventList        = "list"
)

// AppEventIntents are the ways an app event reaches its subscriber.
var AppEventIntents = []string{"wake", "steer", "ambient"}

const appEventSubscriptionsPath = "/v1/events/subscriptions"

// AppEventSubscriptionCall is one request of an agent about its own
// subscriptions. It is closed: the request that it stands for is built from
// it, here for an agent that signs itself and in the custody for a run.
type AppEventSubscriptionCall struct {
	Action string `json:"action"`
	// Type is APP/TYPE, of subscribe and unsubscribe.
	Type string `json:"type,omitempty"`
	// ResourceRef is the one resource it is about; empty is every one.
	ResourceRef string `json:"resource_ref,omitempty"`
	// DeliveryIntent is subscribe's; empty is the app's own default.
	DeliveryIntent string `json:"delivery_intent,omitempty"`
}

// errAppEventCall is a call that nobody signs.
var errAppEventCall = errors.New("subscription_not_allowed")

// Request is the request that the call stands for, its path under the
// service's base.
func (c AppEventSubscriptionCall) Request() (method, path string, body []byte, err error) {
	if c.Action == AppEventList {
		if c != (AppEventSubscriptionCall{Action: AppEventList}) {
			return "", "", nil, errAppEventCall
		}
		return http.MethodGet, appEventSubscriptionsPath, nil, nil
	}
	app, kind, two := strings.Cut(c.Type, "/")
	if !two || app == "" || kind == "" || strings.Contains(kind, "/") || len(c.Type) > 256 || len(c.ResourceRef) > 1024 ||
		strings.ContainsFunc(c.Type+c.ResourceRef, unicode.IsControl) {
		return "", "", nil, errAppEventCall
	}
	switch c.Action {
	case AppEventSubscribe:
		asked := map[string]string{"type": c.Type}
		if c.ResourceRef != "" {
			asked["resource_ref"] = c.ResourceRef
		}
		if c.DeliveryIntent != "" {
			if !slices.Contains(AppEventIntents, c.DeliveryIntent) {
				return "", "", nil, errAppEventCall
			}
			asked["delivery_intent"] = c.DeliveryIntent
		}
		body, err = json.Marshal(asked)
		return http.MethodPost, appEventSubscriptionsPath, body, err
	case AppEventUnsubscribe:
		if c.DeliveryIntent != "" {
			return "", "", nil, errAppEventCall
		}
		query := url.Values{"type": {c.Type}}
		if c.ResourceRef != "" {
			query.Set("resource_ref", c.ResourceRef)
		}
		return http.MethodDelete, appEventSubscriptionsPath + "?" + query.Encode(), nil, nil
	}
	return "", "", nil, errAppEventCall
}

// AppEventSubscriptionSignRequest asks the resident's custody to sign one call.
type AppEventSubscriptionSignRequest struct {
	Version       int    `json:"v"`
	Operation     string `json:"op"`
	GrantID       string `json:"grant_id"`
	SessionDIDKey string `json:"session_did_key"`
	TeamID        string `json:"team_id"`
	SubjectDIDAW  string `json:"subject_did_aw"`
	SubjectDIDKey string `json:"subject_did_key"`
	Audience      string `json:"aud"`
	Nonce         string `json:"nonce"`
	Timestamp     string `json:"timestamp"`
	RequestDigest string `json:"request_digest"`
	Signature     string `json:"signature"`
	AppEventSubscriptionCall
}

func (r *AppEventSubscriptionSignRequest) metadata() custodyProofMetadata {
	return custodyProofMetadata{GrantID: r.GrantID, SessionDIDKey: r.SessionDIDKey, TeamID: r.TeamID,
		SubjectDIDAW: r.SubjectDIDAW, SubjectDIDKey: r.SubjectDIDKey, Audience: r.Audience}
}

func (r *AppEventSubscriptionSignRequest) digest() (string, error) {
	return custodyDigestValue(r.Operation, map[string]any{"v": r.Version, "grant_id": r.GrantID, "session_did_key": r.SessionDIDKey,
		"team_id": r.TeamID, "subject_did_aw": r.SubjectDIDAW, "subject_did_key": r.SubjectDIDKey, "aud": r.Audience,
		"action": r.Action, "type": r.Type, "resource_ref": r.ResourceRef, "delivery_intent": r.DeliveryIntent})
}

// SignAppEventSubscriptionCustodyProof binds the request to the session key.
func SignAppEventSubscriptionCustodyProof(key ed25519.PrivateKey, req *AppEventSubscriptionSignRequest) error {
	digest, err := req.digest()
	if err != nil {
		return err
	}
	req.RequestDigest = digest
	fields := req.metadata()
	return signCustodyProofFields(key, custodyProofSigning{Version: req.Version, Operation: req.Operation, Metadata: &fields,
		RequestDigest: digest, Nonce: &req.Nonce, Timestamp: &req.Timestamp, Signature: &req.Signature})
}

// VerifyAppEventSubscriptionCustodyProof checks the request's digest and
// session signature.
func VerifyAppEventSubscriptionCustodyProof(req *AppEventSubscriptionSignRequest) error {
	if req.Operation != CustodyAppEventSubscription {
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

// appEventSubscriptionSigner signs the calls through resident custody.
type appEventSubscriptionSigner interface {
	Ops(ctx context.Context) ([]string, error)
	SignAppEventSubscription(ctx context.Context, req *AppEventSubscriptionSignRequest) (*AppRequestSignResponse, error)
}

// SignAppEventSubscription submits one call to the resident service.
func (c *UnixCustodyClient) SignAppEventSubscription(ctx context.Context, req *AppEventSubscriptionSignRequest) (*AppRequestSignResponse, error) {
	var out AppRequestSignResponse
	if err := c.do(ctx, http.MethodPost, "/"+CustodyAppEventSubscription, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ErrCustodyHasNoSubscriptions is a keeper of an earlier version, which
// doesn't sign a run's subscriptions.
var ErrCustodyHasNoSubscriptions = errors.New("this agent's keeper is of an earlier version of aweb, which can't change what wakes it")

// AppEventSubscriptions makes one call about the caller's own subscriptions
// and decodes the service's answer. An agent signs it itself. A run on a grant
// has its resident's custody sign it, and sends exactly what that signed, to
// its own service only.
func (c *Client) AppEventSubscriptions(ctx context.Context, call AppEventSubscriptionCall, out any) error {
	method, path, body, err := call.Request()
	if err != nil {
		return err
	}
	if strings.TrimSpace(c.grantID) == "" {
		var in any
		if body != nil {
			in = json.RawMessage(body)
		}
		return c.Do(ctx, method, path, in, out)
	}
	signer, _ := c.plainMessageSigner.(appEventSubscriptionSigner)
	if signer == nil {
		return errors.New("custody_unavailable")
	}
	ops, err := signer.Ops(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(ops, CustodyAppEventSubscriptionOp) {
		return ErrCustodyHasNoSubscriptions
	}
	audience, err := c.custodyAudience(ctx)
	if err != nil {
		return err
	}
	req := &AppEventSubscriptionSignRequest{
		Version: 1, Operation: CustodyAppEventSubscription, GrantID: strings.TrimSpace(c.grantID), SessionDIDKey: strings.TrimSpace(c.did),
		TeamID:       firstNonEmptyString(c.custodySubject.TeamID, c.teamID),
		SubjectDIDAW: firstNonEmptyString(c.custodySubject.DIDAW, c.stableID), SubjectDIDKey: strings.TrimSpace(c.custodySubject.DIDKey),
		Audience: audience, AppEventSubscriptionCall: call,
	}
	if err := SignAppEventSubscriptionCustodyProof(c.signingKey, req); err != nil {
		return err
	}
	signed, err := signer.SignAppEventSubscription(ctx, req)
	if err != nil {
		return err
	}
	sent, err := base64.StdEncoding.DecodeString(signed.Body)
	if err != nil || signed.Method != method || signed.URL != c.baseURL+path || !bytes.Equal(sent, body) {
		return errors.New("the custody signed another request than this one; nothing was sent")
	}
	return c.sendSigned(ctx, method, path, body, signed.Headers, out)
}

// sendSigned sends a request that another key signed, as it is, and decodes
// the answer; a refusal is the service's, as Do gives it.
func (c *Client) sendSigned(ctx context.Context, method, path string, body []byte, headers map[string]string, out any) error {
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	setUserAgent(req, c.userAgent)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	TraceHTTPRequest(req, body)
	resp, err := DoServerRequestWithTimeout(c.httpClient, req, c.baseURL, APITimeout())
	if err != nil {
		return decorateTimeoutError(method, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return c.refusal(resp, ReadErrorExcerpt(resp.Body))
	}
	data, err := ReadAllBounded(resp.Body, MaxResponseSize)
	if err != nil {
		return fmt.Errorf("read the service's answer: %w", err)
	}
	return json.Unmarshal(data, out)
}
