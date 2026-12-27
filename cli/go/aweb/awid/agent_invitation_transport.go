package awid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// AgentInvitationOperation selects only the fixed-subject agent profile's new
// endpoints. It cannot select a released, unbound spawn-invitation operation.
type AgentInvitationOperation uint8

const (
	AgentInvitationMint AgentInvitationOperation = iota + 1
	AgentInvitationInspect
	AgentInvitationAccept
	// MemberInvitationMint is a hosted team's address invitation of a
	// person, minted by a holder of the team's admission authority.
	MemberInvitationMint
	// AgentLeave ends the membership an agent's own key was admitted with.
	AgentLeave
	// AgentRemoval ends the membership of an agent that answers to the person
	// who signs, as their ID alone.
	AgentRemoval
	// ComputerRemoval takes back the open invitations of a computer of the
	// person who signs, as their ID alone, and names its agents.
	ComputerRemoval
)

// AgentInvitationHTTPResponse is bounded transport data, NOT a verified
// invitation or admission result. Body can contain a bearer or reflected secret;
// callers must validate the closed response and redact it before displaying it.
// Normal formatting and JSON encoding deliberately omit the body.
type AgentInvitationHTTPResponse struct {
	status int
	// A closure's captured bytes cannot be expanded by fmt through a caller's
	// unexported container field, where fmt cannot invoke our Format method.
	body func() []byte
}

func (r *AgentInvitationHTTPResponse) StatusCode() int { return r.status }
func (r *AgentInvitationHTTPResponse) Body() []byte {
	if r.body == nil {
		return nil
	}
	return bytes.Clone(r.body())
}
func (r AgentInvitationHTTPResponse) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "agent invitation HTTP status %d (body withheld)", r.status)
}

// PostAgentInvitation makes ONE attempt at a new fixed-profile endpoint on the
// client's selected API base. The caller owns the closed DTO, canonical token
// parser, current authority/commitment checks, and retained attempt. In
// particular, token fields must contain the original complete encoded token,
// never its inner bearer or a re-encoded envelope. Bytes are sent unchanged.
//
// Mint uses the starter's existing team request signer. Inspect sends no ambient
// credentials. Accept and leave use only the prepared identity's possession proof over
// the actual mounted method/path/body. None of these facts alone proves the
// service's authority or that a returned token is fixed-subject.
//
// Redirects, body tracing, credential-refresh replays and automatic POST retries
// are deliberately absent. Even after a transport error or non-2xx response the
// effect may be uncertain: only reconciliation of the ORIGINAL slot/effect can
// establish its result. Never fall back to the old spawn paths.
func (c *Client) PostAgentInvitation(ctx context.Context, operation AgentInvitationOperation, body json.RawMessage) (*AgentInvitationHTTPResponse, error) {
	if c == nil {
		return nil, errors.New("select an invitation service before sending the request")
	}
	var path string
	switch operation {
	case AgentInvitationMint:
		path = "/api/v1/spawn/agent-invitations"
	case AgentInvitationInspect:
		path = "/api/v1/spawn/agent-invitations/inspect"
	case AgentInvitationAccept:
		path = "/api/v1/spawn/agent-invitations/accept"
	case MemberInvitationMint:
		path = "/api/v1/organisations/member-invitations"
	case AgentLeave:
		path = "/api/v1/spawn/agent-leave"
	case AgentRemoval:
		path = "/api/v1/spawn/agent-removals"
	case ComputerRemoval:
		path = "/api/v1/spawn/computer-removals"
	default:
		return nil, errors.New("select a supported agent invitation operation")
	}
	if len(body) > MaxResponseSize || !json.Valid(body) {
		return nil, errors.New("supply a bounded JSON invitation request")
	}
	status, data, err := c.postOnce(ctx, path, body, func(req *http.Request) error {
		switch operation {
		case AgentInvitationMint, MemberInvitationMint:
			if c.grantID != "" || (len(c.signingKey) != ed25519.PrivateKeySize && c.interactiveSigner == nil) || c.teamCertificateHeader() == "" {
				return errors.New("mint requires the starter's identity key and team certificate; select its admitted home")
			}
			if err := c.signRequest(req, body); err != nil {
				return invitationRequestError(ctx, err, "could not sign the invitation request; check the starter's current team authority")
			}
		case AgentRemoval, ComputerRemoval:
			if c.grantID != "" || c.interactiveSigner == nil || c.teamCertificateHeader() != "" || c.stableID == "" {
				return errors.New("this request requires the person's own signature; select the person")
			}
			if err := c.signRequest(req, body); err != nil {
				return invitationRequestError(ctx, err, "could not sign the request to remove your agent or computer")
			}
		case AgentInvitationAccept, AgentLeave:
			if c.grantID != "" || len(c.signingKey) != ed25519.PrivateKeySize || c.did == "" {
				return errors.New("this request requires the prepared subject's identity key; select its original home")
			}
			// The proof names the origin of the server this request goes to, as
			// the mint's does, so it cannot be replayed at another service.
			headers, err := DIDKeyRequestHeadersForAudience(req.Method, req.URL.Path, req.URL.Scheme+"://"+req.URL.Host, body, c.signingKey)
			if err != nil {
				return errors.New("could not sign the request for its server; select an HTTP(S) invitation API base")
			}
			for name, value := range headers {
				req.Header.Set(name, value)
			}
		}
		return nil
	}, postOnceMessages{
		base:     "select an HTTP(S) invitation API base without credentials, query or fragment",
		request:  "select a valid invitation API base and request context",
		send:     "invitation request has no confirmed result; reconcile the original invitation before retrying",
		response: "invitation response is unusable; reconcile the original invitation before retrying",
	})
	if err != nil {
		return nil, err
	}
	return &AgentInvitationHTTPResponse{status: status, body: func() []byte { return data }}, nil
}

// postOnceMessages are a caller's own fixed diagnostics for postOnce's
// failures, which never carry a raw cause.
type postOnceMessages struct {
	base, request, send, response string
}

// postOnce makes ONE POST of body to path on the client's selected API base,
// authorized by authorize: no redirect is followed, no cookie jar adds
// session authority beside the signer, and nothing is retried. path starts
// with /api, which the base's own /api mount replaces. It returns the status
// and the bounded body.
func (c *Client) postOnce(ctx context.Context, path string, body []byte, authorize func(*http.Request) error, messages postOnceMessages) (int, []byte, error) {
	base, err := url.Parse(c.baseURL)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" || base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" || base.Opaque != "" {
		return 0, nil, errors.New(messages.base)
	}
	selected := strings.TrimRight(c.baseURL, "/")
	if strings.HasSuffix(selected, "/api") {
		path = strings.TrimPrefix(path, "/api")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, selected+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, errors.New(messages.request)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	setUserAgent(req, c.userAgent)
	if err := authorize(req); err != nil {
		return 0, nil, err
	}
	// A supplied client's cookie jar must not add session authority beside the
	// selected signer (or to the anonymous bearer-only inspection). Keep its
	// transport and deadlines, without changing the shared client or jar.
	client := *c.httpClient
	client.Jar = nil
	resp, err := DoNoRedirectWithTimeout(&client, req, APITimeout())
	if err != nil {
		return 0, nil, invitationRequestError(ctx, err, messages.send)
	}
	defer resp.Body.Close()
	data, err := ReadAllBounded(resp.Body, MaxResponseSize)
	if err != nil {
		return 0, nil, invitationRequestError(ctx, err, messages.response)
	}
	return resp.StatusCode, data, nil
}

// Transport, parser, signer and service errors may reflect a token. Keep only
// our own fixed diagnostic and the standard context identity, never a raw cause.
func invitationRequestError(ctx context.Context, cause error, message string) error {
	for _, sentinel := range []error{context.Canceled, context.DeadlineExceeded, ErrResponseTooLarge} {
		if errors.Is(ctx.Err(), sentinel) || errors.Is(cause, sentinel) {
			return fmt.Errorf("%s: %w", message, sentinel)
		}
	}
	return errors.New(message)
}
