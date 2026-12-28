//go:build unix

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/signaturewire"
)

// hostedSeatService stands in for the service that holds a team's key, at
// the public origin of the team's own server: it answers the two calls of a
// seat's admission (docs/machine-act.md, "A start in a team whose key a
// service holds") and hands every other request to the server behind it. It
// gives an invitation with an act as that service does, holds the accept to
// the machine's statement, and admits with the team's key.
type hostedSeatService struct {
	t *testing.T
	// origin is where the service is reached, and base its API base, by
	// host name as a team's server is.
	origin, base string
	rest         atomic.Pointer[httputil.ReverseProxy]
	// people answers the sign-in and the join of a person, where a test has
	// one.
	people atomic.Pointer[http.HandlerFunc]

	mu sync.Mutex
	// The team it admits to, the machine whose seats it admits, by its ID
	// and its key, and the machine's owner.
	team, machine, machineKey, owner string
	// admit signs and registers the certificate of a seat's key under a
	// name, with the team's key.
	admit    func(ctx context.Context, seatKey, name string) (*awid.TeamCertificate, error)
	given    map[string]*hostedSeatInvitation
	admitted []string
	// refusals are what the next accepts are answered with, in order.
	refusals []hostedSeatRefusal
	// revoke revokes a certificate with the team's key, and certificates
	// are those it admitted seats with. A leave is recorded and answered
	// pending, revoking nothing, leavesPending more times: every time
	// while that is negative.
	revoke        func(ctx context.Context, certificateID string) error
	certificates  map[string]bool
	leavesPending int
	// connectDown has the server behind it answer no seat's connect.
	connectDown atomic.Bool
}

// leavePending sets how many more leaves the service answers pending,
// without revoking, before it completes one: every leave when times is
// negative. The service this stands in for answers the first leave pending
// and completes it some seconds later.
func (s *hostedSeatService) leavePending(times int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leavesPending = times
}

type hostedSeatRefusal struct {
	status int
	code   string
}

// refuses has the service refuse one more accept with code, after those it
// already has to refuse.
func (s *hostedSeatService) refuses(status int, code string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refusals = append(s.refusals, hostedSeatRefusal{status, code})
}

// hostedSeatInvitation is one invitation given with an act: for that act
// and its name, and for no seat until one accepts it. One that a member asked
// for has no act, and is for the seat named and issued under domain.
type hostedSeatInvitation struct {
	id, act, name, seat string
	named, domain       string
}

// newHostedSeatService serves the stand-in at the origin a stack is then
// started for (AW_COMMAND_SERVER_PUBLIC_ORIGIN), until the test ends.
func newHostedSeatService(t *testing.T) *hostedSeatService {
	t.Helper()
	s := &hostedSeatService{t: t, given: map[string]*hostedSeatInvitation{}, certificates: map[string]bool{}}
	origin := eventsProxyServing(t, func(rw http.ResponseWriter, r *http.Request) {
		if people := s.people.Load(); people != nil && strings.HasPrefix(r.URL.Path, "/api/v1/cli/") {
			(*people)(rw, r)
			return
		}
		switch r.URL.Path {
		case "/api/v1/spawn/agent-invitations":
			s.answer(rw, r, func(_ context.Context, body map[string]any) (int, map[string]any) { return s.mint(r.Header, body) })
		case "/api/v1/spawn/agent-invitations/inspect":
			s.answer(rw, r, s.inspect)
		case "/api/v1/spawn/agent-invitations/accept":
			s.answer(rw, r, s.accept)
		case "/api/v1/spawn/agent-leave":
			s.answer(rw, r, s.leave)
		case "/api/v1/connect":
			if s.connectDown.Load() {
				http.Error(rw, `{"detail":"down"}`, http.StatusServiceUnavailable)
				return
			}
			fallthrough
		default:
			rest := s.rest.Load()
			if rest == nil {
				http.Error(rw, "the stand-in service has no server behind it yet", http.StatusServiceUnavailable)
				return
			}
			rest.ServeHTTP(rw, r)
		}
	})
	s.origin = strings.Replace(origin, "127.0.0.1", "localhost", 1)
	s.base = s.origin + "/api"
	return s
}

// inFrontOf hands what the stand-in does not answer to the server that
// listens at listener.
func (s *hostedSeatService) inFrontOf(listener string) {
	s.t.Helper()
	behind, err := url.Parse(listener)
	if err != nil {
		s.t.Fatal(err)
	}
	behind.Path = ""
	rest := httputil.NewSingleHostReverseProxy(behind)
	rest.FlushInterval = -1
	s.rest.Store(rest)
}

// holds gives the service a team's key, and the machine whose owner's
// starts it gives invitations with.
func (s *hostedSeatService) holds(team, machine, machineKey, owner string, admit func(ctx context.Context, seatKey, name string) (*awid.TeamCertificate, error), revoke func(ctx context.Context, certificateID string) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.team, s.machine, s.machineKey, s.owner, s.admit, s.revoke = team, machine, machineKey, owner, admit, revoke
}

// leave answers a seat's leave of the team, by the certificate the service
// admitted it with: left, once the team's key has revoked it, or pending.
func (s *hostedSeatService) leave(ctx context.Context, body map[string]any) (int, map[string]any) {
	team, _ := body["team_id"].(string)
	id, _ := body["certificate_id"].(string)
	switch {
	case team != s.team || !s.certificates[id]:
		return refusedSeat(http.StatusNotFound, "not_a_member")
	case s.leavesPending != 0:
		if s.leavesPending > 0 {
			s.leavesPending--
		}
		return http.StatusAccepted, map[string]any{"state": "pending"}
	}
	if err := s.revoke(ctx, id); err != nil {
		s.t.Errorf("the service could not revoke %s: %v", id, err)
		return refusedSeat(http.StatusServiceUnavailable, "evidence_unavailable")
	}
	return http.StatusOK, map[string]any{"state": "left", "certificate_id": id}
}

// invite gives the invitation of the act request, a start of name.
func (s *hostedSeatService) invite(request, name string) string {
	s.t.Helper()
	token := s.token()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.given[token] = &hostedSeatInvitation{id: hostedSeatUUID(s.t), act: request, name: name}
	return token
}

// mint gives a member of the team the invitation of an agent of theirs. The
// request is signed with the member's own key and names their certificate of
// the team: a machine, which has no such certificate, is refused.
func (s *hostedSeatService) mint(header http.Header, body map[string]any) (int, map[string]any) {
	signer, signed, _ := strings.Cut(strings.TrimPrefix(header.Get("Authorization"), "DIDKey "), " ")
	payload, payloadErr := base64.RawURLEncoding.DecodeString(header.Get(awid.HeaderSignedPayload))
	signature, signatureErr := signaturewire.DecodeStd(signed)
	key, keyErr := awid.ExtractPublicKey(signer)
	certificate, certificateErr := awid.DecodeTeamCertificateHeader(header.Get(awid.HeaderTeamCertificate))
	if payloadErr != nil || signatureErr != nil || keyErr != nil || certificateErr != nil ||
		!signaturewire.Verify(signaturewire.Proof{PublicKey: key, Payload: payload, Signature: signature}) {
		return refusedSeat(http.StatusUnauthorized, "request_unauthenticated")
	}
	if certificate.Team != s.team || certificate.MemberDIDKey != signer || certificate.MemberDIDAW != s.owner {
		return refusedSeat(http.StatusForbidden, "starter_not_a_current_member")
	}
	chain, err := awid.DecodeIDChainHeader(header.Get(awid.HeaderIDChain))
	if err != nil {
		return refusedSeat(http.StatusBadRequest, "malformed")
	}
	owner, err := awid.IDChainFromBundle(chain)
	seat, _ := body["subject_id"].(string)
	name, _ := body["alias_hint"].(string)
	if err != nil || seat == "" || name == "" || body["subject_did_key"] != seat || body["subject_id_chain"] == nil {
		return refusedSeat(http.StatusBadRequest, "malformed")
	}
	token := s.token()
	invitation := &hostedSeatInvitation{id: hostedSeatUUID(s.t), name: name, named: seat, domain: owner.Leaf().Domain()}
	s.given[token] = invitation
	out := s.commitment(invitation)
	parsed, err := awid.ParseHostedInvitationToken(token)
	if err != nil {
		s.t.Fatal(err)
	}
	out["token"], out["token_prefix"] = token, parsed.DiagnosticPrefix()
	return http.StatusOK, out
}

func (s *hostedSeatService) token() string {
	s.t.Helper()
	bearer := make([]byte, 32)
	if _, err := rand.Read(bearer); err != nil {
		s.t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_" + base64.RawURLEncoding.EncodeToString(bearer), "a": s.base})
	if err != nil {
		s.t.Fatal(err)
	}
	return "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(raw)
}

// seats is the names the service admitted a seat under, in order.
func (s *hostedSeatService) seats() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.admitted...)
}

func hostedSeatUUID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func (s *hostedSeatService) answer(rw http.ResponseWriter, r *http.Request, call func(context.Context, map[string]any) (int, map[string]any)) {
	var body map[string]any
	raw, err := io.ReadAll(r.Body)
	status, out := http.StatusBadRequest, map[string]any{"code": "malformed"}
	if err == nil && r.Method == http.MethodPost && json.Unmarshal(raw, &body) == nil {
		s.mu.Lock()
		status, out = call(r.Context(), body)
		s.mu.Unlock()
	}
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(out)
}

func refusedSeat(status int, code string) (int, map[string]any) {
	return status, map[string]any{"code": code}
}

func (s *hostedSeatService) inspect(_ context.Context, body map[string]any) (int, map[string]any) {
	token, _ := body["token"].(string)
	invitation := s.given[token]
	if invitation == nil {
		return refusedSeat(http.StatusNotFound, "invitation_unknown")
	}
	out := s.commitment(invitation)
	out["status"] = "open"
	if invitation.seat != "" {
		out["status"] = "accepted"
	}
	if invitation.act != "" {
		out["act_request_id"] = invitation.act
		if invitation.seat != "" {
			domain, _, _ := strings.Cut(strings.SplitN(s.team, ":", 2)[1], "/")
			out["subject_id"], out["subject_did_key"], out["subject_issuer_domain"] = invitation.seat, invitation.seat, domain
		}
	}
	return http.StatusOK, out
}

// commitment is what the service says of an invitation, with an act or for the
// seat that its member named.
func (s *hostedSeatService) commitment(invitation *hostedSeatInvitation) map[string]any {
	out := map[string]any{
		"invite_id": invitation.id, "team_id": s.team, "server_url": s.base, "creator_id": s.machine,
		"subject_id": nil, "subject_did_key": nil, "subject_issuer_domain": nil, "subject_kind": "agent", "identity_scope": "local",
		"issuer_kind": "agent", "issuer_did_key": s.machineKey, "issuer_certificate_id": invitation.id, "issuer_did_aw": nil,
		"alias_hint": invitation.name, "for_human": s.owner, "expires_at": time.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05Z"),
	}
	if invitation.act == "" {
		out["subject_id"], out["subject_did_key"], out["subject_issuer_domain"], out["for_human"] = invitation.named, invitation.named, invitation.domain, nil
	}
	return out
}

// accept admits the seat the machine states the invitation is for: the
// statement is the machine's, signed with its key, of this invitation, this
// act and the key that accepts, and made now.
func (s *hostedSeatService) accept(ctx context.Context, body map[string]any) (int, map[string]any) {
	text := func(key string) string { value, _ := body[key].(string); return value }
	token, seat, name := text("token"), text("subject_did_key"), text("alias")
	invitation := s.given[token]
	if invitation == nil {
		return refusedSeat(http.StatusNotFound, "invitation_unknown")
	}
	var stated struct {
		Machine       string `json:"machine"`
		RequestID     string `json:"request_id"`
		TokenSHA256   string `json:"token_sha256"`
		SubjectDIDKey string `json:"subject_did_key"`
		MadeAt        string `json:"made_at"`
	}
	if invitation.act == "" {
		if seat == "" || seat != invitation.named || text("subject_id") != seat || text("identity_scope") != "local" || body["machine_statement"] != nil {
			return refusedSeat(http.StatusConflict, "commitment_mismatch")
		}
		return s.admits(ctx, invitation, seat, name)
	}
	statement := text("machine_statement")
	key, keyErr := awid.ExtractPublicKey(s.machineKey)
	signature, signatureErr := signaturewire.DecodeStd(text("machine_signature"))
	sum := sha256.Sum256([]byte(token))
	if seat == "" || text("subject_id") != seat || text("identity_scope") != "local" || json.Unmarshal([]byte(statement), &stated) != nil || keyErr != nil || signatureErr != nil {
		return refusedSeat(http.StatusBadRequest, "malformed")
	}
	if !signaturewire.Verify(signaturewire.Proof{PublicKey: key, Payload: []byte(awid.MachineActSeatPrefix + statement), Signature: signature}) ||
		stated.Machine != s.machine || stated.RequestID != invitation.act || stated.TokenSHA256 != hex.EncodeToString(sum[:]) || stated.SubjectDIDKey != seat {
		return refusedSeat(http.StatusForbidden, "not_the_bound_machine")
	}
	if made, err := time.Parse(time.RFC3339, stated.MadeAt); err != nil || time.Since(made).Abs() > 5*time.Minute {
		return refusedSeat(http.StatusUnauthorized, "statement_stale")
	}
	return s.admits(ctx, invitation, seat, name)
}

// admits lets seat in with the team's key, under the name of its invitation.
func (s *hostedSeatService) admits(ctx context.Context, invitation *hostedSeatInvitation, seat, name string) (int, map[string]any) {
	if name != invitation.name {
		return refusedSeat(http.StatusConflict, "commitment_mismatch")
	}
	if len(s.refusals) != 0 {
		refusal := s.refusals[0]
		s.refusals = s.refusals[1:]
		return refusedSeat(refusal.status, refusal.code)
	}
	if invitation.seat != "" {
		return refusedSeat(http.StatusConflict, "invitation_already_accepted")
	}
	cert, err := s.admit(ctx, seat, name)
	if err != nil {
		s.t.Errorf("the service could not admit %s: %v", name, err)
		return refusedSeat(http.StatusServiceUnavailable, "evidence_unavailable")
	}
	header, err := awid.EncodeTeamCertificateHeader(cert)
	if err != nil {
		s.t.Errorf("the certificate of %s: %v", name, err)
		return refusedSeat(http.StatusServiceUnavailable, "evidence_unavailable")
	}
	invitation.seat = seat
	s.admitted = append(s.admitted, name)
	s.certificates[cert.CertificateID] = true
	return http.StatusOK, map[string]any{
		"status": "admitted", "invite_id": invitation.id, "admission_id": hostedSeatUUID(s.t), "certificate_id": cert.CertificateID,
		"team_id": s.team, "server_url": s.base, "subject_id": seat, "subject_did_key": seat, "identity_scope": "local", "alias": name,
		"team_cert": header, "certificate_status": "active",
	}
}
