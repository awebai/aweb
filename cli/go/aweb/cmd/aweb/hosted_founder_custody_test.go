package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// hostedIssuer is a hosted sign-in service component for the hosted founder
// shape: an email sign-in, then the first-account issuance of a human ID
// under the issuer namespace it controls, through awid's own parent side
// (ReceiveIDChildRequest, ApproveIDChildRequest), and the account bind. It
// is a fixture of the service's answers, not a Cloud producer: the client
// registers the issued ID at the real stack registry itself.
type hostedIssuer struct {
	t           *testing.T
	world       personWorld
	pin         string
	origin      string
	invitations awconfig.IDInvitationFileStore
	issuance    awconfig.IDIssuanceFileStore
	mu          sync.Mutex
	scopes      []any
	invitation  string
	bound       map[string]any
	completed   bool
	// organizations is what the service lists for the person; none until
	// a test gives some.
	organizations []map[string]any
}

const (
	hostedIssuerAttempt = "AbCdefghijklmnop_QRSTUVWXYZ0123-4"
	hostedIssuerSession = "session_abcdefghijklmnopQRSTUV012"
	hostedIssuerAccount = "c520bcc9-7fdb-4407-ab8e-465cb2b07058"
)

func (h *hostedIssuer) session() map[string]any {
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	return map[string]any{
		"session": map[string]any{"session_id": hostedIssuerSession, "account_id": hostedIssuerAccount, "scopes": h.scopes, "audience": h.origin, "expires_at": later, "idle_expires_at": later},
		"person":  h.bound,
	}
}

func (h *hostedIssuer) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	reply := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	issuer := map[string]any{"kind": "namespace", "id": h.world.Domain}
	sessionPath := "/api/v1/cli/sessions/" + hostedIssuerSession
	switch r.Method + " " + r.URL.Path {
	case "POST /api/v1/cli/sign-in/start":
		var body struct {
			Scopes []any `json:"scopes"`
		}
		_ = json.Unmarshal(raw, &body)
		h.scopes = body.Scopes
		// The fixture issues one attempt ID at a time: a new start is a
		// new attempt, pending until its code is entered
		// (aweb-expert-reviewer's return of PR 564, 368ee168).
		h.completed = false
		reply(http.StatusAccepted, map[string]any{"attempt_id": hostedIssuerAttempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": h.world.Domain})
	case "GET /api/v1/cli/sign-in/attempts/" + hostedIssuerAttempt:
		// A sign-in reopened before its code was taken asks after its
		// attempt, which is still pending; one again after aweb auth logout
		// asks after the first attempt, which its completion consumed.
		if !h.completed {
			reply(http.StatusOK, map[string]any{"state": "pending", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)})
			break
		}
		reply(http.StatusGone, map[string]any{"code": "consumed", "message": "This sign-in was completed."})
	case "POST /api/v1/cli/sign-in/complete", "GET " + sessionPath:
		if r.Method == http.MethodPost {
			h.completed = true
		}
		reply(http.StatusOK, h.session())
	case "GET " + sessionPath + "/organizations":
		listed := make([]any, 0, len(h.organizations))
		for _, organization := range h.organizations {
			listed = append(listed, organization)
		}
		reply(http.StatusOK, map[string]any{"organizations": listed})
	case "DELETE " + sessionPath:
		// aweb auth logout ends the session and keeps the person.
		reply(http.StatusOK, map[string]any{})
	case "POST " + sessionPath + "/person/prepare":
		if h.invitation == "" {
			id, err := awid.GenerateUUID4()
			if err != nil {
				h.t.Error(err)
				reply(http.StatusInternalServerError, nil)
				return
			}
			expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			if err := h.invitations.PutInvitation(&awid.IDInvitation{InvitationID: id, Mode: awid.IDInvitationSelfCustodial, Parent: issuer, Domain: h.world.Domain, Kind: "human", Recipient: "account:" + hostedIssuerAccount, ExpiresAt: expires}); err != nil {
				h.t.Error(err)
				reply(http.StatusInternalServerError, nil)
				return
			}
			h.invitation = id
		}
		inv, _ := h.invitations.Invitation(h.invitation)
		reply(http.StatusOK, map[string]any{"invitation": map[string]any{"invitation_id": inv.InvitationID, "parent": issuer, "domain": inv.Domain, "kind": inv.Kind, "expires_at": inv.ExpiresAt}, "registry_origin": h.pin})
	case "GET " + sessionPath + "/person/issue":
		reply(http.StatusNotFound, map[string]any{"code": "not_issued"})
	case "POST " + sessionPath + "/person/issue":
		var body struct {
			Request string `json:"request_b64url"`
		}
		_ = json.Unmarshal(raw, &body)
		request, err := base64.RawURLEncoding.DecodeString(body.Request)
		if err != nil {
			h.t.Error(err)
			reply(http.StatusBadRequest, map[string]any{"code": "invalid_request"})
			return
		}
		inv, err := awid.ReceiveIDChildRequest(h.invitations, issuer, request)
		if err != nil {
			h.t.Errorf("the issuer receives the request: %v", err)
			reply(http.StatusConflict, map[string]any{"code": "request_refused"})
			return
		}
		registry := awid.NewAWIDRegistryClient(nil, h.world.Resolver)
		if err := registry.Resolver.TrustRegistryOrigin(h.pin); err != nil {
			h.t.Error(err)
			reply(http.StatusInternalServerError, nil)
			return
		}
		evidence := awid.NewIDStatusClient(registry, h.world.Resolver)
		evidence.Route = func(context.Context, string) (string, error) { return h.pin, nil }
		decoded, err := awid.DecodeIDCertificateRequest(request)
		if err != nil {
			h.t.Error(err)
			reply(http.StatusBadRequest, map[string]any{"code": "invalid_request"})
			return
		}
		subject := awid.IDChainSubject{ID: decoded.ID(), DIDKey: decoded.SubjectKey()}
		response, err := awid.ApproveIDChildRequest(h.invitations, h.issuance, inv.Request.RequestID,
			awid.IDHumanApproval{Interactive: true, Confirmed: true}, nil,
			evidence.IDChainEvidence(r.Context(), nil, subject, h.world.Domain), awid.KeySigner(h.world.NamespaceKey), time.Now())
		if err != nil {
			h.t.Errorf("the issuer approves the request: %v", err)
			reply(http.StatusConflict, map[string]any{"code": "request_refused"})
			return
		}
		reply(http.StatusOK, map[string]any{"state": "issued", "response_b64url": base64.RawURLEncoding.EncodeToString(response)})
	case "POST " + sessionPath + "/person/bind":
		did, _, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "DIDKey "), " ")
		h.bound = map[string]any{"did_aw": r.Header.Get(awid.HeaderIdentityID), "did_key": did}
		reply(http.StatusOK, map[string]any{"person": h.bound})
	default:
		h.t.Errorf("unexpected hosted sign-in request %s %s", r.Method, r.URL.Path)
		reply(http.StatusInternalServerError, nil)
	}
}

// signInHostedFounder signs a person in at a hosted service whose issuer is
// the world's person namespace, as `aweb auth login` does (founderauth Open,
// LoginSession, Enroll), and selects that sign-in, as `aweb auth select`
// does. The person's ID is at the issuer's domain, not the organisation's.
func signInHostedFounder(t *testing.T, ctx context.Context, w foundedWorld) personlocal.Selection {
	t.Helper()
	return signInAtHostedIssuer(t, ctx, w, hostedFounderLoginOptions(t, w))
}

// signInAtHostedIssuer is signInHostedFounder at the issuer o names.
func signInAtHostedIssuer(t *testing.T, ctx context.Context, w foundedWorld, o founderauth.Options) personlocal.Selection {
	t.Helper()
	p, err := founderauth.Open(o)
	if err != nil {
		t.Fatalf("open the hosted sign-in: %v", err)
	}
	defer p.Close()
	if err := p.LoginSession(ctx, func(context.Context) (string, error) { return "68195342", nil }); err != nil {
		t.Fatalf("the hosted sign-in: %v", err)
	}
	enrolled, err := p.Enroll(ctx)
	if err != nil || enrolled.Status != "registered" || enrolled.Domain != w.person.Domain {
		t.Fatalf("the hosted first account: %+v, %v", enrolled, err)
	}
	if err := p.Choose(ctx); err != nil {
		t.Fatalf("select the hosted sign-in: %v", err)
	}
	selection, err := personlocal.Selected()
	if err != nil || selection.Kind != "hosted" || selection.ID != p.ID() || selection.Domain != w.person.Domain {
		t.Fatalf("the hosted selection: %+v, %v", selection, err)
	}
	return selection
}

func hostedFounderLoginOptions(t *testing.T, w foundedWorld) founderauth.Options {
	t.Helper()
	_, o := newHostedIssuer(t, w)
	return o
}

// newHostedIssuer starts the issuer and gives the options that sign in at it.
func newHostedIssuer(t *testing.T, w foundedWorld) (*hostedIssuer, founderauth.Options) {
	t.Helper()
	issuer := &hostedIssuer{t: t, world: w.person, pin: w.pin,
		invitations: awconfig.IDInvitationFileStore{Dir: filepath.Join(canonicalDir(t), "invitations")},
		issuance:    awconfig.IDIssuanceFileStore{Dir: filepath.Join(canonicalDir(t), "issuance")}}
	peer := httptest.NewServer(http.HandlerFunc(issuer.serve))
	t.Cleanup(peer.Close)
	issuer.origin = peer.URL
	return issuer, founderauth.Options{Origin: peer.URL, Address: "alice@example.test", Home: filepath.Join(canonicalDir(t), "sign-in"),
		Registry: w.pin, IssuerDomain: w.person.Domain, Resolver: w.person.Resolver, Client: peer.Client()}
}

// A hosted sign-in founder, whose ID the issuer's namespace issued, acts in
// an organisation of another domain through its admin team: --human-domain
// names the domain of her ID, as her sign-in answered it, and --team the
// organisation's admin team. Her selected custody signs, with no terminal
// and no keychain, both her admission and the hosted team create. Naming
// the organisation's domain instead finds no selection, so the command
// would need the keychain at a terminal, and nothing reaches the service.
func TestHostedSignInFounderCreatesThroughTheSelectedCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection := signInHostedFounder(t, ctx, w)
	if selection.Domain == w.domain {
		t.Fatalf("the hosted founder's ID is at the organisation's domain %s", w.domain)
	}
	adminID := awid.BuildTeamID(w.domain, "admin")

	invited, err := inviteToTeam(ctx, teamInviteRequest{Recipient: selection.ID, HumanDomain: selection.Domain, Team: adminID, Name: "alice"},
		resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("the founding admits the hosted founder: %v", err)
	}
	joined, err := executeTeamJoin(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), invited.Invitation, resolver)
	if err != nil || joined.Status != "joined" || joined.TeamID != adminID {
		t.Fatalf("the hosted founder joins %s through her selected custody: %+v, %v", adminID, joined, err)
	}

	service := newHostedService(t)
	if _, err := setTeamServer(ctx, "admin", w.domain, service.base, resolver, founderTeamAuthority(w.home, resolver)); err != nil {
		t.Fatalf("publish the admin team's service: %v", err)
	}
	teamID := awid.BuildTeamID(w.domain, "builders")
	req := hostedTeamCreateRequest{Name: "builders", DisplayName: "Builders", Visibility: "private", Service: service.base, Team: adminID}

	// The vm-7d11c390 shape: the organisation's domain is not the domain of
	// her ID, so no selection names her there. The refusal is the keychain's
	// terminal requirement, and it names the domain her selected sign-in
	// signs for.
	_, err = executeHostedTeamCreate(ctx, noKeychain(t, selection.ID, w.domain, &bytes.Buffer{}), req, resolver)
	if err == nil || !strings.Contains(err.Error(), "no terminal here") || !strings.Contains(err.Error(), "--human-domain "+selection.Domain) {
		t.Fatalf("--human-domain naming the organisation: %v; want the terminal requirement naming --human-domain %s", err, selection.Domain)
	}
	if service.sent() != 0 {
		t.Fatalf("the service was sent %d requests for an unselected person", service.sent())
	}

	service.answer(http.StatusAccepted, map[string]any{"status": "unsettled", "instruction_id": "instruction-1", "team_id": teamID})
	show := &bytes.Buffer{}
	out, err := executeHostedTeamCreate(ctx, noKeychain(t, selection.ID, selection.Domain, show), req, resolver)
	if err != nil || out.Status != "pending" || out.TeamID != teamID {
		t.Fatalf("the hosted founder's create: %+v, %v", out, err)
	}
	record, err := awconfig.LoadHumanRecord(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	sent := service.headers[0]
	if auth := strings.Fields(sent.Get("Authorization")); len(auth) != 3 || auth[1] != record.DIDKey {
		t.Fatalf("not signed by the hosted founder: %q", sent.Get("Authorization"))
	}
	if cert, err := awid.DecodeTeamCertificateHeader(sent.Get(awid.HeaderTeamCertificate)); err != nil || cert.Team != adminID || cert.MemberDIDAW != selection.ID {
		t.Fatalf("not her admin certificate: %+v, %v", cert, err)
	}
	if service.sent() != 1 {
		t.Fatalf("the service was sent %d requests", service.sent())
	}
	// Signed in here, she says only the team's name.
	previous := teamServiceResolver
	teamServiceResolver = resolver
	t.Cleanup(func() { teamServiceResolver = previous })
	noHomeSelected(t)
	atTerminal(t, nil)
	waitForHostedTeam(t, 0)
	service.answer(http.StatusAccepted, map[string]any{"status": "unsettled", "instruction_id": "instruction-2", "team_id": awid.BuildTeamID(w.domain, "crew")})
	var stdout, stderr bytes.Buffer
	if exit := runCLI([]string{"id", "team", "create", "--name", "crew"}, &stdout, &stderr); exit != 0 || !strings.Contains(stdout.String(), "Team crew:"+w.domain+" is being made.") {
		t.Fatalf("create by name alone: exit %d, %s%s", exit, stdout.String(), stderr.String())
	}
}
