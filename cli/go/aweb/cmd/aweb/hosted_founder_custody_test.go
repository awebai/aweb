package main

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
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/registryoperations"
)

// hostedIssuer is a hosted service component for the hosted founder shape:
// an email sign-in that makes an account only, then the founding of the
// person's first organisation, which issues their ID under the
// organisation's namespace through awid's own parent side
// (ReceiveIDChildRequest, ApproveIDChildRequest) and, once the person has
// registered it and signed the same instruction as that ID, registers their
// address and makes the admin and first teams with the person in both, at
// the real stack registry. It is a fixture of the service's answers, not a
// Cloud producer. The service makes organisations under the world's person
// namespace, whose key it holds: each is a namespace one label below it,
// registered at the registry on that parent's authorization, as a hosted
// organisation is under its service's domain.
type hostedIssuer struct {
	t           *testing.T
	world       personWorld
	pin         string
	origin      string
	invitations awconfig.IDInvitationFileStore
	issuance    awconfig.IDIssuanceFileStore
	mu          sync.Mutex
	scopes      []any
	bound       map[string]any
	completed   bool
	// The account's one organisation: its domain and the key of its
	// namespace, its creator's name and request, the response that issues
	// their ID, and whether its teams are made.
	domain     string
	controller ed25519.PrivateKey
	name       string
	request    string
	response   []byte
	active     bool
	epoch      int
	// recorded counts the readbacks after the organisation is made: the
	// service answers the first two while its worker still records it, before
	// and after it has read who the first admin is.
	recorded int
	// instructions counts the creation instructions received, by whether
	// they were signed as a registered ID.
	instructions map[bool]int
	// organizations is what the service lists for the person; none until
	// a test gives some.
	organizations []map[string]any
}

const (
	hostedIssuerAttempt = "AbCdefghijklmnop_QRSTUVWXYZ0123-4"
	hostedIssuerSession = "session_abcdefghijklmnopQRSTUV012"
	hostedIssuerAccount = "c520bcc9-7fdb-4407-ab8e-465cb2b07058"
)

// hostedIssuerRefusals are the organisation names the service refuses to
// make for an account with no ID, each with the refusal: the name is somebody
// else's, another organisation is issuing the ID, or the account has one.
var hostedIssuerRefusals = map[string]string{
	"taken": "slug_taken", "mine": "already_creating", "second": "founding_another_organisation", "holder": "account_holds_an_id",
}

// namespace registers the organisation's namespace at the registry: signed
// by its own key, and authorized by the key of the domain it is under, as
// the registry's namespace registration takes a delegated child.
func (h *hostedIssuer) namespace(ctx context.Context) error {
	body, err := json.Marshal(map[string]string{"controller_did": didOf(h.controller), "domain": h.domain})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, h.pin+"/v1/namespaces", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	timestamp := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	for _, signed := range []struct {
		prefix, operation string
		key               ed25519.PrivateKey
		claims            map[string]any
	}{
		{"X-AWEB-", "register", h.controller, nil},
		{"X-AWEB-Parent-", "authorize_subdomain_registration", h.world.NamespaceKey, map[string]any{"child_domain": h.domain, "controller_did": didOf(h.controller)}},
	} {
		payload, err := awid.ControllerRequestPayload(h.pin, http.MethodPost, "/v1/namespaces", body, timestamp, h.domain, signed.operation, signed.claims)
		if err != nil {
			return err
		}
		authorization := "Authorization"
		if signed.claims != nil {
			authorization = signed.prefix + authorization
		}
		request.Header.Set(authorization, "DIDKey "+didOf(signed.key)+" "+base64.RawStdEncoding.EncodeToString(ed25519.Sign(signed.key, payload)))
		request.Header.Set(signed.prefix+"Timestamp", timestamp)
		request.Header.Set(signed.prefix+"Signed-Payload", base64.RawURLEncoding.EncodeToString(payload))
	}
	client := h.world.Stack.RegistryHTTPClient(h.t)
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if answer, _ := io.ReadAll(response.Body); response.StatusCode != http.StatusOK {
		return fmt.Errorf("register the namespace %s: %d %s", h.domain, response.StatusCode, answer)
	}
	return nil
}

func (h *hostedIssuer) session() map[string]any {
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	var person any
	if h.bound != nil {
		person = h.bound
	}
	return map[string]any{
		"session": map[string]any{"session_id": hostedIssuerSession, "account_id": hostedIssuerAccount, "scopes": h.scopes, "audience": h.origin, "expires_at": later, "idle_expires_at": later},
		"person":  person,
	}
}

func (h *hostedIssuer) registry() *awid.RegistryClient {
	registry := awid.NewAWIDRegistryClient(nil, h.world.Resolver)
	if err := registry.Resolver.TrustRegistryOrigin(h.pin); err != nil {
		h.t.Fatal(err)
	}
	return registry
}

// issue answers the creator's request for their ID as the organisation's
// namespace: the invitation the request names is the service's own.
func (h *hostedIssuer) issue(ctx context.Context, request []byte) ([]byte, error) {
	issuer := map[string]any{"kind": "namespace", "id": h.domain}
	decoded, err := awid.DecodeIDCertificateRequest(request)
	if err != nil {
		return nil, err
	}
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if err := h.invitations.PutInvitation(&awid.IDInvitation{InvitationID: decoded.InvitationID(), Mode: awid.IDInvitationSelfCustodial, Parent: issuer, Domain: h.domain, Kind: "human", Recipient: "account:" + hostedIssuerAccount, ExpiresAt: expires}); err != nil {
		return nil, err
	}
	inv, err := awid.ReceiveIDChildRequest(h.invitations, issuer, request)
	if err != nil {
		return nil, err
	}
	registry := h.registry()
	evidence := awid.NewIDStatusClient(registry, h.world.Resolver)
	evidence.Route = func(context.Context, string) (string, error) { return h.pin, nil }
	subject := awid.IDChainSubject{ID: decoded.ID(), DIDKey: decoded.SubjectKey()}
	return awid.ApproveIDChildRequest(h.invitations, h.issuance, inv.Request.RequestID,
		awid.IDHumanApproval{Interactive: true, Confirmed: true}, nil,
		evidence.IDChainEvidence(ctx, nil, subject, h.domain), awid.KeySigner(h.controller), time.Now())
}

// found makes the organisation for its creator, now registered: their
// address first, read back by the registration's own answer, then the admin
// and first teams with the creator in both, and the organisation's record.
func (h *hostedIssuer) found(ctx context.Context, didAW, didKey string) error {
	registry, domain, controller := h.registry(), h.domain, h.controller
	if _, err := registry.RegisterAddressAt(ctx, h.pin, domain, h.name, didAW, didKey, controller); err != nil {
		return err
	}
	for _, team := range []string{"admin", orgcreate.MainTeam} {
		key := newKey(h.t)
		if _, err := registryoperations.CreateTeam(ctx, h.world.Resolver, h.pin, domain, team, h.name+" "+team, didOf(key), controller); err != nil {
			return err
		}
		certificate, err := awid.SignTeamCertificate(key, awid.TeamCertificateFields{Team: awid.BuildTeamID(domain, team), MemberDIDKey: didKey, MemberDIDAW: didAW,
			MemberAddress: domain + "/" + h.name, Alias: h.name, IdentityScope: awid.IdentityModeGlobal})
		if err != nil {
			return err
		}
		if err := registry.RegisterCertificate(ctx, h.pin, domain, team, certificate, key); err != nil {
			return err
		}
	}
	record, err := awid.SignOrganisationRecord(orgcreate.InitialOrganisationRecord(domain, h.pin, true), domain, h.pin, controller)
	if err != nil {
		return err
	}
	if _, err := registry.CreateOrganisationRecordAt(ctx, h.pin, domain, record, controller); err != nil {
		return err
	}
	status := awid.NewIDStatusClient(registry, h.world.Resolver)
	status.Route = func(context.Context, string) (string, error) { return h.pin, nil }
	epoch, err := awid.CurrentNamespaceEpoch(status.NamespaceEvidence(ctx, domain), domain)
	if err != nil {
		return err
	}
	h.epoch, h.active = epoch.Sequence, true
	return nil
}

func (h *hostedIssuer) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	reply := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	sessionPath := "/api/v1/cli/sessions/" + hostedIssuerSession
	signer, _, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "DIDKey "), " ")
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
		reply(http.StatusAccepted, map[string]any{"attempt_id": hostedIssuerAttempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": h.world.Domain, "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
	case "GET /api/v1/cli/sign-in/attempts/" + hostedIssuerAttempt:
		// A sign-in reopened before its code was taken asks after its
		// attempt, which is still pending; one again after aweb auth logout
		// asks after the first attempt, which its completion consumed.
		if !h.completed {
			reply(http.StatusOK, map[string]any{"permissions": []string{"This code lets the computer that asked add your agents to your teams."}, "state": "pending", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)})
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
	case "POST " + sessionPath + "/organizations":
		var body struct {
			Slug    string `json:"slug"`
			Name    string `json:"name"`
			Request string `json:"request_b64url"`
		}
		_ = json.Unmarshal(raw, &body)
		if code := hostedIssuerRefusals[body.Slug]; code != "" {
			reply(http.StatusConflict, map[string]any{"code": code})
			return
		}
		if domain := body.Slug + "." + h.world.Domain; h.domain == "" {
			h.domain = domain
			if err := h.namespace(r.Context()); err != nil {
				h.t.Errorf("the organisation's namespace: %v", err)
				reply(http.StatusInternalServerError, map[string]any{"code": "founding_failed"})
				return
			}
		} else if h.domain != domain {
			// This fixture's account founds one organisation.
			reply(http.StatusConflict, map[string]any{"code": "founding"})
			return
		}
		if body.Request != h.request && h.bound == nil && r.Header.Get(awid.HeaderIdentityID) == "" {
			// The account asks again with another key, and the first ID was
			// never registered: the new one takes its place.
			h.request, h.response = "", nil
		}
		if body.Name == "" || body.Request == "" || (h.request != "" && (body.Request != h.request || body.Name != h.name)) {
			h.t.Errorf("the instruction for %s changed or is incomplete: name %q", body.Slug, body.Name)
			reply(http.StatusBadRequest, map[string]any{"code": "malformed"})
			return
		}
		h.name, h.request = body.Name, body.Request
		id := r.Header.Get(awid.HeaderIdentityID)
		if h.instructions == nil {
			h.instructions = map[bool]int{}
		}
		h.instructions[id != ""]++
		if id == "" {
			// The first instruction, signed by the sign-in's key alone: the
			// organisation issues the creator's ID.
			if h.response == nil {
				request, err := base64.RawURLEncoding.DecodeString(body.Request)
				if err == nil {
					h.response, err = h.issue(r.Context(), request)
				}
				if err != nil {
					h.t.Errorf("the organisation issues its creator's ID: %v", err)
					reply(http.StatusConflict, map[string]any{"code": "request_refused"})
					return
				}
			}
		} else if !h.active {
			// The same instruction again, signed as the registered ID.
			if h.response == nil {
				reply(http.StatusForbidden, map[string]any{"code": "no_bound_person"})
				return
			}
			if err := h.found(r.Context(), id, signer); err != nil {
				h.t.Errorf("the organisation is made: %v", err)
				reply(http.StatusInternalServerError, map[string]any{"code": "founding_failed"})
				return
			}
			h.bound = map[string]any{"did_aw": id, "did_key": signer, "custody": "self", "domain": h.domain}
		}
		reply(http.StatusAccepted, map[string]any{"domain": h.domain, "state": "creating"})
	case "GET " + sessionPath + "/organizations/" + h.domain:
		coordinates := map[string]any{"domain": h.domain, "state": "creating", "registry_origin": h.pin, "namespace": nil,
			"admin_team_id": nil, "main_team": nil, "first_admin": map[string]any{"did_aw": nil}, "waiting_on": nil, "founder": map[string]any{"state": "pending"}}
		if h.response != nil {
			coordinates["founder"] = map[string]any{"state": "issued", "response_b64url": base64.RawURLEncoding.EncodeToString(h.response)}
		}
		if h.active {
			h.recorded++
		}
		if h.recorded > 1 {
			coordinates["first_admin"] = map[string]any{"did_aw": h.bound["did_aw"]}
		}
		if h.recorded > 2 {
			coordinates["state"] = "active"
			coordinates["namespace"] = map[string]any{"controller_did": didOf(h.controller), "epoch": h.epoch}
			coordinates["admin_team_id"], coordinates["main_team"] = "admin:"+h.domain, awid.BuildTeamID(h.domain, orgcreate.MainTeam)
		}
		reply(http.StatusOK, coordinates)
	case "POST " + sessionPath + "/person/bind":
		// A new session of the account is told who its key is.
		if h.bound == nil || h.bound["did_aw"] != r.Header.Get(awid.HeaderIdentityID) || h.bound["did_key"] != signer {
			reply(http.StatusForbidden, map[string]any{"code": "not_a_person"})
			return
		}
		reply(http.StatusOK, map[string]any{"person": h.bound})
	default:
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, sessionPath+"/organizations/") {
			reply(http.StatusNotFound, map[string]any{"code": "organisation_unknown"})
			return
		}
		h.t.Errorf("unexpected hosted sign-in request %s %s", r.Method, r.URL.Path)
		reply(http.StatusInternalServerError, nil)
	}
}

// signInHostedFounder signs alice in at a hosted service and has her make
// her first organisation there, which issues her ID: signInHostedAs.
func signInHostedFounder(t *testing.T, ctx context.Context, w foundedWorld) personlocal.Selection {
	t.Helper()
	o := hostedFounderLoginOptions(t, w)
	return signInHosted(t, ctx, w, o)
}

// signInAccount signs o's address in at o's hosted service, as `aweb auth
// login` does (founderauth Open, LoginSession, Finish), and selects the
// sign-in, as `aweb auth select` does. The sign-in makes an account only:
// the person has no ID until an organisation issues one.
func signInAccount(t *testing.T, ctx context.Context, o founderauth.Options) personlocal.Selection {
	t.Helper()
	p, err := founderauth.Open(o)
	if err != nil {
		t.Fatalf("open the sign-in of %s: %v", o.Address, err)
	}
	defer p.Close()
	if err := p.LoginSession(ctx, func(context.Context) (string, error) { return "68195342", nil }); err != nil {
		t.Fatalf("the sign-in of %s: %v", o.Address, err)
	}
	if signed, err := p.Finish(ctx); err != nil || signed.Status != founderauth.StatusAccount || signed.ID != "" {
		t.Fatalf("the sign-in of %s makes an account only: %+v, %v", o.Address, signed, err)
	}
	if err := p.Choose(ctx); err != nil {
		t.Fatalf("select %s: %v", o.Address, err)
	}
	selection, err := personlocal.SignedIn()
	if err != nil || selection.Kind != "hosted" || selection.ID != "" || selection.Domain != "" || selection.Address != o.Address {
		t.Fatalf("the selection of %s: %+v, %v", o.Address, selection, err)
	}
	var none *personlocal.NoIDError
	if _, err := personlocal.Selected(); !errors.As(err, &none) {
		t.Fatalf("%s, who has no ID, is a person who can sign: %v", o.Address, err)
	}
	return selection
}

// signInHosted signs o's address in (signInAccount) and has them make their
// first organisation at the service, named as their address is, as `aweb
// org create` does (WaitOrganisation): that organisation issues their ID,
// at its own domain under the world's person namespace, and the sign-in in
// use becomes that person.
func signInHosted(t *testing.T, ctx context.Context, w foundedWorld, o founderauth.Options) personlocal.Selection {
	t.Helper()
	signInAccount(t, ctx, o)
	p, err := founderauth.Open(o)
	if err != nil {
		t.Fatalf("open the sign-in of %s: %v", o.Address, err)
	}
	defer p.Close()
	name, _, _ := strings.Cut(o.Address, "@")
	domain := name + "." + w.person.Domain
	created, err := p.WaitOrganisation(ctx, name, canonicalDir(t), name, false)
	if err != nil || created.Status != "created" || created.Domain != domain || created.FounderID != p.ID() {
		t.Fatalf("the first organisation of %s: %+v, %v", o.Address, created, err)
	}
	selection, err := personlocal.Selected()
	if err != nil || selection.Kind != "hosted" || selection.ID != p.ID() || selection.Domain != domain || selection.Address != o.Address {
		t.Fatalf("the selection of %s: %+v, %v", o.Address, selection, err)
	}
	return selection
}

func hostedFounderLoginOptions(t *testing.T, w foundedWorld) founderauth.Options {
	t.Helper()
	_, o := newHostedIssuer(t, w)
	return o
}

// newHostedIssuer starts a hosted service for one account, alice's, and
// answers it with the options of her sign-in there.
func newHostedIssuer(t *testing.T, w foundedWorld) (*hostedIssuer, founderauth.Options) {
	t.Helper()
	issuer := &hostedIssuer{t: t, world: w.person, pin: w.pin, controller: newKey(t),
		invitations: awconfig.IDInvitationFileStore{Dir: filepath.Join(canonicalDir(t), "invitations")},
		issuance:    awconfig.IDIssuanceFileStore{Dir: filepath.Join(canonicalDir(t), "issuance")}}
	peer := httptest.NewServer(http.HandlerFunc(issuer.serve))
	t.Cleanup(peer.Close)
	issuer.origin = peer.URL
	return issuer, founderauth.Options{Origin: peer.URL, Address: "alice@example.test", Home: filepath.Join(canonicalDir(t), "sign-in"),
		Registry: w.pin, IssuerDomain: w.person.Domain, Resolver: w.person.Resolver, Client: peer.Client()}
}

// sent is how many creation instructions the service received signed by the
// sign-in's key alone, and how many signed as a registered ID.
func (h *hostedIssuer) sent() (bare, asID int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.instructions[false], h.instructions[true]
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
	// Signed in here she gives no person, and names which organisation makes
	// the team: she is an administrator of this one and of her own.
	previous := teamServiceResolver
	teamServiceResolver = resolver
	t.Cleanup(func() { teamServiceResolver = previous })
	noHomeSelected(t)
	atTerminal(t, nil)
	waitForHostedTeam(t, 0)
	service.answer(http.StatusAccepted, map[string]any{"status": "unsettled", "instruction_id": "instruction-2", "team_id": awid.BuildTeamID(w.domain, "crew")})
	var stdout, stderr bytes.Buffer
	if exit := runCLI([]string{"id", "team", "create", "--name", "crew", "--team", adminID}, &stdout, &stderr); exit != 0 || !strings.Contains(stdout.String(), "Team crew:"+w.domain+" is being made.") {
		t.Fatalf("create as the signed-in person: exit %d, %s%s", exit, stdout.String(), stderr.String())
	}
}
