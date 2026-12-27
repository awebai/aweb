package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// heldPersonService stands in for the hosted service of a person who signed up in
// the browser: it holds the person's key, and signs their machine's parent
// certificate once the person approves this exact machine in the browser
// (aweb-aeie; docs/design/oats-machine-identity.md §3.2). Its signing side
// is aweb's own (invite, receive, approve), with the person's key, so the
// certificate is the contract's own and the client registers it at the real
// stack registry itself. The wire is the one agreed with the service
// (machine/prepare, machine/issue).
type heldPersonService struct {
	t      *testing.T
	person personWorld
	// invitations and issuance are the service's own records.
	invitations awconfig.IDInvitationFileStore
	issuance    awconfig.IDIssuanceFileStore
	origin      string
	resolver    awid.TXTResolver
	mu          sync.Mutex
	scopes      []any
	// invitation, request and approved are the one machine request of the
	// session, as the service keeps it.
	invitation string
	request    string
	key        string
	reads      int
	approvals  int
	// fingerprint, when set, is what the service says the key's fingerprint
	// is, in place of the request's.
	fingerprint string
	// ends, when set, are the codes with which the next requests end without
	// a certificate, one each; the prepare after it invites anew.
	ends []string
	// organizations is what the service answers the session's read of the
	// person's organizations, and organizationsDown has it answer 503.
	organizations     []map[string]any
	organizationsDown bool
	// memberships is the person's certificate of each team, by team ID, as
	// the service answers the session's read of it.
	memberships map[string]string
	// appsPage is the page that the service names for a team's apps, if any.
	appsPage string
	// rosters is each team's members as the registry lists them to one, by
	// team ID.
	rosters map[string][]awid.RegistryCertificate
	// apps are the IDs of each team's installed apps, by team.
	apps map[string][]string
	// minted is the team server's answer to the mint the service signs as
	// the person, less its token, for the body asked; mintToken is the token
	// the service draws; mintRefusal, when set, is why the mint is refused.
	// mints are the bodies asked, and mintSettled whether the last one has
	// been answered.
	minted      func(asked map[string]any) map[string]any
	mintToken   string
	mintRefusal string
	mints       []map[string]any
	mintReads   int
	mintSettled bool
	// nobodyYet is an account whose person has not begun in the browser: the
	// session names none, and every organization is unknown.
	nobodyYet bool
	// mail, when set, serves the session's mail (held_mail_test.go).
	mail *heldMailDoor
	// mintStalls has the service never settle the mint it was asked.
	mintStalls bool
}

const heldApproveURL = "https://dashboard.example.test/machines/approve/7f3a"

func (h *heldPersonService) parent() map[string]any {
	return map[string]any{"kind": "identity", "id": h.person.Person.StableID}
}

// approve signs the machine's request as the person, with the service's copy
// of their key, as aweb's own approval does (approveIDChild): the person's
// chain read and checked current first, then the certificate.
func (h *heldPersonService) approve(ctx context.Context) ([]byte, error) {
	person, err := loadHumanParent(h.person.Domain, h.person.Person.StableID)
	if err != nil {
		return nil, err
	}
	status, err := pinnedStatus(ctx, h.resolver, h.person.Domain, h.person.Person.RegistryURL)
	if err != nil {
		return nil, err
	}
	subject := awid.IDChainSubject{ID: h.person.Person.StableID, DIDKey: h.person.Person.DIDKey}
	evidence := status.IDChainEvidence(ctx, person.chain, subject, h.person.Domain)
	sign := awid.HumanSigner(h.person.Keychain, h.person.Person.StableID, "the service signs the machine", func(string) ([]byte, error) { return []byte(personPassphrase), nil })
	// The person's click in the browser is the approval.
	return awid.ApproveIDChildRequest(h.invitations, h.issuance, h.request, awid.IDHumanApproval{Interactive: true, Confirmed: true},
		person.chain["certificates"].([]any), evidence, sign, time.Now())
}

// invite is the service's answer to a prepare for the machine id with key:
// its one invitation, made at the first prepare, with the person as parent.
func (h *heldPersonService) invite(id, key string) (map[string]any, bool) {
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if h.invitation == "" {
		invitation, err := awid.GenerateUUID4()
		if err != nil {
			h.t.Error(err)
			return nil, false
		}
		if err := h.invitations.PutInvitation(&awid.IDInvitation{InvitationID: invitation, Mode: awid.IDInvitationSelfCustodial, Parent: h.parent(), Domain: h.person.Domain,
			Kind: "agent", Recipient: id, ExpiresAt: time.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05Z"), Subject: &awid.IDInvitationSubject{ID: id, Key: key}}); err != nil {
			h.t.Errorf("the service invites the machine: %v", err)
			return nil, false
		}
		h.invitation, h.key = invitation, key
	}
	return map[string]any{"invitation": map[string]any{
		"invitation_id": h.invitation, "parent": map[string]any{"kind": "identity", "id": h.person.Person.StableID},
		"domain": h.person.Domain, "kind": "agent", "recipient": map[string]any{"did_aw": id, "did_key": h.key}, "expires_at": later,
	}, "registry_origin": h.person.Person.RegistryURL}, true
}

// receive takes the machine's request against the service's invitation, once.
func (h *heldPersonService) receive(request []byte) bool {
	if h.request != "" {
		return true
	}
	received, err := awid.ReceiveIDChildRequest(h.invitations, h.parent(), request)
	if err != nil {
		h.t.Errorf("the service receives the machine's request: %v", err)
		return false
	}
	h.request = received.Request.RequestID
	return true
}

func (h *heldPersonService) serve(w http.ResponseWriter, r *http.Request) {
	if h.mail != nil && h.mail.serve(w, r) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	reply := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	sessionPath := "/api/v1/cli/sessions/" + hostedIssuerSession
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	pending := func() {
		fingerprint := h.fingerprint
		if fingerprint == "" {
			fingerprint, _ = awid.IDKeyFingerprint(h.key)
		}
		reply(http.StatusAccepted, map[string]any{"state": "pending", "approve_url": heldApproveURL, "key_fingerprint": fingerprint, "expires_at": later})
	}
	if h.nobodyYet {
		answer := reply
		reply = func(status int, body any) {
			if session, ok := body.(map[string]any); ok && session["person"] != nil {
				session["person"] = nil
			}
			answer(status, body)
		}
		if strings.HasPrefix(r.URL.Path, sessionPath+"/organizations/") {
			reply(http.StatusNotFound, map[string]any{"code": "organisation_unknown"})
			return
		}
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /api/v1/cli/sign-in/start":
		var body struct {
			Scopes []any `json:"scopes"`
		}
		_ = json.Unmarshal(raw, &body)
		h.scopes = body.Scopes
		reply(http.StatusAccepted, map[string]any{"attempt_id": hostedIssuerAttempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": h.person.Domain, "permissions": []string{"This code lets the computer that asked add your agents to your teams."}})
	case "POST /api/v1/cli/sign-in/complete", "GET " + sessionPath:
		reply(http.StatusOK, map[string]any{
			"session": map[string]any{"session_id": hostedIssuerSession, "account_id": hostedIssuerAccount, "scopes": h.scopes, "audience": h.origin, "expires_at": later, "idle_expires_at": later},
			"person":  map[string]any{"did_aw": h.person.Person.StableID, "did_key": h.person.Person.DIDKey, "custody": "service", "domain": h.person.Domain},
		})
	case "GET " + sessionPath + "/organizations":
		if h.organizationsDown {
			reply(http.StatusServiceUnavailable, map[string]any{"code": "evidence_unavailable"})
			return
		}
		listed := h.organizations
		if listed == nil {
			listed = []map[string]any{}
		}
		reply(http.StatusOK, map[string]any{"organizations": listed})
	case "POST " + sessionPath + "/machine/prepare":
		var body struct {
			ID  string `json:"subject_did_aw"`
			Key string `json:"subject_did_key"`
		}
		_ = json.Unmarshal(raw, &body)
		invitation, ok := h.invite(body.ID, body.Key)
		if !ok {
			reply(http.StatusInternalServerError, nil)
			return
		}
		reply(http.StatusOK, invitation)
	case "POST " + sessionPath + "/machine/issue":
		var body struct {
			Request string `json:"request_b64url"`
		}
		_ = json.Unmarshal(raw, &body)
		request, err := base64.RawURLEncoding.DecodeString(body.Request)
		if err != nil {
			reply(http.StatusBadRequest, map[string]any{"code": "malformed"})
			return
		}
		if !h.receive(request) {
			reply(http.StatusConflict, map[string]any{"code": "invitation_subject_mismatch"})
			return
		}
		pending()
	case "GET " + sessionPath + "/machine/issue":
		h.reads++
		if len(h.ends) > 0 {
			code := h.ends[0]
			h.ends, h.invitation, h.request, h.reads = h.ends[1:], "", "", 0
			reply(http.StatusForbidden, map[string]any{"code": code})
			return
		}
		// The person approves in the browser between the first read and
		// the second.
		if h.reads < 2 || h.fingerprint != "" {
			pending()
			return
		}
		response, err := h.approve(r.Context())
		if err != nil {
			h.t.Errorf("the service signs the machine: %v", err)
			reply(http.StatusConflict, map[string]any{"code": "approval_refused"})
			return
		}
		h.approvals++
		reply(http.StatusOK, map[string]any{"state": "issued", "response_b64url": base64.RawURLEncoding.EncodeToString(response)})
	default:
		if h.serveTeam(r, raw, sessionPath, reply) {
			return
		}
		if team, found := strings.CutPrefix(r.URL.Path, sessionPath+"/teams/"); found && r.Method == http.MethodGet && strings.HasSuffix(team, "/membership") {
			certificate, member := h.memberships[strings.TrimSuffix(team, "/membership")]
			if !member {
				reply(http.StatusNotFound, map[string]any{"code": "not_a_member"})
				return
			}
			reply(http.StatusOK, map[string]any{"certificate": certificate})
			return
		}
		h.t.Errorf("unexpected request to the service %s %s", r.Method, r.URL.Path)
		reply(http.StatusInternalServerError, nil)
	}
}

// serveTeam answers what the service does as the held person in a team of
// theirs: its roster, and the invitation of an agent of theirs, asked for
// and then read until it is made.
func (h *heldPersonService) serveTeam(r *http.Request, raw []byte, sessionPath string, reply func(int, any)) bool {
	rest, found := strings.CutPrefix(r.URL.Path, sessionPath+"/teams/")
	if !found {
		return false
	}
	team, what, _ := strings.Cut(rest, "/")
	scope := "cli.team_read"
	if strings.HasPrefix(what, "agent-invitations") {
		scope = "cli.agent_invite"
	}
	if !slices.Contains(h.scopes, any(scope)) {
		reply(http.StatusForbidden, map[string]any{"code": "scope_missing"})
		return true
	}
	if _, member := h.memberships[team]; !member {
		reply(http.StatusNotFound, map[string]any{"code": "not_a_member"})
		return true
	}
	switch r.Method + " " + what {
	case "GET members":
		reply(http.StatusOK, map[string]any{"members": h.rosters[team]})
	case "GET apps":
		answer := map[string]any{"team_id": team, "apps": h.apps[team]}
		if page := h.appsPage; page != "" {
			answer["page_url"] = page
		}
		reply(http.StatusOK, answer)
	case "POST agent-invitations":
		if len(h.mints) > 0 && !h.mintSettled {
			reply(http.StatusConflict, map[string]any{"code": "already_asking", "id": "asking-1"})
			return true
		}
		var asked map[string]any
		_ = json.Unmarshal(raw, &asked)
		h.mints, h.mintReads, h.mintSettled = append(h.mints, asked), 0, false
		reply(http.StatusAccepted, map[string]any{"state": "pending", "id": "asking-1", "token": h.mintToken})
	case "GET agent-invitations/asking-1":
		// The worker signs between the first read and the second.
		if h.mintReads++; h.mintReads < 2 || h.mintStalls {
			reply(http.StatusOK, map[string]any{"state": "pending"})
			return true
		}
		h.mintSettled = true
		if h.mintRefusal != "" {
			reply(http.StatusOK, map[string]any{"state": "refused", "code": h.mintRefusal})
			return true
		}
		reply(http.StatusOK, map[string]any{"state": "issued", "invitation": h.minted(h.mints[len(h.mints)-1])})
	default:
		return false
	}
	return true
}

// signInHeld signs the held person in, as aweb auth login does for an ID
// whose key the service holds, and returns the selection it leaves.
func signInHeld(t *testing.T, ctx context.Context, h *heldPersonService) personlocal.Selection {
	t.Helper()
	// A newcomer's machine has nobody signed in yet; the world's founder is
	// forgotten here, so the sign-in selects the held person.
	selected, err := awconfig.PathInUserState("selected-person", "selected.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(selected); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	peer := httptest.NewServer(http.HandlerFunc(h.serve))
	t.Cleanup(peer.Close)
	h.origin = peer.URL
	h.invitations = awconfig.IDInvitationFileStore{Dir: filepath.Join(canonicalDir(t), "service-invitations")}
	h.issuance = awconfig.IDIssuanceFileStore{Dir: filepath.Join(canonicalDir(t), "service-issuance")}
	p, err := founderauth.Open(founderauth.Options{Origin: peer.URL, Address: "bea@example.test",
		Registry: h.person.Person.RegistryURL, IssuerDomain: h.person.Domain, Resolver: h.resolver, Client: peer.Client()})
	if err != nil {
		t.Fatalf("open the sign-in: %v", err)
	}
	if err := p.LoginSession(ctx, func(context.Context) (string, error) { return "68195342", nil }); err != nil {
		t.Fatalf("the sign-in of a person whose key the service holds: %v", err)
	}
	signedIn, err := p.Finish(ctx)
	p.Close()
	if err != nil || signedIn.Status != "registered" || signedIn.ID != h.person.Person.StableID {
		t.Fatalf("finish the sign-in: %+v, %v", signedIn, err)
	}
	selection, err := personlocal.Selected()
	if err != nil || selection.ID != h.person.Person.StableID || selection.Domain != h.person.Domain {
		t.Fatalf("the selection a held sign-in leaves: %+v, %v", selection, err)
	}
	// aweb auth list names the held person, not this sign-in's own key.
	listed, err := founderauth.SignIns()
	if err != nil || len(listed) != 1 || listed[0] != selection {
		t.Fatalf("the sign-ins kept here: %+v, %v; want %+v", listed, err, selection)
	}
	// What would sign as the person here says the service holds the key.
	var refused *founderauth.Error
	if signer, err := founderauth.OpenSelectedPerson(ctx, selection.ID, selection.Domain); !errors.As(err, &refused) || refused.Code != "service_custody" {
		if signer.Close != nil {
			signer.Close()
		}
		t.Fatalf("open the held person's custody here: %v", err)
	}
	// Nor does this machine make an organisation as them: nothing here can
	// sign the instruction, and the service is asked for nothing (a request
	// it does not know fails the test).
	held, err := founderauth.OpenHeld(selection, h.resolver)
	if err != nil {
		t.Fatalf("open the held sign-in: %v", err)
	}
	defer held.Close()
	if _, err := held.CreateOrganisation(ctx, "acme", canonicalDir(t), "", false); !errors.As(err, &refused) || refused.Code != "service_custody" {
		t.Fatalf("an organisation made here as a held person: %v", err)
	}
	return selection
}

// A person who signed up in the browser, whose key the service holds, signs
// in and adds this machine: the machine makes its own key, the person
// approves it in the browser against the fingerprint the terminal shows, and
// the service's signature makes the machine theirs. Nothing on the machine
// holds the person's key (aweb-aeie).
func TestAPersonWhoseKeyTheServiceHoldsAddsTheirMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	h := &heldPersonService{t: t, person: w.person, resolver: resolver}
	selection := signInHeld(t, ctx, h)
	if !strings.Contains(strings.Join(func() []string {
		out := []string{}
		for _, s := range h.scopes {
			out = append(out, s.(string))
		}
		return out
	}(), " "), "cli.machine_add") {
		t.Fatalf("the sign-in asks for scopes %v, without cli.machine_add", h.scopes)
	}

	// Refused in the browser, or left too long: the terminal says which, and
	// the same command asks again.
	h.ends = []string{"approval_refused", "request_expired", "not_added"}
	for _, code := range slices.Clone(h.ends) {
		var not *refusal
		_, err := executeHeldMachineAdd(ctx, selection, resolver, io.Discard, 10*time.Millisecond)
		if !errors.As(err, &not) || not.code != code || not.message != machineApprovalEnds[code] || !strings.Contains(not.message, "aweb machine add again") {
			t.Fatalf("a request that ended %s: %v", code, err)
		}
		keepsTheStandard(t, not.message)
	}

	var shown bytes.Buffer
	out, err := executeHeldMachineAdd(ctx, selection, resolver, &shown, 10*time.Millisecond)
	if err != nil || out.Status != "added" || out.HumanID != h.person.Person.StableID {
		t.Fatalf("add the machine of a held person: %+v, %v\n%s", out, err, shown.String())
	}
	root, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	who, err := executeWho(ctx, resolvedHome(t, root), "", resolver)
	if err != nil || who.ID != out.ID || who.HumanID == nil || *who.HumanID != h.person.Person.StableID {
		t.Fatalf("the machine is %+v (%v), want its person %s", who, err, h.person.Person.StableID)
	}
	fingerprint, err := awid.IDKeyFingerprint(h.key)
	if err != nil {
		t.Fatal(err)
	}
	want := "To add this machine, approve it in your browser:\n  " + heldApproveURL + "\nCheck that the page shows this key: " + fingerprint + "\nWaiting for your approval…\n"
	if shown.String() != want || h.approvals != 1 {
		t.Fatalf("the add showed %q (approved %d times), want %q", shown.String(), h.approvals, want)
	}
	again, err := executeHeldMachineAdd(ctx, selection, resolver, &bytes.Buffer{}, 10*time.Millisecond)
	if err != nil || again.Status != "already_added" || again.ID != out.ID || h.approvals != 1 {
		t.Fatalf("add again: %+v, %v", again, err)
	}

	// Removed in the browser: one yes here, then the approval of a new one there.
	removeThisMachineElsewhere(t, ctx, resolver)
	prior := removerHere
	t.Cleanup(func() { removerHere = prior })
	var asked []string
	removerHere = func() machineRemover {
		return machineRemover{Terminal: func() error { return nil }, Confirm: func(question string) (bool, error) { asked = append(asked, question); return true, nil }}
	}
	h.mu.Lock()
	h.invitation, h.request, h.key = "", "", ""
	h.mu.Unlock()
	shown.Reset()
	back, err := executeHeldMachineAdd(ctx, selection, resolver, &shown, 10*time.Millisecond)
	if err != nil || back.Status != "added" || back.ID == out.ID || back.HumanID != h.person.Person.StableID || h.approvals != 2 {
		t.Fatalf("add it again after its removal: %+v, %v, approved %d times", back, err, h.approvals)
	}
	if len(asked) != 1 || !strings.HasPrefix(asked[0], "This computer was removed from your account.") || !strings.Contains(shown.String(), heldApproveURL) {
		t.Fatalf("it asked %q and showed %q", asked, shown.String())
	}
}

// The terminal's fingerprint is the machine's own key's; a service that names
// another one is refused before the person is asked to approve anything.
func TestAHeldMachineAddRefusesAServiceFingerprintThatIsNotTheMachines(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	h := &heldPersonService{t: t, person: w.person, resolver: resolver, fingerprint: "00000000-00000000-00000000-00000000"}
	selection := signInHeld(t, ctx, h)
	var shown bytes.Buffer
	var not *refusal
	if out, err := executeHeldMachineAdd(ctx, selection, resolver, &shown, 10*time.Millisecond); !errors.As(err, &not) || not.code != "machine_fingerprint_mismatch" {
		t.Fatalf("a service naming another key: %+v, %v", out, err)
	}
	if strings.Contains(shown.String(), heldApproveURL) || h.approvals != 0 {
		t.Fatalf("the person was sent to approve: %q (approved %d)", shown.String(), h.approvals)
	}
}
