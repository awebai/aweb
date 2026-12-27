package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/registryoperations"
)

// hostedInviter is the hosted service for somebody invited, by address, to a
// team of an organisation that exists at the real registry. The sign-in's
// routes are hostedIssuer's; the invitation's are here: inspect, the ID the
// organisation issues, and the acceptance, which registers the person's
// address and admits them with a real certificate.
type hostedInviter struct {
	*hostedIssuer
	teamID  string
	teamKey ed25519.PrivateKey
	// invited is the address the invitation was sent to, and signedIn the one
	// this sign-in is of.
	invited, signedIn string
	// answers are the refusals the ID's route gives first, in order, and
	// acceptsDown is how many acceptances fail.
	answers []string
	// inspection is the refusal of an account with no ID at the inspection.
	inspection  string
	acceptsDown int
	// requests are the distinct ID requests received, codes the sign-in codes
	// entered.
	requests []string
	codes    int
	member   *awid.TeamCertificate
}

const hostedInviteID = "7d3c8a50-0000-4000-8000-000000000001"

func (h *hostedInviter) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(raw))
	path, inSession := strings.CutPrefix(r.URL.Path, "/api/v1/cli/sessions/"+hostedIssuerSession)
	id := r.Header.Get(awid.HeaderIdentityID)
	signer, _, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "DIDKey "), " ")
	switch {
	case r.URL.Path == "/api/v1/cli/sign-in/start":
		var body struct{ Address string }
		_ = json.Unmarshal(raw, &body)
		h.signedIn = body.Address
	case r.URL.Path == "/api/v1/cli/sign-in/complete":
		h.codes++
	case inSession && path == "/person/bind":
		// The person is who the registry says holds that key.
		if key, err := h.registry().ResolveKeyAt(r.Context(), h.pin, id); err == nil && key.CurrentDIDKey == signer {
			h.bound = map[string]any{"did_aw": id, "did_key": signer, "custody": "self", "domain": h.domain}
		}
	}
	route, invitation := strings.CutPrefix(path, "/team-invitations/")
	if !inSession || !invitation {
		h.hostedIssuer.serve(w, r)
		return
	}
	reply := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	refuse := func(status int, code string) { reply(status, map[string]any{"code": code}) }
	if !slices.Contains(h.scopes, any("cli.team_accept")) {
		refuse(http.StatusForbidden, "scope_missing")
		return
	}
	if h.signedIn != h.invited {
		refuse(http.StatusNotFound, "invitation_unknown")
		return
	}
	switch route {
	case "inspect":
		if h.inspection != "" && id == "" {
			refuse(http.StatusConflict, h.inspection)
			return
		}
		reply(http.StatusOK, map[string]any{"invite_id": hostedInviteID, "team_id": h.teamID, "alias_hint": "bob",
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "status": "open"})
	case "identity":
		var body struct {
			Request string `json:"request_b64url"`
		}
		_ = json.Unmarshal(raw, &body)
		if !slices.Contains(h.requests, body.Request) {
			h.requests = append(h.requests, body.Request)
		}
		if id != "" {
			h.t.Errorf("an account with no ID asked for one as %s", id)
		}
		if len(h.answers) > 0 {
			code := h.answers[0]
			h.answers = h.answers[1:]
			if code == founderauth.IssuerPending {
				w.Header().Set("Retry-After", "0")
				refuse(http.StatusServiceUnavailable, code)
				return
			}
			refuse(http.StatusForbidden, code)
			return
		}
		request, err := base64.RawURLEncoding.DecodeString(body.Request)
		if err != nil {
			refuse(http.StatusBadRequest, "malformed")
			return
		}
		decoded, err := awid.DecodeIDCertificateRequest(request)
		if err != nil || decoded.InvitationID() != hostedInviteID || decoded.SubjectKey() != signer || decoded.Domain() != h.domain {
			h.t.Errorf("the request for the invited ID: %v", err)
			refuse(http.StatusBadRequest, "request_binding_mismatch")
			return
		}
		if h.response == nil {
			if h.response, err = h.issue(r.Context(), request); err != nil {
				h.t.Errorf("the organisation issues the invited ID: %v", err)
				refuse(http.StatusConflict, "request_conflict")
				return
			}
		}
		reply(http.StatusOK, map[string]any{"state": "issued", "response_b64url": base64.RawURLEncoding.EncodeToString(h.response)})
	case "accept":
		if h.acceptsDown > 0 {
			h.acceptsDown--
			refuse(http.StatusServiceUnavailable, "evidence_unavailable")
			return
		}
		var body struct{ Name string }
		_ = json.Unmarshal(raw, &body)
		if h.bound == nil || h.bound["did_aw"] != id {
			refuse(http.StatusForbidden, "no_bound_person")
			return
		}
		if h.member == nil {
			if err := h.admit(r.Context(), id, signer, body.Name); err != nil {
				h.t.Errorf("admit %s: %v", id, err)
				refuse(http.StatusInternalServerError, "admission_failed")
				return
			}
		}
		reply(http.StatusOK, map[string]any{"status": "admitted", "invite_id": hostedInviteID, "admission_id": "a1", "certificate_id": h.member.CertificateID,
			"team_id": h.teamID, "server_url": h.origin + "/api", "subject_id": id, "subject_did_key": signer, "identity_scope": "global", "name": body.Name,
			"team_cert": "-", "certificate_status": "active"})
	default:
		h.t.Errorf("unexpected invitation request %s", r.URL.Path)
		refuse(http.StatusInternalServerError, "unexpected")
	}
}

// admit registers the person's address in the organisation and then their
// certificate of the team, as the service's acceptance does.
func (h *hostedInviter) admit(ctx context.Context, didAW, didKey, name string) error {
	registry := h.registry()
	if _, err := registry.RegisterAddressAt(ctx, h.pin, h.domain, name, didAW, didKey, h.controller); err != nil {
		return err
	}
	member, err := awid.SignTeamCertificate(h.teamKey, awid.TeamCertificateFields{Team: h.teamID, MemberDIDKey: didKey, MemberDIDAW: didAW,
		MemberAddress: h.domain + "/" + name, Alias: name, IdentityScope: awid.IdentityModeGlobal})
	if err != nil {
		return err
	}
	_, team, err := awid.ParseTeamID(h.teamID)
	if err != nil {
		return err
	}
	if err := registry.RegisterCertificate(ctx, h.pin, h.domain, team, member, h.teamKey); err != nil {
		return err
	}
	h.member = member
	return nil
}

// Somebody with nothing, invited to a hosted team, joins with one command
// and one emailed code: the organisation that invited them issues their ID,
// for a key made on their machine, and their address, and admits them. What
// stops half way goes on with the same command, and asks for no new code.
func TestAnInvitedPersonWithNoIDJoinsWithOneCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	// Alice makes her organisation, and a team in it.
	alice, options := newHostedIssuer(t, w)
	signInHosted(t, ctx, w, options)
	teamKey := newKey(t)
	if _, err := registryoperations.CreateTeam(ctx, w.person.Resolver, w.pin, alice.domain, "builders", "Builders", didOf(teamKey), alice.controller); err != nil {
		t.Fatal(err)
	}
	issuer, _ := newHostedIssuer(t, w)
	issuer.domain, issuer.controller = alice.domain, alice.controller
	service := &hostedInviter{hostedIssuer: issuer, teamID: awid.BuildTeamID(alice.domain, "builders"), teamKey: teamKey, invited: "bob@example.test"}
	peer := httptest.NewServer(http.HandlerFunc(service.serve))
	t.Cleanup(peer.Close)
	issuer.origin = peer.URL
	envelope, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_hostedJoinNewcomerBearer", "a": peer.URL + "/api"})
	invitation := "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(envelope)

	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	join := func(address, typed string) (int, hostedJoinOutput, string) {
		t.Helper()
		noHomeSelected(t)
		atTerminal(t, nil)
		var out, errOut bytes.Buffer
		root := newRootCommand(&out, &errOut)
		root.SetIn(strings.NewReader(invitation + "\n" + typed))
		root.SetArgs([]string{"team", "join", "--address", address, "--registry", w.pin, "--json"})
		exit := 0
		if err := root.ExecuteContext(ctx); err != nil {
			exit = reportCommandError(root, root.OutOrStdout().(*trackedWriter), err, true)
		}
		var answer hostedJoinOutput
		_ = json.Unmarshal(out.Bytes(), &answer)
		return exit, answer, out.String() + errOut.String()
	}
	// A join writes the organisation's settings where it is run.
	onAMachineOfTheirOwn := func() {
		home := canonicalDir(t)
		t.Setenv("HOME", home)
		t.Chdir(home)
	}

	// Eve was forwarded it: she is told, and gets no ID.
	onAMachineOfTheirOwn()
	if exit, _, said := join("eve@example.test", "12345678\n"); exit != 2 || !strings.Contains(said, "invitation_unknown") || len(service.requests) != 0 {
		t.Fatalf("a forwarded invitation: exit %d, %d requests\n%s", exit, len(service.requests), said)
	}

	// Bob's inviter may not issue an ID: he is told who can, and has none.
	onAMachineOfTheirOwn()
	service.codes, service.completed, service.answers = 0, false, []string{"issuing_team_required"}
	if exit, _, said := join("bob@example.test", "12345678\n"); exit != 2 || !strings.Contains(said, "join_needs_an_id") {
		t.Fatalf("an inviter who cannot issue: exit %d\n%s", exit, said)
	}
	// Or she made it with an aweb that did not tell her that it gives an ID.
	// The service says so when the invitation is inspected, before any
	// request, or when the ID is asked for.
	service.inspection = "invitation_gives_no_id"
	if exit, _, said := join("bob@example.test", ""); exit != 2 || !strings.Contains(said, "invitation_gives_no_id") || !strings.Contains(said, "Ask them to update aweb and invite you again.") || len(service.requests) != 1 {
		t.Fatalf("an invitation that gives no ID, inspected: exit %d, %d requests\n%s", exit, len(service.requests), said)
	}
	service.inspection = ""
	service.answers = []string{"invitation_gives_no_id"}
	if exit, _, said := join("bob@example.test", ""); exit != 2 || !strings.Contains(said, "invitation_gives_no_id") || !strings.Contains(said, "Ask them to update aweb and invite you again.") {
		t.Fatalf("an invitation that gives no ID: exit %d\n%s", exit, said)
	}
	refused := len(service.requests)
	// Then she may. The organisation takes a moment to sign, and the service
	// fails at the acceptance: Bob has his ID, and is in use here.
	service.answers, service.acceptsDown = []string{founderauth.IssuerPending, founderauth.IssuerPending}, 1
	exit, stopped, said := join("bob@example.test", "")
	if exit != 2 || stopped.Identity.Status != "registered" || stopped.Identity.Domain != alice.domain || stopped.Admission.Status != "refused" ||
		strings.Count(said, "Waiting for "+alice.domain+" to sign.") != 1 || stopped.Identity.KeyNotice != foundercli.AccountKeyNotice("").Loss {
		t.Fatalf("a join stopped at its acceptance: exit %d %+v\n%s", exit, stopped, said)
	}
	// One request for each refused invitation, and one, sent each time, for
	// the one that gives the ID.
	if refused != 2 || len(service.requests) != 3 {
		t.Fatalf("%d and then %d distinct requests for Bob's ID, want 2 and 3", refused, len(service.requests))
	}
	// The same command finishes, with the same ID and no other code.
	exit, joined, said := join("bob@example.test", "")
	if exit != 0 || joined.Identity != (hostedJoinIdentity{Status: "registered", ID: stopped.Identity.ID, DIDKey: stopped.Identity.DIDKey, Domain: alice.domain}) ||
		joined.Admission.Status != "joined" || joined.Admission.TeamID != service.teamID || joined.Admission.Alias != "bob" || joined.Admission.Membership != "active" {
		t.Fatalf("the join: exit %d %+v\n%s", exit, joined, said)
	}
	if service.codes != 1 {
		t.Fatalf("Bob entered %d codes, want 1", service.codes)
	}

	// The registry holds his key and his address in Alice's organisation, and
	// he is the person in use on his machine, with his own key.
	registry := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), w.person.Resolver)
	if err := registry.TrustRegistryOrigin(w.pin); err != nil {
		t.Fatal(err)
	}
	address, _, err := registry.GetNamespaceAddressAt(ctx, w.pin, alice.domain, "bob")
	if err != nil || address.DIDAW != joined.Identity.ID || address.CurrentDIDKey != joined.Identity.DIDKey {
		t.Fatalf("the address %s/bob: %+v, %v", alice.domain, address, err)
	}
	selection, err := personlocal.Selected()
	if err != nil || selection.ID != joined.Identity.ID || selection.Domain != alice.domain || selection.Address != "bob@example.test" {
		t.Fatalf("the person in use: %+v, %v", selection, err)
	}
	if organizations, err := personlocal.Organizations(selection); err != nil || !slices.Equal(organizations, []string{alice.domain}) {
		t.Fatalf("Bob's organizations: %v, %v", organizations, err)
	}

	// Carol signs in first and is invited after: her sign-in is the one the
	// ID would be for, so the join asks for no code, and a refusal leaves her
	// signed in as she was.
	onAMachineOfTheirOwn()
	service.hostedIssuer.response, service.bound, service.member, service.completed = nil, nil, nil, false
	service.invited, service.requests, service.codes = "carol@example.test", nil, 0
	service.invitations = awconfig.IDInvitationFileStore{Dir: filepath.Join(canonicalDir(t), "invitations")}
	service.issuance = awconfig.IDIssuanceFileStore{Dir: filepath.Join(canonicalDir(t), "issuance")}
	account := signInAccount(t, ctx, founderauth.Options{Origin: peer.URL, Address: "carol@example.test", Registry: w.pin, Resolver: teamServiceResolver})
	if account.ID != "" {
		t.Fatalf("Carol's sign-in has an ID: %+v", account)
	}
	for code, words := range map[string]string{
		"founding_another_organisation": "Your ID is being issued by an organization you began on another machine or in the browser. Finish that one first, then run the same command again.",
		"request_conflict":              "You are already joining another organization or team, which gives you your ID. Finish that first, then run the same command again.",
		"invitation_expired":            "This invitation is no longer open.",
	} {
		// The service says it at the inspection or when the ID is asked for.
		service.inspection = code
		if exit, _, said := join("carol@example.test", ""); exit != 2 || !strings.Contains(said, code) || !strings.Contains(said, words) {
			t.Fatalf("Carol's join, inspected: exit %d, want %s\n%s", exit, code, said)
		}
		service.inspection, service.answers = "", []string{code}
		if exit, _, said := join("carol@example.test", ""); exit != 2 || !strings.Contains(said, code) || !strings.Contains(said, words) || service.codes != 1 {
			t.Fatalf("Carol's join: exit %d, %d codes, want %s\n%s", exit, service.codes, code, said)
		}
	}
	// A refused request is not kept: each join made its own, and none is in
	// the way of an organization she makes herself.
	if len(service.requests) != 3 {
		t.Fatalf("%d distinct requests for Carol's ID, want 3", len(service.requests))
	}
	if now, err := personlocal.SignedIn(); err != nil || now != account {
		t.Fatalf("after a refused join Carol is signed in as %+v, %v", now, err)
	}
}
