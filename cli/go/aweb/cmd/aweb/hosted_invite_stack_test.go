package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// The founder, through her selected custody, invites an email address into
// an ordinary team her organisation's hosted service holds: the request is
// signed with her admin membership's certificate and her chain, to the
// service her admin team's server record names, and the minted invitation
// is printed. An outstanding invitation is replaced, once; an answer for
// another team refuses.
func TestHostedInviteMintsAsTheFoundersAdminMembership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	dir, err := awconfig.HumanRecordDir(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	adminID := awid.BuildTeamID(w.domain, "admin")
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(dir, adminID)
	if err != nil {
		t.Fatal(err)
	}
	wantCert, err := awid.EncodeTeamCertificateHeader(cert)
	if err != nil {
		t.Fatal(err)
	}
	teamID := awid.BuildTeamID(w.domain, "builders")

	var base string
	var answers []func(http.ResponseWriter)
	mints, team, replacing := 0, "builders", false
	// said is what the running command has shown its person so far, and nothing
	// of its answer.
	var said func() string
	organisation := w.domain
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method+" "+r.URL.Path != "POST /api/v1/organisations/member-invitations" {
			t.Errorf("unexpected service operation %s %s", r.Method, r.URL.Path)
			w.WriteHeader(500)
			return
		}
		mints++
		if r.Header.Get(awid.HeaderTeamCertificate) != wantCert || r.Header.Get(awid.HeaderIDChain) == "" || r.Header.Get(awid.HeaderSignedPayload) == "" {
			t.Error("the mint was not signed with the founder's admin membership and chain")
		}
		var asked map[string]any
		json.Unmarshal(body, &asked)
		if (asked["replace"] == true) != replacing {
			t.Errorf("the mint asked %v", asked)
		}
		// She read that they are given an ID before she signed that they are.
		if asked["issue_id"] != true || !strings.Contains(said(), "If they have no ID yet, "+organisation+" gives them one when they accept.\n") {
			t.Errorf("the mint asked %v, and the inviter had read %q", asked, said())
		}
		if asked["team"] != team || asked["address"] != "bob@example.test" || asked["alias_hint"] != "bob" {
			t.Errorf("the mint asked %v", asked)
		}
		replacing = false
		next := answers[0]
		answers = answers[1:]
		next(w)
	}))
	// A team's server is named by host, as the stack's own is (an http
	// localhost origin in development; a literal IP is refused).
	peer.Start()
	defer peer.Close()
	base = "http://localhost:" + strconv.Itoa(peer.Listener.Addr().(*net.TCPAddr).Port) + "/api"
	envelope, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_hostedInviteStackBearer", "a": base})
	token := "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(envelope)
	claim := func(team string) map[string]any {
		return map[string]any{"invite_id": "7d3c8a50-0000-4000-8000-000000000002", "team_id": team, "server_url": base,
			"subject_id": nil, "subject_did_key": nil, "subject_kind": "person", "identity_scope": "global",
			"alias_hint": "bob", "expires_at": "2026-12-10T00:00:00Z", "token": token}
	}
	withHint := func(hint any) map[string]any {
		c := claim(teamID)
		c["alias_hint"] = hint
		return c
	}
	reply := func(status int, v any) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(v)
		}
	}

	// The admin team's service is the hosted service the invite names.
	resolver := w.stack.TXTResolver()
	if _, err := setTeamServer(ctx, "admin", w.domain, base, resolver, founderTeamAuthority(w.home, resolver)); err != nil {
		t.Fatalf("publish the admin team's service: %v", err)
	}
	previous := teamServiceResolver
	teamServiceResolver = resolver
	t.Cleanup(func() { teamServiceResolver = previous })
	noHomeSelected(t)
	invite := func() (string, error) {
		var out, errOut bytes.Buffer
		said = errOut.String
		root := newRootCommand(&out, &errOut)
		root.SetArgs([]string{"team", "invite", "Bob@Example.test", "--hosted", "--service", base, "--team", teamID, "--name", "bob",
			"--human", selection.ID, "--human-domain", selection.Domain, "--json"})
		err := root.Execute()
		return out.String() + errOut.String(), err
	}

	// Signed in here and at the terminal, she gives only whom, where and as
	// what; the service is her admin team's.
	atTerminal(t, nil)
	answers = append(answers, reply(200, claim(teamID)))
	var plain, plainErr bytes.Buffer
	said = plainErr.String
	short := newRootCommand(&plain, &plainErr)
	short.SetArgs([]string{"team", "invite", "bob@example.test", "--team", teamID, "--name", "bob"})
	if err := short.Execute(); err != nil || !strings.Contains(plain.String(), token) {
		t.Fatalf("the invite with no person or service given: %v\n%s%s", err, plain.String(), plainErr.String())
	}
	// With no team given, she invites into the ordinary team she is in.
	team = "main"
	answers = append(answers, reply(200, claim(awid.BuildTeamID(w.domain, "main"))))
	plain.Reset()
	plainErr.Reset()
	short = newRootCommand(&plain, &plainErr)
	short.SetArgs([]string{"team", "invite", "bob@example.test", "--name", "bob"})
	if err := short.Execute(); err != nil || !strings.Contains(plain.String(), "to main:"+w.domain) {
		t.Fatalf("the invite with no team given: %v\n%s%s", err, plain.String(), plainErr.String())
	}
	team = "builders"
	// The service may be named by its origin, without its API mount.
	answers = append(answers, reply(200, claim(teamID)))
	named := base
	base = strings.TrimSuffix(base, "/api")
	if out, err := invite(); err != nil {
		t.Fatalf("the invite naming the service's origin: %v\n%s", err, out)
	}
	base = named

	answers = append(answers, reply(200, claim(teamID)))
	out, err := invite()
	if err != nil {
		t.Fatalf("the hosted invite: %v\n%s", err, out)
	}
	var got hostedInviteOutput
	if err := json.Unmarshal([]byte(strings.SplitN(out, "\n", 2)[0]), &got); err != nil {
		t.Fatalf("the hosted invite's answer: %v: %s", err, out)
	}
	if got.Status != "invited" || got.TeamID != teamID || got.Address != "bob@example.test" || got.AliasHint != "bob" || got.Invitation != token {
		t.Fatalf("the hosted invite answered %+v", got)
	}

	// An inviter who admits people and gives out no ID is told whom it is for.
	noIDs := claim(teamID)
	noIDs["issues_ids"] = false
	answers = append(answers, reply(200, noIDs))
	plain.Reset()
	plainErr.Reset()
	said = plainErr.String
	short = newRootCommand(&plain, &plainErr)
	short.SetArgs([]string{"team", "invite", "bob@example.test", "--team", teamID, "--name", "bob"})
	if err := short.Execute(); err != nil || !strings.Contains(plain.String(), "You can invite people who already use aweb. To invite someone new, ask an admin of "+w.domain+".\n") {
		t.Fatalf("an inviter who gives no ID: %v\n%s%s", err, plain.String(), plainErr.String())
	}

	// An outstanding invitation is replaced, once and only when it is.
	outstanding := func(w http.ResponseWriter) {
		replacing = true
		reply(409, map[string]any{"code": "invitation_already_outstanding"})(w)
	}
	answers = append(answers, outstanding, reply(200, claim(teamID)))
	if out, err := invite(); err != nil || !strings.Contains(out, token) || !strings.Contains(out, `"replaced":true`) {
		t.Fatalf("an outstanding invitation was not replaced: %v\n%s", err, out)
	}
	// The service does not hold the keys of the founder's own domain.
	answers = append(answers, reply(403, map[string]any{}))
	if _, err := invite(); !hostedRefusal(err, "invite_by_id") || !strings.Contains(err.Error(), "aweb team invite ID --human-domain DOMAIN --name NAME --team "+teamID) {
		t.Fatalf("an invitation the service will not make: %v", err)
	}
	answers = append(answers, outstanding, reply(409, map[string]any{"code": "invitation_already_accepted"}))
	if _, err := invite(); !hostedRefusal(err, "invitation_already_accepted") {
		t.Fatalf("an accepted invitation: %v", err)
	}
	// A refusal a person must act on carries the service's sentence and its
	// page (aweb-aehl): the 4th seat on Free, as the hosted service writes it
	// (aweb-cloud member_invitation_routes.py _seat_taken, at 0ac6561). The
	// sentence is printed as the service wrote it; the page, which it holds
	// already, is not repeated.
	page := "https://dashboard.example.test/organisations/" + w.domain
	sentence := "Free holds 3 people and this organisation has 3: to invite another, pay for Business ($50 per person a month) at " + page + ", then invite again."
	answers = append(answers, reply(402, map[string]any{"code": "needs_business", "message": sentence, "page": page}))
	if _, err := invite(); !hostedRefusal(err, "needs_business") || err.Error() != sentence {
		t.Fatalf("the 4th seat on Free: %v", err)
	}
	// A page the sentence does not hold follows it.
	answers = append(answers, reply(402, map[string]any{"code": "needs_business", "message": "Pay for Business, then invite again.", "page": page}))
	if _, err := invite(); !hostedRefusal(err, "needs_business") || err.Error() != "Pay for Business, then invite again.\n"+page {
		t.Fatalf("a sentence without its page: %v", err)
	}
	// An older service refuses the request it does not know. She is told where
	// it can be done, and nothing is sent again without what she agreed to.
	answers = append(answers, reply(400, map[string]any{"code": "malformed"}))
	before := mints
	if _, err := invite(); !hostedRefusal(err, "service_older_than_client") || mints != before+1 ||
		!strings.Contains(err.Error(), "no invitation was made") || !strings.Contains(err.Error(), "in your browser, on the page of "+w.domain+" at "+strings.TrimSuffix(base, "/api")) {
		t.Fatalf("an older service: %d mints, %v", mints-before, err)
	}
	// Another admin's invitation is not this one's to replace.
	answers = append(answers, outstanding, reply(409, map[string]any{"code": "invitation_already_outstanding"}))
	if _, err := invite(); !hostedRefusal(err, "invitation_already_outstanding") || !strings.Contains(err.Error(), "another admin") {
		t.Fatalf("another admin's invitation: %v", err)
	}
	// A gateway's failure may hide a replacement that was made.
	answers = append(answers, outstanding, func(w http.ResponseWriter) { w.WriteHeader(502) })
	if _, err := invite(); err == nil || !strings.Contains(err.Error(), "may or may not have been made") {
		t.Fatalf("a replacement whose answer was lost: %v", err)
	}
	answers = append(answers, reply(200, claim(awid.BuildTeamID(w.domain, "other"))))
	if _, err := invite(); !hostedRefusal(err, "invitation_answer_invalid") {
		t.Fatalf("an invitation for another team was accepted: %v", err)
	}
	// The name Alice fixed is part of the invitation: a changed or dropped
	// name in the answer refuses before the token is given out.
	answers = append(answers, reply(200, withHint("mallory")))
	if _, err := invite(); !hostedRefusal(err, "invitation_answer_invalid") {
		t.Fatalf("an invitation with another fixed name was accepted: %v", err)
	}
	answers = append(answers, reply(200, withHint(nil)))
	if _, err := invite(); !hostedRefusal(err, "invitation_answer_invalid") {
		t.Fatalf("an invitation that dropped the fixed name was accepted: %v", err)
	}
	// A live service the admin team's server record does not name receives
	// nothing: the invite refuses before sending.
	var strays int
	stray := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { strays++; w.WriteHeader(500) }))
	defer stray.Close()
	elsewhere := base
	base = "http://localhost:" + strconv.Itoa(stray.Listener.Addr().(*net.TCPAddr).Port) + "/api"
	if _, err := invite(); err == nil || strays != 0 {
		t.Fatalf("an invite to a service the team does not name: %v, %d requests reached it", err, strays)
	}
	base = elsewhere
	if mints != 20 {
		t.Fatalf("the service saw %d mints for fifteen invites, five of them replacing", mints)
	}
}

func hostedRefusal(err error, code string) bool {
	var typed *refusal
	return errors.As(err, &typed) && typed.code == code
}
