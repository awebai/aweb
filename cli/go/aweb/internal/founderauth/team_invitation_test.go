//go:build !windows

package founderauth

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

func TestTeamInvitationCallsSendTheExactBodyUnderTheSession(t *testing.T) {
	subject, _ := testSubject(t)
	const session = "session_abcdefghijklmnopQRSTUV012"
	inspectBody := json.RawMessage(`{"token":"aw_inv_v1_fixture"}`)
	acceptBody := json.RawMessage(`{"identity_scope":"global","name":"bob","subject_did_key":"k","subject_id":"i","subject_id_chain":{},"token":"aw_inv_v1_fixture"}`)
	var answers []func(http.ResponseWriter)
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Header.Get(awid.HeaderIdentityID) != subject.ID {
			t.Errorf("%s was not signed as the session's person", r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/v1/cli/sessions/" + session + "/team-invitations/inspect":
			if !bytes.Equal(raw, inspectBody) {
				t.Errorf("inspect sent %s", raw)
			}
		case "/api/v1/cli/sessions/" + session + "/team-invitations/accept":
			if !bytes.Equal(raw, acceptBody) {
				t.Errorf("accept sent %s", raw)
			}
		default:
			t.Errorf("unexpected operation %s", r.URL.Path)
		}
		next := answers[0]
		answers = answers[1:]
		next(w)
	}))
	defer peer.Close()
	o := testOptions(t, peer.URL)
	o.Scopes = []string{"cli.person_bind", "cli.team_accept"}
	p, err := OpenSubject(o, subject)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	p.state.Session = &Session{ID: session}
	ctx := context.Background()
	reply := func(status int, body map[string]any) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(body)
		}
	}

	answers = append(answers, reply(200, map[string]any{"invite_id": "i1", "team_id": "design:acme.aweb.ai", "alias_hint": "bob", "expires_at": "2026-12-09T00:00:00Z", "status": "open"}))
	claim, err := p.InspectTeamInvitation(ctx, inspectBody)
	if err != nil || claim.TeamID != "design:acme.aweb.ai" || claim.AliasHint == nil || *claim.AliasHint != "bob" || claim.Status != "open" {
		t.Fatalf("inspect claim %+v, %v", claim, err)
	}

	target := TeamAdmissionTarget{InviteID: "i1", TeamID: "design:acme.aweb.ai", Name: "bob"}
	answers = append(answers, reply(202, map[string]any{"status": "unsettled", "invite_id": "i1", "admission_id": "a1", "certificate_id": "c1", "retry_after_seconds": 2}))
	admission, err := p.AcceptTeamInvitation(ctx, acceptBody, target)
	if err != nil || admission.Status != "unsettled" || admission.CertificateID != "c1" || admission.RetryAfterSeconds != 2 {
		t.Fatalf("pending acceptance %+v, %v", admission, err)
	}

	admitted := map[string]any{"status": "admitted", "invite_id": "i1", "admission_id": "a1", "certificate_id": "c1", "team_id": "design:acme.aweb.ai", "server_url": "https://x/api", "subject_id": subject.ID, "subject_did_key": subject.Key, "identity_scope": "global", "name": "bob", "team_cert": "cert", "certificate_status": "active"}
	answers = append(answers, reply(200, admitted))
	admission, err = p.AcceptTeamInvitation(ctx, acceptBody, target)
	if err != nil || admission.Status != "admitted" || admission.Name != "bob" {
		t.Fatalf("admitted acceptance %+v, %v", admission, err)
	}

	crossed := map[string]any{}
	for k, v := range admitted {
		crossed[k] = v
	}
	crossed["subject_id"] = "did:aw:someoneElse"
	answers = append(answers, reply(200, crossed))
	if _, err := p.AcceptTeamInvitation(ctx, acceptBody, target); !isCode(err, "admission_subject_mismatch") {
		t.Fatalf("an admission of another subject was accepted: %v", err)
	}

	answers = append(answers, reply(403, map[string]any{"code": "person_not_bound"}))
	if _, err := p.AcceptTeamInvitation(ctx, acceptBody, target); !isCode(err, "person_not_bound") {
		t.Fatalf("a refusal lost its code: %v", err)
	}

	// The admission must be the inspected invitation's, for its team and name,
	// whether it is still unsettled or admitted.
	for name, change := range map[string]map[string]any{
		"invitation": {"invite_id": "i2"},
		"team":       {"team_id": "other:acme.aweb.ai"},
		"name":       {"name": "mallory"},
	} {
		crossed := map[string]any{}
		for k, v := range admitted {
			crossed[k] = v
		}
		for k, v := range change {
			crossed[k] = v
		}
		answers = append(answers, reply(200, crossed))
		if _, err := p.AcceptTeamInvitation(ctx, acceptBody, target); !isCode(err, "admission_target_mismatch") {
			t.Errorf("an admission with another %s was accepted: %v", name, err)
		}
	}
	answers = append(answers, reply(202, map[string]any{"status": "unsettled", "invite_id": "i2", "admission_id": "a1", "certificate_id": "c1", "retry_after_seconds": 2}))
	if _, err := p.AcceptTeamInvitation(ctx, acceptBody, target); !isCode(err, "admission_target_mismatch") {
		t.Errorf("an unsettled admission of another invitation was accepted: %v", err)
	}
}
