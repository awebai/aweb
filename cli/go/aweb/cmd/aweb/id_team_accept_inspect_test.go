package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// A transport/closed-claim component control. The HTTP peer supplies claims;
// this is not a hosted-service writer or independent authority integration.
func TestHostedAcceptInspectionMatchesSubjectAndTeam(t *testing.T) {
	r := hostedAcceptRecordFixture(t)
	var answer map[string]any
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		calls++
		if q.Method != "POST" || q.URL.Path != "/api/v1/spawn/agent-invitations/inspect" {
			t.Errorf("unexpected request %s %s", q.Method, q.URL.Path)
			w.WriteHeader(500)
			return
		}
		if q.Header.Get("Authorization") != "" {
			t.Error("anonymous inspection carried an ambient credential")
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(answer); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	base := server.URL + "/api"
	b := seatBinding{Person: "did:aw:expected-human", Issuer: seatBindingIssuer{ID: r.meta.CreatorID, Domain: r.meta.SubjectDomain}, Team: seatBindingTeam{ID: r.meta.TeamID, APIBase: base}}
	seat := seatBindingSeat{DIDKey: r.meta.MemberDIDKey}
	key := newKey(t)
	client, err := awid.NewWithIdentity(base, key, didOf(key))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_" + strings.Repeat("a", 43), "a": base})
	token, err := awid.ParseHostedInvitationToken("aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	valid := func() map[string]any {
		return map[string]any{
			"invite_id": r.meta.InviteID, "team_id": b.Team.ID, "server_url": base, "subject_id": seat.DIDKey, "subject_did_key": seat.DIDKey, "creator_id": b.Issuer.ID, "subject_issuer_domain": b.Issuer.Domain, "subject_kind": "agent", "identity_scope": "local",
			"issuer_kind": "agent", "issuer_did_key": didOf(key), "issuer_certificate_id": "20000000-0000-4000-8000-000000000002", "issuer_did_aw": nil, "alias_hint": nil, "for_human": nil, "expires_at": "2099-01-01T00:00:00Z", "status": "open",
		}
	}
	answer = valid()
	if _, err := inspectHostedAccept(context.Background(), client, token, b, seat); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		key   string
		value any
	}{
		{"team_id", "other:new.example"}, {"server_url", base + "/other"}, {"subject_id", didOf(key)}, {"subject_did_key", didOf(key)}, {"creator_id", "did:aw:another"}, {"subject_issuer_domain", "other.example"}, {"identity_scope", "global"}, {"for_human", "did:aw:another"}, {"status", "accepted"}, {"expires_at", "2000-01-01T00:00:00Z"},
	} {
		t.Run(c.key, func(t *testing.T) {
			answer = valid()
			answer[c.key] = c.value
			if _, err := inspectHostedAccept(context.Background(), client, token, b, seat); err == nil {
				t.Fatal("another fixed commitment was accepted")
			}
		})
	}
	if calls != 11 {
		t.Fatalf("inspection retried or skipped transport: %d calls", calls)
	}
}
