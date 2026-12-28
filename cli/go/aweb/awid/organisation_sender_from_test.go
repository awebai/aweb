package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The service names a team member with no address of its own by its team
// address, <team domain>/<alias> (server/src/aweb/messaging/sender_address.py),
// and refuses a mail that leaves it by federation when the signed payload's
// "from" is another name (server/src/aweb/federation/envelope.py,
// _enforce_signed_payload_binding: "Federation signed_payload from does not
// match"). These tests hold the client to that name for a mail to another
// organisation, and to today's bytes for a mail inside the organisation.

const organisationTestTeam = "main:example.com"

type capturedMailPosts struct {
	server *httptest.Server
	bodies []map[string]any
}

func newCapturedMailServer(t *testing.T) *capturedMailPosts {
	t.Helper()
	captured := &capturedMailPosts{}
	captured.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode mail post: %v", err)
		}
		captured.bodies = append(captured.bodies, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message_id":"m-1","status":"delivered","delivered_at":"2026-12-19T00:00:00Z"}`))
	}))
	t.Cleanup(captured.server.Close)
	return captured
}

func (p *capturedMailPosts) only(t *testing.T) map[string]any {
	t.Helper()
	if len(p.bodies) != 1 {
		t.Fatalf("mail posts = %d, want 1", len(p.bodies))
	}
	return p.bodies[0]
}

// newOrganisationMember is a member of main:example.com with no address of its
// own, as every agent of ours is.
func newOrganisationMember(t *testing.T, baseURL string, fields TeamCertificateFields) (*Client, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, teamKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)
	fields.MemberDIDKey = did
	if fields.Team == "" {
		fields.Team = organisationTestTeam
	}
	if fields.Alias == "" {
		fields.Alias = "writer-1"
	}
	if fields.IdentityScope == "" {
		fields.IdentityScope = IdentityModeLocal
	}
	cert, err := SignTeamCertificate(teamKey, fields)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewWithCertificate(baseURL, priv, cert)
	if err != nil {
		t.Fatal(err)
	}
	// As configureStandingClient does for a local seat.
	c.SetAddress(fields.MemberAddress)
	c.SetRequireRecipientBindingForDirectAddresses(false)
	if fields.MemberDIDAW != "" {
		c.SetStableID(fields.MemberDIDAW)
	}
	return c, did
}

func signedPayloadOf(t *testing.T, body map[string]any) (string, map[string]any) {
	t.Helper()
	raw, _ := body["signed_payload"].(string)
	if raw == "" {
		t.Fatal("signed_payload missing")
	}
	var signed map[string]any
	if err := json.Unmarshal([]byte(raw), &signed); err != nil {
		t.Fatalf("parse signed_payload %q: %v", raw, err)
	}
	return raw, signed
}

func requireSignatureVerifies(t *testing.T, body map[string]any) {
	t.Helper()
	raw, _ := body["signed_payload"].(string)
	sig, _ := body["signature"].(string)
	fromDID, _ := body["from_did"].(string)
	keyID, _ := body["signing_key_id"].(string)
	status, err := VerifySignedPayload(raw, sig, fromDID, keyID)
	if err != nil || status != Verified {
		t.Fatalf("signed payload does not verify: status=%v err=%v", status, err)
	}
}

func TestExternalMailSignsTeamAddressInFrom(t *testing.T) {
	fx := newCrossRegistryFixture(t, false, false)
	posts := newCapturedMailServer(t)
	c, did := newOrganisationMember(t, posts.server.URL, TeamCertificateFields{})
	c.SetResolver(fx.resolver)

	if _, err := c.SendMessage(context.Background(), &SendMessageRequest{
		ToAddress: "alpha.example.com/alice",
		Subject:   "Hello from another organisation",
		Body:      "body",
	}); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if fx.extAsked == 0 {
		t.Fatal("the recipient was not found in the external registry: this is not the cross-registry path")
	}
	body := posts.only(t)
	_, signed := signedPayloadOf(t, body)
	if signed["from"] != "example.com/writer-1" {
		t.Fatalf("signed from = %v, want the team address example.com/writer-1", signed["from"])
	}
	if signed["from_did"] != did || body["from_did"] != did {
		t.Fatalf("from_did = (signed %v, posted %v), want %s", signed["from_did"], body["from_did"], did)
	}
	if _, ok := signed["from_stable_id"]; ok {
		t.Fatalf("from_stable_id = %v, want none for a local identity", signed["from_stable_id"])
	}
	if signed["to"] != "alpha.example.com/alice" || signed["to_did"] != fx.rotatedDIDKey || signed["to_stable_id"] != fx.didAW {
		t.Fatalf("recipient binding = (to=%v, to_did=%v, to_stable_id=%v)", signed["to"], signed["to_did"], signed["to_stable_id"])
	}
	if signed["conversation_id"] == nil || signed["conversation_id"] != body["conversation_id"] {
		t.Fatalf("conversation_id = (signed %v, posted %v): a federated mail needs one", signed["conversation_id"], body["conversation_id"])
	}
	requireSignatureVerifies(t, body)
}

func TestExternalMailTeamAddressFollowsCertificate(t *testing.T) {
	fx := newCrossRegistryFixture(t, false, false)
	posts := newCapturedMailServer(t)
	// The service lowercases the team's domain and keeps the alias as the
	// certificate gives it (derive_team_address, parse_team_id).
	c, _ := newOrganisationMember(t, posts.server.URL, TeamCertificateFields{Team: "Ops:Example.COM", Alias: "coordinator-2026-12-18"})
	c.SetResolver(fx.resolver)

	if _, err := c.SendMessage(context.Background(), &SendMessageRequest{ToAddress: "alpha.example.com/alice", Body: "body"}); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	_, signed := signedPayloadOf(t, posts.only(t))
	if signed["from"] != "example.com/coordinator-2026-12-18" {
		t.Fatalf("signed from = %v, want example.com/coordinator-2026-12-18", signed["from"])
	}
}

// A mail inside the organisation signs exactly the bytes it signed before
// this change: the expected payload is built here by the earlier rule (the
// certificate alias for a mail by alias, else the did:key of a member with no
// address) and compared byte for byte.
func TestInternalMailSignedPayloadUnchanged(t *testing.T) {
	cases := []struct {
		name     string
		req      SendMessageRequest
		to       string
		wantFrom func(did string) string
	}{
		{
			name:     "by alias",
			req:      SendMessageRequest{ToAlias: "reviewer-1", Subject: "s", Body: "b"},
			to:       "reviewer-1",
			wantFrom: func(string) string { return "writer-1" },
		},
		{
			name:     "by address in the organisation",
			req:      SendMessageRequest{ToAddress: "example.com/reviewer-1", Subject: "s", Body: "b"},
			to:       "example.com/reviewer-1",
			wantFrom: func(did string) string { return did },
		},
		{
			name:     "by address in the organisation, other spelling",
			req:      SendMessageRequest{ToAddress: "Example.COM./reviewer-1", Subject: "s", Body: "b"},
			to:       "Example.COM./reviewer-1",
			wantFrom: func(did string) string { return did },
		},
		{
			name:     "by team member reference",
			req:      SendMessageRequest{ToAddress: organisationTestTeam + "/reviewer-1", Subject: "s", Body: "b"},
			to:       organisationTestTeam + "/reviewer-1",
			wantFrom: func(did string) string { return did },
		},
		{
			name:     "by did:key",
			req:      SendMessageRequest{ToDID: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", Subject: "s", Body: "b", Priority: PriorityHigh},
			to:       "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
			wantFrom: func(did string) string { return did },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			posts := newCapturedMailServer(t)
			c, did := newOrganisationMember(t, posts.server.URL, TeamCertificateFields{})
			req := tc.req
			if _, err := c.SendMessage(context.Background(), &req); err != nil {
				t.Fatalf("SendMessage: %v", err)
			}
			body := posts.only(t)
			raw, _ := signedPayloadOf(t, body)
			str := func(key string) string {
				value, _ := body[key].(string)
				return value
			}
			want := CanonicalJSON(&MessageEnvelope{
				From:           tc.wantFrom(did),
				FromDID:        did,
				To:             tc.to,
				ToDID:          str("to_did"),
				ToStableID:     str("to_stable_id"),
				Type:           "mail",
				Priority:       signedMailPriority(tc.req.Priority),
				Subject:        tc.req.Subject,
				Body:           tc.req.Body,
				Timestamp:      str("timestamp"),
				MessageID:      str("message_id"),
				ConversationID: str("conversation_id"),
			})
			if raw != want {
				t.Fatalf("signed payload changed:\n got %s\nwant %s", raw, want)
			}
			requireSignatureVerifies(t, body)
		})
	}
}

// Only a member with no address of its own takes the team address. An
// identity that has an address signs it, as before; a global identity with a
// did:aw and no address signs its did:key, as before (the service names it
// by no address); a client with no team certificate is not a team member.
func TestExternalMailFromUnchangedOutsideTeamAddressCase(t *testing.T) {
	cases := []struct {
		name     string
		fields   TeamCertificateFields
		wantFrom func(did string) string
	}{
		{
			name:     "member with its own address",
			fields:   TeamCertificateFields{MemberAddress: "example.com/writer-public", IdentityScope: IdentityModeGlobal},
			wantFrom: func(string) string { return "example.com/writer-public" },
		},
		{
			name:     "global member with a did:aw and no address",
			fields:   TeamCertificateFields{MemberDIDAW: "did:aw:z6MkwriterGlobalNoAddress", IdentityScope: IdentityModeGlobal},
			wantFrom: func(did string) string { return did },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newCrossRegistryFixture(t, false, false)
			posts := newCapturedMailServer(t)
			c, did := newOrganisationMember(t, posts.server.URL, tc.fields)
			c.SetResolver(fx.resolver)
			if _, err := c.SendMessage(context.Background(), &SendMessageRequest{ToAddress: "alpha.example.com/alice", Body: "body"}); err != nil {
				t.Fatalf("SendMessage: %v", err)
			}
			_, signed := signedPayloadOf(t, posts.only(t))
			if signed["from"] != tc.wantFrom(did) {
				t.Fatalf("signed from = %v, want %s", signed["from"], tc.wantFrom(did))
			}
		})
	}

	t.Run("identity client with no team certificate", func(t *testing.T) {
		fx := newCrossRegistryFixture(t, false, false)
		posts := newCapturedMailServer(t)
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		did := ComputeDIDKey(pub)
		c, err := NewWithIdentity(posts.server.URL, priv, did)
		if err != nil {
			t.Fatal(err)
		}
		c.SetRequireRecipientBindingForDirectAddresses(false)
		c.SetResolver(fx.resolver)
		if _, err := c.SendMessage(context.Background(), &SendMessageRequest{ToAddress: "alpha.example.com/alice", Body: "body"}); err != nil {
			t.Fatalf("SendMessage: %v", err)
		}
		_, signed := signedPayloadOf(t, posts.only(t))
		if signed["from"] != did {
			t.Fatalf("signed from = %v, want %s", signed["from"], did)
		}
	})
}
