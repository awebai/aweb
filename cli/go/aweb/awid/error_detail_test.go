package awid

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// AWID's coded alias conflict, as released aw clients parse it: the code and
// message reach RegistryError, and the error still prints the response body.
func TestRegistryCodedAliasConflictParsesAndDescribes(t *testing.T) {
	body := `{"detail":{"code":"alias_active","message":"Alias already active in team"}}`
	err := parseRegistryError(&http.Response{StatusCode: http.StatusConflict, Body: io.NopCloser(strings.NewReader(body))})
	registryErr, ok := err.(*RegistryError)
	if !ok || registryErr.Code != "alias_active" || registryErr.Message != "Alias already active in team" || registryErr.Error() != "registry http 409: "+body {
		t.Fatalf("parsed %#v: %v", err, err)
	}
	if got := DescribeError(err); got != (ErrorDetail{Code: "alias_conflict", HTTPStatus: 409, Detail: "Alias already active in team", Reason: "alias_active"}) {
		t.Fatalf("described %+v", got)
	}
}

// Preserve existing coded-detail classifications alongside the hosted reason.
func TestServerCodedAliasConflictDescribes(t *testing.T) {
	for _, tc := range []struct {
		code, want string
	}{{"alias_active", "alias_conflict"}, {"alias_mismatch", "http_error"}} {
		err := &APIError{StatusCode: http.StatusConflict, Body: `{"detail":{"code":"` + tc.code + `","message":"refused"}}`}
		if got := DescribeError(err); got != (ErrorDetail{Code: tc.want, HTTPStatus: 409, Detail: "refused", Reason: tc.code}) {
			t.Fatalf("%s: described %+v", tc.code, got)
		}
	}
}

func TestHostedInviteAliasTakenDescribesAsNameConflict(t *testing.T) {
	for _, tc := range []struct {
		name, reason, want string
		status             int
	}{
		{"name conflict", "alias_taken", "alias_conflict", http.StatusConflict},
		{"uncertain response", "alias_taken", "http_error", http.StatusServiceUnavailable},
		{"different refusal", "alias_mismatch", "http_error", http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const detail = "Alias already taken in this team"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/health" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{}`)
					return
				}
				if r.Method != http.MethodPost || r.URL.Path != spawnAcceptInvitePath {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				fmt.Fprintf(w, `{"detail":%q,"reason":%q}`, detail, tc.reason)
			}))
			defer server.Close()
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			client, err := NewWithIdentity(server.URL, key, ComputeDIDKey(pub))
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.AcceptSpawnInvite(context.Background(), &SpawnAcceptInviteRequest{
				Token: "aw_inv_alias_test", DID: ComputeDIDKey(pub), Alias: "taken",
			})
			if err == nil {
				t.Fatal("expected hosted refusal")
			}
			wrapped := fmt.Errorf("accept hosted team invite: %w", err)
			if got := DescribeError(wrapped); got != (ErrorDetail{Code: tc.want, HTTPStatus: tc.status, Detail: detail, Reason: tc.reason}) {
				t.Fatalf("described %+v", got)
			}
			if got := RefusalCode(wrapped); got != tc.reason {
				t.Fatalf("lost server reason: %q", got)
			}
		})
	}
}

// aweb-adyx.11.12: an aweb server's refusal of a grant that ended is described
// under the code the seat guidance stops on, the code its event stream names.
// Only those exact refusals: the generic grant refusal, another status and an
// AWID registry's refusal stay http_error.
func TestDescribeErrorNamesAnEndedGrantUnderItsCode(t *testing.T) {
	issuerRecovery := " This grant was issued from a certificate that is no longer current. Ask the issuer for a new grant, or enable renewal on launch and restart the seat if you use OATS."
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"revoked", &APIError{StatusCode: 403, Body: `{"detail":"grant revoked"}`}, "grant_revoked"},
		{"expired", &APIError{StatusCode: 403, Body: `{"detail":"grant expired"}`}, "grant_expired"},
		{"subject inactive", &APIError{StatusCode: 403, Body: `{"detail":"grant subject identity is not active"}`}, "grant_subject_inactive"},
		{"issuer revoked", &APIError{StatusCode: 403, Body: `{"detail":"grant issuing certificate revoked.` + issuerRecovery + `"}`}, "grant_issuer_revoked"},
		{"issuer not registered", &APIError{StatusCode: 403, Body: `{"detail":"grant issuing certificate not registered.` + issuerRecovery + `"}`}, "grant_issuer_revoked"},
		{"wrapped", fmt.Errorf("cannot confirm recipient %q: agent list lookup failed: %w; retry", "bob", &APIError{StatusCode: 403, Body: `{"detail":"grant revoked"}`}), "grant_revoked"},
		{"generic grant refusal", &APIError{StatusCode: 403, Body: `{"detail":"identity grant rejected"}`}, "http_error"},
		{"out of scope", &APIError{StatusCode: 403, Body: `{"detail":"outside grant scope"}`}, "http_error"},
		{"another status", &APIError{StatusCode: 404, Body: `{"detail":"grant revoked"}`}, "http_error"},
		{"a registry's refusal", &RegistryError{StatusCode: 403, Detail: `{"detail":"grant revoked"}`}, "http_error"},
	} {
		if got := DescribeError(tc.err); got.Code != tc.want {
			t.Fatalf("%s: described %+v, want code %s", tc.name, got, tc.want)
		}
		wantGrant := tc.want
		if wantGrant == "http_error" {
			wantGrant = ""
		}
		if got := GrantRefusalCode(tc.err); got != wantGrant {
			t.Fatalf("%s: GrantRefusalCode = %q, want %q", tc.name, got, wantGrant)
		}
	}
}
