package awid

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// Real HTTP and signature controls for the hosted team create's and apply's transport, as
// for the agent invitation's (agent_invitation_transport_test.go). The test
// service does not model the organisation or its instructions.
func TestOrganisationTeamTransportSignsAsTheActingTeamsMember(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := ComputeDIDKey(pub)
	cert := testTeamCertificate(t, key, "creator")
	body := []byte(`{"display_name":"Builders","name":"builders","visibility":"private"}`)
	posts := map[string]func(*Client, context.Context, []byte) (int, []byte, error){
		"/v1/organisations/teams":  (*Client).PostOrganisationTeam,
		"/v1/organisations/record": (*Client).PostOrganisationRecord,
	}
	for _, target := range []struct{ mount, path string }{
		{"", "/v1/organisations/teams"}, {"/api", "/v1/organisations/teams"}, {"/mount/api", "/v1/organisations/teams"},
		{"", "/v1/organisations/record"}, {"/api", "/v1/organisations/record"}, {"/mount/api", "/v1/organisations/record"},
	} {
		t.Run(target.mount+target.path, func(t *testing.T) {
			mount := target.mount
			wantPath := strings.TrimSuffix(mount, "/api") + "/api" + target.path
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				got, e := io.ReadAll(r.Body)
				if e != nil || r.Method != "POST" || r.RequestURI != wantPath || string(got) != string(body) {
					t.Errorf("wrong target or changed request: method=%s path=%s err=%v", r.Method, r.RequestURI, e)
				}
				if r.Header.Get("Cookie") != "" {
					t.Error("the request borrowed an ambient session cookie")
				}
				hash := sha256.Sum256(got)
				claims := map[string]any{
					"v": 2, "aud": "http://" + r.Host, "method": "POST", "path": wantPath,
					"body_sha256": hex.EncodeToString(hash[:]), "team_id": cert.Team,
					"timestamp": r.Header.Get(HeaderRequestTimestamp),
				}
				canonical, e := CanonicalJSONValue(claims)
				auth := strings.Fields(r.Header.Get("Authorization"))
				if e != nil || len(auth) != 3 || auth[0] != "DIDKey" || auth[1] != did {
					t.Error("missing the member's signature")
				} else if signature, e := base64.RawStdEncoding.DecodeString(auth[2]); e != nil || !ed25519.Verify(pub, []byte(canonical), signature) {
					t.Error("the signature does not bind the acting team and the actual method, path and body")
				}
				if r.Header.Get(HeaderSignedPayload) != base64.RawURLEncoding.EncodeToString([]byte(canonical)) {
					t.Error("the v2 payload differs from the actual request")
				}
				wantCert, _ := EncodeTeamCertificateHeader(cert)
				if r.Header.Get(HeaderTeamCertificate) != wantCert || r.Header.Get(HeaderIDChain) != "retained-creator-chain" {
					t.Error("the request did not carry the member's certificate and chain")
				}
				w.WriteHeader(http.StatusAccepted)
				_, _ = io.WriteString(w, `{"status":"unsettled"}`)
			}))
			defer server.Close()
			client, e := NewWithCertificate(server.URL+mount, key, cert)
			if e != nil {
				t.Fatal(e)
			}
			client.idChainHeader = "retained-creator-chain"
			jar, _ := cookiejar.New(nil)
			locator, _ := url.Parse(server.URL)
			jar.SetCookies(locator, []*http.Cookie{{Name: "ambient-session", Value: "fixture-session"}})
			client.httpClient.Jar = jar
			status, answer, e := posts[target.path](client, context.Background(), body)
			if e != nil || status != http.StatusAccepted || string(answer) != `{"status":"unsettled"}` || requests.Load() != 1 {
				t.Fatalf("status=%d answer=%q err=%v requests=%d", status, answer, e, requests.Load())
			}
		})
	}
}

// One attempt per call: a redirect is answered, not followed, and a
// service's failure is not retried.
func TestOrganisationTeamTransportSendsOnce(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	for _, status := range []int{307, 308, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(status)
			}))
			defer server.Close()
			client, _ := NewWithCertificate(server.URL, key, testTeamCertificate(t, key, "creator"))
			var policyCalls atomic.Int32
			client.SetHTTPClient(&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { policyCalls.Add(1); return nil }})
			got, _, e := client.PostOrganisationTeam(context.Background(), []byte(`{}`))
			if e != nil || got != status || calls.Load() != 1 || policyCalls.Load() != 0 {
				t.Fatalf("status=%d err=%v calls=%d policy=%d", got, e, calls.Load(), policyCalls.Load())
			}
		})
	}
}

// Without a member's key and team certificate nothing is sent.
func TestOrganisationTeamTransportRefusesBeforeHTTPWithoutAMembership(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer server.Close()
	_, key, _ := ed25519.GenerateKey(nil)
	client, err := NewWithIdentity(server.URL, key, ComputeDIDKey(key.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.PostOrganisationTeam(context.Background(), []byte(`{}`)); err == nil || calls.Load() != 0 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}
