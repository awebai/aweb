//go:build !windows

package founderauth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

func testOptions(t *testing.T, origin string) Options {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return Options{Origin: origin, Address: "alice@example.test", Home: filepath.Join(home, "login")}
}
func checkSigned(t *testing.T, r *http.Request, origin string) []byte {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	pieces := strings.Fields(r.Header.Get("Authorization"))
	if len(pieces) != 3 || pieces[0] != "DIDKey" {
		t.Fatalf("missing signer: %s", r.Header.Get("Authorization"))
	}
	public, err := awid.ExtractPublicKey(pieces[1])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawStdEncoding.DecodeString(pieces[2])
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(r.Header.Get(awid.HeaderSignedPayload))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(public, payload, sig) {
		t.Fatal("request signature does not verify")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if claims["v"] != float64(2) || claims["aud"] != origin || claims["method"] != r.Method || claims["path"] != r.URL.RequestURI() || claims["body_sha256"] != hex.EncodeToString(sum[:]) || claims["did_aw"] != "" || r.Header.Get(awid.HeaderIdentityID) != "" {
		t.Fatalf("crossed request binding: %s", payload)
	}
	return raw
}
func answer(origin string) sessionAnswer {
	return sessionAnswer{Session: Session{ID: "0a8bbf96-d760-4291-8f0d-cef06d46e305", AccountID: "c520bcc9-7fdb-4407-ab8e-465cb2b07058", Audience: origin, Scopes: append([]string(nil), strings.Fields(DefaultScope)...), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), IdleExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}}
}

// These are signed-HTTP component controls. The joined acceptance must run
// the real Cloud attempt/session/issuer owners, not this response peer.
func TestEmailSessionRecoversLostAnswerWithoutRetainingCode(t *testing.T) {
	const attempt = "3af3dfc3-5793-4681-bcf5-17936d82b490"
	const code = "68195342"
	complete, start, recover, deletes := 0, 0, 0, 0
	completed, revoked := false, false
	var origin string
	var original sessionAnswer
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := checkSigned(t, r, origin)
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/cli/sign-in/start":
			start++
			var body struct {
				Address string   `json:"address"`
				Scopes  []string `json:"scopes"`
			}
			json.Unmarshal(raw, &body)
			if body.Address != "alice@example.test" || !sameScopes(body.Scopes, strings.Fields(DefaultScope)) {
				t.Error("start lost original address/scopes")
			}
			w.WriteHeader(202)
			json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8})
		case "POST /api/v1/cli/sign-in/complete":
			complete++
			var body map[string]string
			json.Unmarshal(raw, &body)
			if body["attempt_id"] != attempt || body["code"] != code {
				t.Error("complete crossed original attempt")
			}
			completed = true
			original = answer(origin)
			// The real request is received and verified; suppress its answer once.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
		case "GET /api/v1/cli/sign-in/attempts/" + attempt:
			recover++
			if !completed || revoked {
				t.Fatal("unexpected recovery state")
			}
			json.NewEncoder(w).Encode(map[string]any{"state": "completed", "session": original.Session, "person": nil})
		case "DELETE /api/v1/cli/sessions/" + "0a8bbf96-d760-4291-8f0d-cef06d46e305":
			deletes++
			revoked = true
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected operation: %s %s", r.Method, r.URL)
			w.WriteHeader(500)
		}
	}))
	defer peer.Close()
	origin = peer.URL
	o := testOptions(t, origin)
	o.Client = peer.Client()
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	id, key := p.ID(), p.Key()
	err = p.LoginSession(t.Context(), func(context.Context) (string, error) { return code, nil })
	if err == nil {
		t.Fatal("lost answer became successful login")
	}
	p.Close()
	raw, err := os.ReadFile(filepath.Join(o.Home, "login.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), code) {
		t.Fatal("single-use code retained on disk")
	}
	p, err = Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.LoginSession(t.Context(), func(context.Context) (string, error) { t.Fatal("recovery prompted for another code"); return "", nil }); err != nil {
		t.Fatal(err)
	}
	if start != 1 || complete != 1 || recover != 1 || p.SessionID() != original.Session.ID || p.ID() != id || p.Key() != key {
		t.Fatalf("recovery replaced original: starts=%d completes=%d recoveries=%d", start, complete, recover)
	}
	if p.state.Registered {
		t.Fatal("email session claimed registered human status")
	}
	if err := p.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if deletes != 1 || p.SessionID() != "" {
		t.Fatal("logout did not revoke selected session")
	}
	if _, err := os.Stat(filepath.Join(o.Home, "signing.key")); err != nil {
		t.Fatal("logout destroyed the person's retained subject key")
	}
}
func TestEmailSessionRefusesCrossedAudienceAndIdentity(t *testing.T) {
	for _, kind := range []string{"audience", "scope", "person"} {
		t.Run(kind, func(t *testing.T) {
			var origin string
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				checkSigned(t, r, origin)
				if strings.HasSuffix(r.URL.Path, "/start") {
					w.WriteHeader(202)
					json.NewEncoder(w).Encode(map[string]any{"attempt_id": "3af3dfc3-5793-4681-bcf5-17936d82b490", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8})
					return
				}
				got := answer(origin)
				switch kind {
				case "audience":
					got.Session.Audience = "https://other.example"
				case "scope":
					got.Session.Scopes = []string{"cli.org_create"}
				case "person":
					got.Person = &Person{ID: "did:aw:foreign", Key: "did:key:foreign"}
				}
				json.NewEncoder(w).Encode(got)
			}))
			defer peer.Close()
			origin = peer.URL
			o := testOptions(t, origin)
			o.Client = peer.Client()
			p, err := Open(o)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if err := p.LoginSession(t.Context(), func(context.Context) (string, error) { return "12345678", nil }); err == nil {
				t.Fatalf("accepted crossed %s", kind)
			}
			if p.SessionID() != "" || p.state.Registered {
				t.Fatal("refusal retained an authorised replacement")
			}
		})
	}
}
