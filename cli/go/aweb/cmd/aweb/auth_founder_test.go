//go:build !windows

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// This executes the real detached native command route against a signature-
// checking HTTP component peer. Issuance is unavailable, so no registered-ID
// or hosted end-to-end success is claimed.
func TestFounderEmailLoginRoutesWithoutDashboardOrTerminal(t *testing.T) {
	for _, entry := range []struct{ name, pkg string }{{"aweb", "."}} {
		t.Run(entry.name, func(t *testing.T) {
			binary := filepath.Join(canonicalDir(t), entry.name)
			if raw, err := exec.Command("go", "build", "-o", binary, entry.pkg).CombinedOutput(); err != nil {
				t.Fatalf("build %v %s", err, raw)
			}
			userHome := canonicalDir(t)
			profile := filepath.Join(userHome, "private-login")
			const attempt = "AbCdefghijklmnop_QRSTUVWXYZ0123-4"
			const session = "session_abcdefghijklmnopQRSTUV012"
			const inputCode = "68195342"
			var fixtureMu sync.Mutex
			starts, completes, prepares := 0, 0, 0
			var origin, originalKey string
			sessionBody := func() map[string]any {
				return map[string]any{"session": map[string]any{"session_id": session, "account_id": "c520bcc9-7fdb-4407-ab8e-465cb2b07058", "scopes": []string{"cli.org_create", "cli.person_bind", "cli.person_issue"}, "audience": origin, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "idle_expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}, "person": nil}
			}
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fixtureMu.Lock()
				defer fixtureMu.Unlock()
				raw, _ := io.ReadAll(r.Body)
				parts := strings.Fields(r.Header.Get("Authorization"))
				if len(parts) != 3 || parts[0] != "DIDKey" {
					t.Error("request lacks actual identity signature")
					w.WriteHeader(401)
					return
				}
				if originalKey == "" {
					originalKey = parts[1]
				}
				if parts[1] != originalKey {
					t.Error("reopen changed signing key")
				}
				pub, err := awid.ExtractPublicKey(parts[1])
				if err != nil {
					t.Error(err)
					return
				}
				sig, _ := base64.RawStdEncoding.DecodeString(parts[2])
				payload, _ := base64.RawURLEncoding.DecodeString(r.Header.Get(awid.HeaderSignedPayload))
				if !ed25519.Verify(pub, payload, sig) {
					t.Error("signature does not verify")
					w.WriteHeader(401)
					return
				}
				var claims map[string]any
				json.Unmarshal(payload, &claims)
				sum := sha256.Sum256(raw)
				if claims["v"] != float64(2) || claims["method"] != r.Method || claims["path"] != r.URL.RequestURI() || claims["aud"] != origin || claims["body_sha256"] != hex.EncodeToString(sum[:]) || claims["did_aw"] != "" || r.Header.Get(awid.HeaderIdentityID) != "" {
					t.Error("signed route/body/origin binding changed")
					w.WriteHeader(401)
					return
				}
				switch r.Method + " " + r.URL.Path {
				case "POST /api/v1/cli/sign-in/start":
					starts++
					var body map[string]any
					json.Unmarshal(raw, &body)
					if body["address"] != "alice@example.test" {
						t.Error("positional address lost")
					}
					w.WriteHeader(202)
					json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339), "code_digits": 8, "issuer_domain": "aweb.ai"})
				case "GET /api/v1/cli/sign-in/attempts/" + attempt:
					json.NewEncoder(w).Encode(map[string]any{"state": "pending", "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)})
				case "POST /api/v1/cli/sign-in/complete":
					completes++
					var body map[string]string
					json.Unmarshal(raw, &body)
					if body["code"] != inputCode || body["attempt_id"] != attempt {
						t.Error("original code/attempt lost")
					}
					json.NewEncoder(w).Encode(sessionBody())
				case "GET /api/v1/cli/sessions/" + session:
					json.NewEncoder(w).Encode(sessionBody())
				case "POST /api/v1/cli/sessions/" + session + "/person/prepare":
					prepares++
					w.WriteHeader(503)
					w.Write([]byte(`{"code":"issuer_unavailable"}`))
				default:
					t.Errorf("unexpected route %s %s", r.Method, r.URL)
					w.WriteHeader(500)
				}
			}))
			defer peer.Close()
			fixtureMu.Lock()
			origin = peer.URL
			fixtureMu.Unlock()
			run := func(input string) (map[string]any, string, string) {
				cmd := exec.Command(binary, "auth", "login", "alice@example.test", "--service", origin, "--auth-home", profile, "--json")
				cmd.Dir = userHome
				configureHumanInitWithoutTerminal(cmd)
				cmd.Env = append(os.Environ(), "HOME="+userHome, "AW_NO_UPDATE_CHECK=1")
				cmd.Stdin = strings.NewReader(input)
				var out, errOut bytes.Buffer
				cmd.Stdout, cmd.Stderr = &out, &errOut
				if err := cmd.Run(); err == nil {
					t.Fatalf("unavailable issuer became successful login: %s", out.String())
				}
				raw := out.String()
				var result map[string]any
				decoder := json.NewDecoder(&out)
				if err := decoder.Decode(&result); err != nil {
					t.Fatalf("not one result: %v %s %s", err, raw, errOut.String())
				}
				var extra any
				if err := decoder.Decode(&extra); err != io.EOF {
					t.Fatalf("extra stdout: %v %v", extra, err)
				}
				if strings.Contains(raw+errOut.String(), inputCode) {
					t.Fatal("single-use code printed")
				}
				return result, raw, errOut.String()
			}
			first, raw, stderr := run("")
			if first["status"] != "pending" || first["code"] != "sign_in_pending" || !strings.Contains(stderr, "initiating CLI") {
				t.Fatalf("first sign-in: %s %s", raw, stderr)
			}
			second, raw, _ := run(inputCode + "\n")
			if second["status"] != "failed" || second["code"] != "issuer_unavailable" {
				t.Fatalf("email account mislabeled as enrolled: %s", raw)
			}
			third, raw, _ := run("")
			if third["code"] != "issuer_unavailable" {
				t.Fatalf("live session not reused: %s", raw)
			}
			saved, err := os.ReadFile(filepath.Join(profile, "login.json"))
			if err != nil {
				t.Fatal(err)
			}
			fixtureMu.Lock()
			gotStarts, gotCompletes, gotPrepares := starts, completes, prepares
			fixtureMu.Unlock()
			if strings.Contains(string(saved), inputCode) || gotStarts != 1 || gotCompletes != 1 || gotPrepares != 2 {
				t.Fatalf("lost original or retained code: starts=%d completes=%d prepares=%d", gotStarts, gotCompletes, gotPrepares)
			}
		})
	}
}
