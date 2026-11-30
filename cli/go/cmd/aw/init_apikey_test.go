package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
)

func TestPostAPIKeyWorkspaceInitExplainsIdentityKeyMismatch(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"detail":{"code":"identity_key_mismatch","alias":"max","stranded_namespace":"legacy.aweb.ai"}}`))
	}))
	defer server.Close()

	_, err := postAPIKeyWorkspaceInit(context.Background(), server.URL, "aw_sk_test", apiKeyBootstrapRequest{}, testWorkspaceInitKey)
	if err == nil {
		t.Fatal("expected identity mismatch")
	}
	for _, want := range []string{"agent name \"max\"", "different identity key", "Choose a different agent name", "ask a team operator", "stranded namespace \"legacy.aweb.ai\""} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
	for _, forbidden := range []string{"local scope", "global scope", "dashboard", "remove"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("error %q contains unsupported guidance %q", err, forbidden)
		}
	}
}

func TestPostAPIKeyWorkspaceInitMalformedConflictKeepsGenericError(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"detail":{"code":"identity_key_mismatch","alias":7}}`))
	}))
	defer server.Close()

	_, err := postAPIKeyWorkspaceInit(context.Background(), server.URL, "aw_sk_test", apiKeyBootstrapRequest{}, testWorkspaceInitKey)
	if err == nil || !strings.Contains(err.Error(), "error_code=identity_key_mismatch") || strings.Contains(err.Error(), "agent name") {
		t.Fatalf("error=%v", err)
	}
}

func TestInitAPIKeyAliasCreatesLocalSelfCustodialCLIWorkspace(t *testing.T) {
	t.Parallel()
	for _, keyKind := range []creationKeyKind{creationKeyKindUnspecified, creationKeyKindPerson, creationKeyKindWorkspace} {
		t.Run(firstNonEmpty(string(keyKind), "legacy"), func(t *testing.T) {

			const apiKey = "aw_sk_test_ephemeral"

			// Exercise plugin management on the actual local bootstrap state, rather
			// than a resident fixture that supplies a global identity.yaml.
			var manifest []byte
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !serveNoManifestCatalog(w, r) {
					_, _ = w.Write(manifest)
				}
			}))
			defer app.Close()
			manifest = []byte(appTestManifest(app.URL, "/v1/things/{thing_id}"))
			installation := installationWireFixture(t, func() []byte { return manifest })
			var installPosts atomic.Int32

			teamPub, teamKey, err := awid.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			teamDIDKey := awid.ComputeDIDKey(teamPub)

			var (
				initAuthHeader string
				initBody       map[string]any
				connectBody    map[string]any
			)

			var server *httptest.Server
			server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/v1/namespaces/acme.com/teams/backend/certificates/") && strings.HasSuffix(r.URL.Path, "/status") {
					if err := json.NewEncoder(w).Encode(awid.TeamCertificateStatus{TeamID: "backend:acme.com", TeamDIDKey: teamDIDKey, Status: "active"}); err != nil {
						t.Error(err)
					}
					return
				}
				if keyKind != creationKeyKindUnspecified && r.URL.Path == "/api/v1/teams/current" {
					json.NewEncoder(w).Encode(map[string]any{"team_id": "11111111-1111-4111-8111-111111111111", "canonical_team_id": "backend:acme.com", "api_key_kind": keyKind})
					return
				}
				if serveAPIKeyCreationTeamRead(w, r, "backend:acme.com") {
					return
				}
				if strings.HasPrefix(r.URL.Path, "/api/v1/apps/") {
					cert := requireCertificateAuthForTest(t, r)
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
						return
					}
					payload := requestSigningPayloadForTest(t, r, body)
					auth := strings.Fields(r.Header.Get("Authorization"))
					var signature []byte
					if len(auth) == 3 {
						signature, _ = base64.RawStdEncoding.DecodeString(auth[2])
					}
					publicKey, _ := base64.StdEncoding.DecodeString(initBody["public_key"].(string))
					if len(auth) != 3 || auth[1] != cert.MemberDIDKey || cert.Team != "backend:acme.com" || cert.IdentityScope != awid.IdentityModeLocal || !ed25519.Verify(publicKey, payload, signature) {
						t.Error("installation did not use the bootstrapped local member's certificate and signing key")
						w.WriteHeader(http.StatusForbidden)
						return
					}
					r.Body = io.NopCloser(bytes.NewReader(body))
					if r.Method == http.MethodPost {
						installPosts.Add(1)
					}
					// The wire fixture is mounted beneath the bootstrap service's /api.
					mounted := r.Clone(r.Context())
					mounted.URL.Path = strings.TrimPrefix(r.URL.Path, "/api")
					if installation(w, mounted) {
						return
					}
				}
				if serveUnadvertisedHealth(w, r) {
					return
				}
				if r.URL.Path == "/api/v1/identity-grants" {
					http.NotFound(w, r)
					return
				}
				switch r.URL.Path {
				case "/api/v1/workspaces/init":
					initAuthHeader = strings.TrimSpace(r.Header.Get("Authorization"))
					if err := json.NewDecoder(r.Body).Decode(&initBody); err != nil {
						t.Fatal(err)
					}
					publicKeyB64, _ := initBody["public_key"].(string)
					publicKeyBytes, err := base64.StdEncoding.DecodeString(publicKeyB64)
					if err != nil {
						t.Fatalf("decode public_key: %v", err)
					}
					didKey, _ := initBody["did"].(string)
					if got := awid.ComputeDIDKey(ed25519.PublicKey(publicKeyBytes)); got != didKey {
						t.Fatalf("did=%q does not match public_key => %q", didKey, got)
					}
					cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
						Team:          "backend:acme.com",
						MemberDIDKey:  didKey,
						Alias:         "alice",
						IdentityScope: awid.IdentityModeLocal,
					})
					if err != nil {
						t.Fatal(err)
					}
					encoded, err := awid.EncodeTeamCertificateHeader(cert)
					if err != nil {
						t.Fatal(err)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"server_url":     serverURL + "/api",
						"team_cert":      encoded,
						"alias":          "alice",
						"team_id":        "backend:acme.com",
						"workspace_id":   "ws-1",
						"did":            didKey,
						"stable_id":      "",
						"identity_scope": awid.IdentityModeLocal,
						"custody":        awid.CustodySelf,
						"api_key":        "workspace-sk-ephemeral",
					})
				case "/api/v1/connect":
					requireCertificateAuthForTest(t, r)
					if err := json.NewDecoder(r.Body).Decode(&connectBody); err != nil {
						t.Fatal(err)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"team_id":      "backend:acme.com",
						"alias":        "alice",
						"agent_id":     "agent-1",
						"workspace_id": "ws-1",
						"repo_id":      "repo-1",
						"team_did_key": teamDIDKey,
					})
				case "/v1/agents/heartbeat":
					w.WriteHeader(http.StatusOK)
				case "/v1/agents/me/encryption-key", "/api/v1/agents/me/encryption-key":
					writePublishEncryptionKeyResponseForTest(t, w, "agent-1", "backend:acme.com", "alice")
				default:
					t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
				}
			})

			tmp, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			var result connectOutput
			if keyKind != creationKeyKindUnspecified {
				bin := filepath.Join(t.TempDir(), "aw")
				buildAwBinary(t, context.Background(), bin)
				// aw init writes nothing to the agent docs a folder already has.
				agentDocs := map[string]string{"AGENTS.md": "# Team rules\n", "CLAUDE.md": "# Claude rules\n"}
				for name, content := range agentDocs {
					if err := os.WriteFile(filepath.Join(tmp, name), []byte(content), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				defer func() {
					for name, content := range agentDocs {
						got, err := os.ReadFile(filepath.Join(tmp, name))
						if err != nil || string(got) != content {
							t.Errorf("aw init changed %s: %q %v", name, got, err)
						}
					}
				}()
				command := exec.Command(bin, "init", "--name", "requested-alias", "--json")
				command.Dir = tmp
				command.Env = append(testCommandEnv(t.TempDir()), "AWEB_URL="+externalLikeTestURL(t, server.URL), "AWEB_API_KEY="+apiKey, "AWID_REGISTRY_URL="+server.URL)
				var stderr bytes.Buffer
				command.Stderr = &stderr
				output, err := command.Output()
				if err != nil {
					t.Fatalf("OATS setup init: %v %s", err, stderr.String())
				}
				if err := json.Unmarshal(output, &result); err != nil {
					t.Fatalf("init output=%s: %v", output, err)
				}
			} else {
				result, err = runAPIKeyBootstrapInit(apiKeyInitRequest{
					WorkingDir:  tmp,
					RegistryURL: server.URL,
					AwebURL:     externalLikeTestURL(t, server.URL),
					APIKey:      apiKey,
					Alias:       "requested-alias",
				})
				if err != nil {
					t.Fatalf("runAPIKeyBootstrapInit: %v", err)
				}

			}

			if initAuthHeader != "Bearer "+apiKey {
				t.Fatalf("Authorization=%q", initAuthHeader)
			}
			if initBody["alias"] != "requested-alias" {
				t.Fatalf("init alias=%v", initBody["alias"])
			}
			if roleName, sent := initBody["role_name"]; sent {
				t.Fatalf("init sent role_name %v", roleName)
			}
			if _, ok := initBody["lifetime"]; ok {
				t.Fatalf("workspace init request must not send lifetime: %v", initBody["lifetime"])
			}
			if initBody["identity_scope"] != awid.IdentityModeLocal {
				t.Fatalf("init identity_scope=%v", initBody["identity_scope"])
			}
			if initBody["custody"] != awid.CustodySelf {
				t.Fatalf("init custody=%v", initBody["custody"])
			}
			if _, ok := initBody["identity_type"]; ok {
				t.Fatalf("local CLI workspace bootstrap must not send hosted identity_type: %v", initBody["identity_type"])
			}
			if _, ok := initBody["address"]; ok {
				t.Fatalf("local CLI workspace bootstrap must not request an address: %v", initBody["address"])
			}
			if role, sent := connectBody["role"]; sent {
				t.Fatalf("connect sent role %v", role)
			}
			if result.TeamID != "backend:acme.com" {
				t.Fatalf("team_id=%q", result.TeamID)
			}
			if result.AwebURL != server.URL+"/api" {
				t.Fatalf("aweb_url=%q", result.AwebURL)
			}

			signingKey, err := awid.LoadSigningKey(filepath.Join(tmp, ".aw", "signing.key"))
			if err != nil {
				t.Fatalf("load signing key: %v", err)
			}
			cert, err := awid.LoadTeamCertificate(awconfig.TeamCertificatePath(tmp, "backend:acme.com"))
			if err != nil {
				t.Fatalf("load team certificate: %v", err)
			}
			gotDidKey := awid.ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
			if cert.MemberDIDKey != gotDidKey {
				t.Fatalf("cert member_did_key=%q want %q", cert.MemberDIDKey, gotDidKey)
			}
			if cert.MemberDIDAW != "" {
				t.Fatalf("cert member_did_aw=%q", cert.MemberDIDAW)
			}
			if cert.MemberAddress != "" {
				t.Fatalf("cert member_address=%q", cert.MemberAddress)
			}
			if _, err := os.Stat(filepath.Join(tmp, ".aw", "identity.yaml")); !os.IsNotExist(err) {
				t.Fatalf("identity.yaml should not exist for local API-key init: %v", err)
			}
			workspace, err := awconfig.LoadWorktreeWorkspaceFrom(filepath.Join(tmp, ".aw", "workspace.yaml"))
			if err != nil {
				t.Fatalf("load workspace.yaml: %v", err)
			}
			if workspace.APIKey != "workspace-sk-ephemeral" {
				t.Fatalf("workspace api_key=%q", workspace.APIKey)
			}
			if workspace.AwebURL != server.URL+"/api" {
				t.Fatalf("workspace aweb_url=%q", workspace.AwebURL)
			}
			if containsStringUnderTree(t, filepath.Join(tmp, ".aw"), apiKey) {
				t.Fatal("AWEB_API_KEY was written to disk")
			}

			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			bin := filepath.Join(t.TempDir(), awBinaryNameForTest())
			buildAwBinary(t, ctx, bin)
			invoke := func(args ...string) []byte {
				t.Helper()
				command := exec.CommandContext(ctx, bin, append([]string{"--json"}, args...)...)
				command.Dir = tmp
				command.Env = append(testCommandEnv(tmp), "AW_HOME="+filepath.Join(tmp, "host"), "AWEB_IDENTITY_HOME=", "AWEB_URL=", "AW_NO_UPDATE_CHECK=1")
				out, err := command.CombinedOutput()
				if err != nil {
					t.Fatalf("%v: %v\n%s", args, err, out)
				}
				return out
			}
			out := invoke("plugin", "install", app.URL)
			if installPosts.Load() != 1 {
				t.Fatalf("local member install reported success without server registration: POSTs=%d output=%s", installPosts.Load(), out)
			}
			catalog, err := loadAppApprovals(filepath.Join(tmp, ".aw"))
			if err != nil || catalog.Installations["backend:acme.com"]["testapp"].InstallationID != "fixture-testapp" {
				t.Fatalf("missing local member installation approval: %v %s", err, out)
			}
			// A selected external local home uses the same principal for management.
			invoke("--identity-home", filepath.Join(tmp, ".aw"), "plugin", "update", "testapp")
			invoke("--identity-home", filepath.Join(tmp, ".aw"), "plugin", "remove", "testapp")
			catalog, err = loadAppApprovals(filepath.Join(tmp, ".aw"))
			if err != nil || len(catalog.Installations["backend:acme.com"]) != 0 {
				t.Fatalf("remove retained approval: %v", err)
			}
			if _, err := os.Stat(filepath.Join(tmp, ".aw", "identity.yaml")); !os.IsNotExist(err) {
				t.Fatalf("management must not promote the local identity: %v", err)
			}

		})
	}
}

func TestInitAPIKeyGlobalNameCreatesSelfCustodialGlobalCLIIdentity(t *testing.T) {
	const apiKey = "aw_sk_test_persistent"

	teamPub, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	teamDIDKey := awid.ComputeDIDKey(teamPub)

	var initBody map[string]any
	var requestOrder []string
	var registeredDIDKey string
	var server *httptest.Server
	server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/teams/current" {
			_ = json.NewEncoder(w).Encode(map[string]any{"team_id": "11111111-1111-4111-8111-111111111111", "canonical_team_id": "default:alice.aweb.ai", "api_key_kind": "workspace"})
			return
		}
		switch {
		case r.URL.Path == "/v1/did":
			requestOrder = append(requestOrder, "register_identity")
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			registeredDIDKey, _ = body["new_did_key"].(string)
			for _, field := range []string{"address", "server", "handle", "did_key"} {
				if _, ok := body[field]; ok {
					t.Fatalf("register_did payload unexpectedly carried %q", field)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"registered": true})
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/full"):
			requestOrder = append(requestOrder, "did_full")
			stableID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/did/"), "/full")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": registeredDIDKey,
				"created_at":      "2026-04-18T00:00:00Z",
				"updated_at":      "2026-04-18T00:00:00Z",
			})
		case r.URL.Path == "/api/v1/workspaces/init":
			requestOrder = append(requestOrder, "workspace_init")
			if err := json.NewDecoder(r.Body).Decode(&initBody); err != nil {
				t.Fatal(err)
			}
			didKey, _ := initBody["did"].(string)
			pubKeyB64, _ := initBody["public_key"].(string)
			pubKeyBytes, _ := base64.StdEncoding.DecodeString(pubKeyB64)
			stableID := awid.ComputeStableID(ed25519.PublicKey(pubKeyBytes))
			memberAddress := "alice.aweb.ai/alice"
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
				Team:          "default:alice.aweb.ai",
				MemberDIDKey:  didKey,
				MemberDIDAW:   stableID,
				MemberAddress: memberAddress,
				Alias:         "alice",
				IdentityScope: awid.IdentityModeGlobal,
			})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateHeader(cert)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server_url":     serverURL,
				"team_cert":      encoded,
				"alias":          "alice",
				"team_id":        "default:alice.aweb.ai",
				"workspace_id":   "ws-1",
				"did":            didKey,
				"stable_id":      stableID,
				"identity_scope": awid.IdentityModeGlobal,
				"custody":        awid.CustodySelf,
				"api_key":        "workspace-sk-global",
			})
		case strings.HasPrefix(r.URL.Path, "/v1/namespaces/alice.aweb.ai/teams/default/certificates/") && strings.HasSuffix(r.URL.Path, "/status"):
			if err := json.NewEncoder(w).Encode(awid.TeamCertificateStatus{TeamID: "default:alice.aweb.ai", TeamDIDKey: teamDIDKey, Status: "active"}); err != nil {
				t.Error(err)
			}
		case r.URL.Path == "/v1/connect":
			requireCertificateAuthForTest(t, r)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"team_id":      "default:alice.aweb.ai",
				"alias":        "alice",
				"agent_id":     "agent-1",
				"workspace_id": "ws-1",
				"repo_id":      "repo-1",
				"team_did_key": teamDIDKey,
			})
		case r.URL.Path == "/v1/agents/heartbeat":
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/encryption-key"):
			writeRegistryEncryptionKeyAssertionForTest(t, w, r)
		case r.URL.Path == "/v1/agents/me/encryption-key":
			writePublishEncryptionKeyResponseForTest(t, w, "agent-1", "default:alice.aweb.ai", "alice")
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})

	tmp := t.TempDir()
	bin := filepath.Join(t.TempDir(), "aw")
	buildAwBinary(t, t.Context(), bin)
	command := exec.CommandContext(t.Context(), bin, "init", "--global", "--name", "alice", "--json", "--human-name", "Alice", "--agent-type", "codex")
	command.Dir = tmp
	command.Env = append(testCommandEnv(t.TempDir()), "AWEB_URL="+externalLikeTestURL(t, server.URL), "AWEB_API_KEY="+apiKey, "AWID_REGISTRY_URL="+server.URL)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	raw, err := command.Output()
	if err != nil {
		t.Fatalf("OATS resident init: %v\n%s", err, stderr.String())
	}
	var result connectOutput
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("decode init output %s: %v", raw, err)
	}

	if got, want := strings.Join(requestOrder[:3], ","), "register_identity,did_full,workspace_init"; got != want {
		t.Fatalf("request order=%q want %q", got, want)
	}
	if _, ok := initBody["lifetime"]; ok {
		t.Fatalf("workspace init request must not send lifetime: %v", initBody["lifetime"])
	}
	if initBody["identity_scope"] != awid.IdentityModeGlobal {
		t.Fatalf("init identity_scope=%v", initBody["identity_scope"])
	}
	if initBody["name"] != "alice" {
		t.Fatalf("init name=%v", initBody["name"])
	}
	if a, ok := initBody["alias"]; ok && strings.TrimSpace(a.(string)) != "" {
		t.Fatalf("global init should not send alias, got %v", a)
	}
	if initBody["custody"] != awid.CustodySelf {
		t.Fatalf("init custody=%v", initBody["custody"])
	}
	if result.TeamID != "default:alice.aweb.ai" {
		t.Fatalf("team_id=%q", result.TeamID)
	}
	if result.Address != "alice.aweb.ai/alice" {
		t.Fatalf("address=%q", result.Address)
	}
	if result.StableID == "" {
		t.Fatal("stable_id should be included in connect output")
	}
	if result.IdentityScope != awid.IdentityModeGlobal {
		t.Fatalf("identity_scope=%q", result.IdentityScope)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(tmp, ".aw", "identity.yaml"))
	if err != nil {
		t.Fatalf("load identity.yaml: %v", err)
	}
	cert, err := awid.LoadTeamCertificate(awconfig.TeamCertificatePath(tmp, "default:alice.aweb.ai"))
	if err != nil {
		t.Fatalf("load team certificate: %v", err)
	}
	if identity.DID != cert.MemberDIDKey {
		t.Fatalf("identity did=%q want %q", identity.DID, cert.MemberDIDKey)
	}
	if !strings.HasPrefix(identity.StableID, "did:aw:") || identity.StableID == "" {
		t.Fatalf("stable_id=%q want did:aw:...", identity.StableID)
	}
	if identity.StableID != cert.MemberDIDAW {
		t.Fatalf("identity stable_id=%q does not match cert member_did_aw=%q", identity.StableID, cert.MemberDIDAW)
	}
	if identity.Address != "alice.aweb.ai/alice" {
		t.Fatalf("address=%q", identity.Address)
	}
	if identity.Custody != awid.CustodySelf {
		t.Fatalf("identity custody=%q", identity.Custody)
	}
	if identity.IdentityScope != awid.IdentityModeGlobal {
		t.Fatalf("identity_scope=%q", identity.IdentityScope)
	}
	if identity.IdentityScope != awid.IdentityModeGlobal {
		t.Fatalf("identity_scope=%q", identity.IdentityScope)
	}
	identityRaw, err := os.ReadFile(filepath.Join(tmp, ".aw", "identity.yaml"))
	if err != nil {
		t.Fatalf("read identity.yaml: %v", err)
	}
	if !strings.Contains(string(identityRaw), "identity_scope: global") || !strings.Contains(string(identityRaw), "schema_version: 2") {
		t.Fatalf("identity.yaml must write schema v2 identity_scope: %s", string(identityRaw))
	}
	if strings.Contains(string(identityRaw), "lifetime:") {
		t.Fatalf("identity.yaml must not write deprecated lifetime: %s", string(identityRaw))
	}
	workspace, err := awconfig.LoadWorktreeWorkspaceFrom(filepath.Join(tmp, ".aw", "workspace.yaml"))
	if err != nil {
		t.Fatalf("load workspace.yaml: %v", err)
	}
	if workspace.APIKey != "workspace-sk-global" {
		t.Fatalf("workspace api_key=%q", workspace.APIKey)
	}
	if _, err := os.Stat(apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)})); !os.IsNotExist(err) {
		t.Fatalf("partial init state should be removed after success: %v", err)
	}
}

func TestRunAPIKeyBootstrapInitGlobalResumesPartialAfterWorkspaceInitFailure(t *testing.T) {
	t.Setenv("AWID_REGISTRY_URL", "")

	teamPub, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	teamDIDKey := awid.ComputeDIDKey(teamPub)

	var registeredDIDKeys []string
	var workspaceInitDIDKeys []string
	var workspaceInitRoleNames []any
	var workspaceInitCalls int
	var server *httptest.Server
	server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
		if serveAPIKeyCreationTeamRead(w, r, "default:alice.aweb.ai") {
			return
		}
		switch {
		case r.URL.Path == "/v1/did":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			didKey, _ := body["new_did_key"].(string)
			registeredDIDKeys = append(registeredDIDKeys, didKey)
			if len(registeredDIDKeys) > 1 {
				http.Error(w, `{"detail":"already registered"}`, http.StatusConflict)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"registered": true})
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/full"):
			stableID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/did/"), "/full")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": registeredDIDKeys[0],
				"created_at":      "2026-04-18T00:00:00Z",
				"updated_at":      "2026-04-18T00:00:00Z",
			})
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/key"):
			stableID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/did/"), "/key")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": registeredDIDKeys[0],
			})
		case r.URL.Path == "/api/v1/workspaces/init":
			workspaceInitCalls++
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			didKey, _ := body["did"].(string)
			workspaceInitDIDKeys = append(workspaceInitDIDKeys, didKey)
			workspaceInitRoleNames = append(workspaceInitRoleNames, body["role_name"])
			if workspaceInitCalls == 1 {
				http.Error(w, `{"detail":"temporary workspace failure"}`, http.StatusInternalServerError)
				return
			}
			pubKeyB64, _ := body["public_key"].(string)
			pubKeyBytes, err := base64.StdEncoding.DecodeString(pubKeyB64)
			if err != nil {
				t.Fatalf("decode public_key: %v", err)
			}
			stableID := awid.ComputeStableID(ed25519.PublicKey(pubKeyBytes))
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
				Team:          "default:alice.aweb.ai",
				MemberDIDKey:  didKey,
				MemberDIDAW:   stableID,
				MemberAddress: "alice.aweb.ai/alice",
				Alias:         "alice",
				IdentityScope: awid.IdentityModeGlobal,
			})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateHeader(cert)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server_url":     serverURL,
				"team_cert":      encoded,
				"alias":          "alice",
				"team_id":        "default:alice.aweb.ai",
				"workspace_id":   "ws-1",
				"did":            didKey,
				"stable_id":      stableID,
				"identity_scope": awid.IdentityModeGlobal,
				"custody":        awid.CustodySelf,
				"api_key":        "workspace-sk-global",
			})
		case r.URL.Path == "/v1/connect":
			requireCertificateAuthForTest(t, r)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"team_id":      "default:alice.aweb.ai",
				"alias":        "alice",
				"agent_id":     "agent-1",
				"workspace_id": "ws-1",
				"repo_id":      "repo-1",
				"team_did_key": teamDIDKey,
			})
		case r.URL.Path == "/v1/agents/heartbeat":
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/encryption-key"):
			writeRegistryEncryptionKeyAssertionForTest(t, w, r)
		case r.URL.Path == "/v1/agents/me/encryption-key":
			writePublishEncryptionKeyResponseForTest(t, w, "agent-1", "default:alice.aweb.ai", "alice")
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})
	t.Setenv("AWID_REGISTRY_URL", server.URL)

	tmp := t.TempDir()
	req := apiKeyInitRequest{
		WorkingDir:  tmp,
		AwebURL:     externalLikeTestURL(t, server.URL),
		RegistryURL: server.URL,
		APIKey:      "aw_sk_test_persistent_resume",
		Name:        "alice",
		Global:      true,
	}

	if _, err := runAPIKeyBootstrapInit(req); err == nil || !strings.Contains(err.Error(), "POST /api/v1/workspaces/init returned 500") {
		t.Fatalf("unexpected first-run error: %v", err)
	}
	info, err := os.Stat(apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)}))
	if err != nil {
		t.Fatalf("partial init state should remain after workspace init failure: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("partial init mode=%#o want 0600", got)
	}
	if containsStringUnderTree(t, filepath.Join(tmp, ".aw"), req.APIKey) {
		t.Fatal("AWEB_API_KEY was written to partial init state")
	}

	// A partial init that a released aw saved carries the role it sent, and the
	// hosted init binds that role into the request it replays.
	partialPath := apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)})
	partial, err := loadAPIKeyPartialInit(partialPath)
	if err != nil || partial == nil {
		t.Fatalf("load partial init: %v", err)
	}
	if partial.RoleName != "" {
		t.Fatalf("new partial init saved role_name %q", partial.RoleName)
	}
	partial.RoleName = "backend"
	if err := saveAPIKeyPartialInit(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)}, partial); err != nil {
		t.Fatal(err)
	}

	result, err := runAPIKeyBootstrapInit(req)
	if err != nil {
		t.Fatalf("retry runAPIKeyBootstrapInit: %v", err)
	}
	if result.TeamID != "default:alice.aweb.ai" {
		t.Fatalf("team_id=%q", result.TeamID)
	}
	if len(registeredDIDKeys) != 2 {
		t.Fatalf("registered DID calls=%d", len(registeredDIDKeys))
	}
	if registeredDIDKeys[0] == "" || registeredDIDKeys[0] != registeredDIDKeys[1] {
		t.Fatalf("retry registered DID=%q want original %q", registeredDIDKeys[1], registeredDIDKeys[0])
	}
	if len(workspaceInitDIDKeys) != 2 || workspaceInitDIDKeys[0] != workspaceInitDIDKeys[1] {
		t.Fatalf("workspace init DID keys=%v", workspaceInitDIDKeys)
	}
	if len(workspaceInitRoleNames) != 2 || workspaceInitRoleNames[0] != nil || workspaceInitRoleNames[1] != "backend" {
		t.Fatalf("workspace init role_name values=%v, want none on the new request and the saved role on the replay", workspaceInitRoleNames)
	}
	signingKey, err := awid.LoadSigningKey(filepath.Join(tmp, ".aw", "signing.key"))
	if err != nil {
		t.Fatalf("load signing key: %v", err)
	}
	if got := awid.ComputeDIDKey(signingKey.Public().(ed25519.PublicKey)); got != registeredDIDKeys[0] {
		t.Fatalf("persisted signing key DID=%q want %q", got, registeredDIDKeys[0])
	}
	if _, err := os.Stat(apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)})); !os.IsNotExist(err) {
		t.Fatalf("partial init state should be removed after retry success: %v", err)
	}
}

func TestRunAPIKeyBootstrapInitGlobalRejectsPartialContextMismatch(t *testing.T) {
	t.Setenv("AWID_REGISTRY_URL", "")

	tmp := t.TempDir()
	req := apiKeyInitRequest{
		WorkingDir:  tmp,
		AwebURL:     "https://app-one.example",
		RegistryURL: "https://registry.example",
		APIKey:      "aw_sk_test_partial_mismatch",
		Name:        "alice",
		Global:      true,
	}
	material, err := generateAPIKeyBootstrapIdentity()
	if err != nil {
		t.Fatal(err)
	}
	state, err := newAPIKeyPartialInitState(req, "alice", "https://registry.example", material)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveAPIKeyPartialInit(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)}, state); err != nil {
		t.Fatalf("save partial init: %v", err)
	}

	req.AwebURL = "https://app-two.example"
	_, err = runAPIKeyBootstrapInit(req)
	if err == nil || !strings.Contains(err.Error(), "different bootstrap context") || !strings.Contains(err.Error(), "aweb_url") {
		t.Fatalf("unexpected mismatch error: %v", err)
	}
}

func TestRunAPIKeyBootstrapInitRegisterIdentityFailureShortCircuitsWorkspaceInit(t *testing.T) {
	t.Setenv("AWID_REGISTRY_URL", "")

	registerCalls := 0
	initCalls := 0
	server := newLocalHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveAPIKeyCreationTeamRead(w, r, "default:alice.aweb.ai") {
			return
		}
		switch r.URL.Path {
		case "/v1/did":
			registerCalls++
			http.Error(w, `{"detail":"registry unavailable"}`, http.StatusBadGateway)
		case "/api/v1/workspaces/init":
			initCalls++
			t.Fatalf("workspace init should not be called after register identity failure")
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Setenv("AWID_REGISTRY_URL", server.URL)

	tmp := t.TempDir()
	_, err := runAPIKeyBootstrapInit(apiKeyInitRequest{
		WorkingDir:  tmp,
		AwebURL:     externalLikeTestURL(t, server.URL),
		RegistryURL: server.URL,
		APIKey:      "aw_sk_test_persistent",
		Name:        "alice",
		Global:      true,
	})

	if err == nil || !strings.Contains(err.Error(), "before workspace init") {
		t.Fatalf("unexpected error: %v", err)
	}
	if registerCalls != 1 {
		t.Fatalf("register calls=%d", registerCalls)
	}
	if initCalls != 0 {
		t.Fatalf("workspace init calls=%d", initCalls)
	}
	if _, statErr := os.Stat(filepath.Join(tmp, ".aw", "workspace.yaml")); !os.IsNotExist(statErr) {
		t.Fatalf("workspace.yaml should not be written: %v", statErr)
	}
	info, statErr := os.Stat(apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)}))
	if statErr != nil {
		t.Fatalf("partial init state should be written before register identity: %v", statErr)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("partial init mode=%#o want 0600", got)
	}
}

func TestResolveAPIKeyInitAwebURLStripsAPISuffix(t *testing.T) {
	oldAwebURL := initAwebURL
	oldCompatURL := initURL
	t.Cleanup(func() {
		initAwebURL = oldAwebURL
		initURL = oldCompatURL
	})

	t.Setenv("AWEB_URL", "")
	initAwebURL = "https://app.aweb.ai/api"
	initURL = ""

	awebURL, err := resolveAPIKeyInitAwebURL()
	if err != nil {
		t.Fatalf("resolveAPIKeyInitAwebURL: %v", err)
	}
	if awebURL != "https://app.aweb.ai" {
		t.Fatalf("awebURL=%q", awebURL)
	}
}

func TestResolveAPIKeyInitAwebURLDefaultsToHosted(t *testing.T) {
	oldAwebURL := initAwebURL
	oldCompatURL := initURL
	t.Cleanup(func() {
		initAwebURL = oldAwebURL
		initURL = oldCompatURL
	})

	t.Setenv("AWEB_URL", "")
	initAwebURL = ""
	initURL = ""

	awebURL, err := resolveAPIKeyInitAwebURL()
	if err != nil {
		t.Fatalf("resolveAPIKeyInitAwebURL: %v", err)
	}
	if awebURL != DefaultAwebURL {
		t.Fatalf("awebURL=%q want %q", awebURL, DefaultAwebURL)
	}
}

func TestRunAPIKeyBootstrapInitRejectsResponseDIDMismatch(t *testing.T) {
	t.Parallel()

	teamPub, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_ = awid.ComputeDIDKey(teamPub)

	var server *httptest.Server
	server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
		if serveAPIKeyCreationTeamRead(w, r, "backend:acme.com") {
			return
		}
		switch r.URL.Path {
		case "/api/v1/workspaces/init":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			didKey, _ := body["did"].(string)
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
				Team:          "backend:acme.com",
				MemberDIDKey:  didKey,
				Alias:         "alice",
				IdentityScope: awid.IdentityModeLocal,
			})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateHeader(cert)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server_url":     serverURL,
				"team_cert":      encoded,
				"alias":          "alice",
				"team_id":        "backend:acme.com",
				"workspace_id":   "ws-1",
				"did":            "did:key:z6MkrWrongResponseDid11111111111111111111111",
				"stable_id":      "",
				"identity_scope": awid.IdentityModeLocal,
				"custody":        awid.CustodySelf,
			})
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})

	tmp := t.TempDir()
	_, err = runAPIKeyBootstrapInit(apiKeyInitRequest{
		WorkingDir: tmp,
		AwebURL:    externalLikeTestURL(t, server.URL),
		APIKey:     "aw_sk_test",
	})
	if err == nil || !strings.Contains(err.Error(), "does not match generated did:key") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunAPIKeyBootstrapInitRejectsResponseIdentityScopeMismatch(t *testing.T) {
	t.Parallel()

	teamPub, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_ = awid.ComputeDIDKey(teamPub)

	var server *httptest.Server
	server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
		if serveAPIKeyCreationTeamRead(w, r, "default:alice.aweb.ai") {
			return
		}
		switch r.URL.Path {
		case "/api/v1/workspaces/init":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			didKey, _ := body["did"].(string)
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
				Team:          "default:alice.aweb.ai",
				MemberDIDKey:  didKey,
				MemberDIDAW:   "did:aw:alice",
				MemberAddress: "alice.aweb.ai/alice",
				Alias:         "alice",
				IdentityScope: awid.IdentityModeGlobal,
			})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateHeader(cert)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server_url":     serverURL,
				"team_cert":      encoded,
				"alias":          "alice",
				"team_id":        "default:alice.aweb.ai",
				"workspace_id":   "ws-1",
				"did":            didKey,
				"stable_id":      "did:aw:alice",
				"identity_scope": awid.IdentityModeGlobal,
				"custody":        awid.CustodySelf,
			})
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})

	tmp := t.TempDir()
	_, err = runAPIKeyBootstrapInit(apiKeyInitRequest{
		WorkingDir: tmp,
		AwebURL:    externalLikeTestURL(t, server.URL),
		APIKey:     "aw_sk_test",
	})
	if err == nil || !strings.Contains(err.Error(), "does not match requested identity_scope") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunAPIKeyBootstrapInitRejectsTamperedTeamCertificate(t *testing.T) {
	t.Parallel()

	_, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	var server *httptest.Server
	server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
		if serveAPIKeyCreationTeamRead(w, r, "backend:acme.com") {
			return
		}
		switch r.URL.Path {
		case "/api/v1/workspaces/init":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			didKey, _ := body["did"].(string)
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
				Team:          "backend:acme.com",
				MemberDIDKey:  didKey,
				Alias:         "alice",
				IdentityScope: awid.IdentityModeLocal,
			})
			if err != nil {
				t.Fatal(err)
			}
			tampered := *cert
			tampered.Alias = "mallory"
			encoded, err := awid.EncodeTeamCertificateHeader(&tampered)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server_url":     serverURL,
				"team_cert":      encoded,
				"alias":          "alice",
				"team_id":        "backend:acme.com",
				"workspace_id":   "ws-1",
				"did":            didKey,
				"stable_id":      "",
				"identity_scope": awid.IdentityModeLocal,
				"custody":        awid.CustodySelf,
			})
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})

	tmp := t.TempDir()
	_, err = runAPIKeyBootstrapInit(apiKeyInitRequest{
		WorkingDir: tmp,
		AwebURL:    externalLikeTestURL(t, server.URL),
		APIKey:     "aw_sk_test",
	})
	if err == nil || !strings.Contains(err.Error(), "team cert is invalid: bad_signature") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunAPIKeyBootstrapInitRejectsMissingOrNonSelfCustody(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name         string
		custody      string
		wantFragment string
	}{
		{name: "missing", custody: "", wantFragment: "missing custody"},
		{name: "non-self", custody: "hosted", wantFragment: `custody "hosted" is not self-custodial`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, teamKey, err := awid.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}

			var server *httptest.Server
			server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
				if serveAPIKeyCreationTeamRead(w, r, "backend:acme.com") {
					return
				}
				switch r.URL.Path {
				case "/api/v1/workspaces/init":
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Fatal(err)
					}
					didKey, _ := body["did"].(string)
					cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
						Team:          "backend:acme.com",
						MemberDIDKey:  didKey,
						Alias:         "alice",
						IdentityScope: awid.IdentityModeLocal,
					})
					if err != nil {
						t.Fatal(err)
					}
					encoded, err := awid.EncodeTeamCertificateHeader(cert)
					if err != nil {
						t.Fatal(err)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"server_url":     serverURL,
						"team_cert":      encoded,
						"alias":          "alice",
						"team_id":        "backend:acme.com",
						"workspace_id":   "ws-1",
						"did":            didKey,
						"stable_id":      "",
						"identity_scope": awid.IdentityModeLocal,
						"custody":        tc.custody,
					})
				default:
					t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
				}
			})

			tmp := t.TempDir()
			_, err = runAPIKeyBootstrapInit(apiKeyInitRequest{
				WorkingDir: tmp,
				AwebURL:    externalLikeTestURL(t, server.URL),
				APIKey:     "aw_sk_test",
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantFragment) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestRunAPIKeyBootstrapInitRejectsOverlongWorkspaceAPIKey(t *testing.T) {
	t.Parallel()

	_, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	var server *httptest.Server
	server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
		if serveAPIKeyCreationTeamRead(w, r, "backend:acme.com") {
			return
		}
		switch r.URL.Path {
		case "/api/v1/workspaces/init":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			didKey, _ := body["did"].(string)
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
				Team:          "backend:acme.com",
				MemberDIDKey:  didKey,
				Alias:         "alice",
				IdentityScope: awid.IdentityModeLocal,
			})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateHeader(cert)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server_url":     serverURL,
				"team_cert":      encoded,
				"alias":          "alice",
				"team_id":        "backend:acme.com",
				"workspace_id":   "ws-1",
				"did":            didKey,
				"stable_id":      "",
				"identity_scope": awid.IdentityModeLocal,
				"custody":        awid.CustodySelf,
				"api_key":        strings.Repeat("k", maxWorkspaceAPIKeyLength+1),
			})
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})

	tmp := t.TempDir()
	_, err = runAPIKeyBootstrapInit(apiKeyInitRequest{
		WorkingDir: tmp,
		AwebURL:    externalLikeTestURL(t, server.URL),
		APIKey:     "aw_sk_test",
	})
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("api_key exceeds %d bytes", maxWorkspaceAPIKeyLength)) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func containsStringUnderTree(t *testing.T, root, needle string) bool {
	t.Helper()

	found := false
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		if strings.Contains(string(data), needle) {
			found = true
		}
		return nil
	})
	return found
}

func externalLikeTestURL(t *testing.T, raw string) string {
	t.Helper()

	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url %q: %v", raw, err)
	}
	host := u.Hostname()
	port := u.Port()
	switch host {
	case "127.0.0.1":
		host = "127.0.0.1.nip.io"
	case "::1":
		host = "ip6-localhost.invalid"
	case "localhost":
		host = "localhost.nip.io"
	}
	if port != "" {
		u.Host = host + ":" + port
	} else {
		u.Host = host
	}
	return u.String()
}

func TestRunAPIKeyBootstrapInitDoesNotSendRepoOrigin(t *testing.T) {
	t.Setenv("AWID_REGISTRY_URL", "http://127.0.0.1:1")

	teamPub, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	teamDIDKey := awid.ComputeDIDKey(teamPub)

	var connectBody map[string]any
	var registeredDIDKey string
	var server *httptest.Server
	server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
		if serveAPIKeyCreationTeamRead(w, r, "default:ama.aweb.ai") {
			return
		}
		switch {
		case r.URL.Path == "/v1/did":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			registeredDIDKey, _ = body["new_did_key"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"registered": true})
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/full"):
			stableID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/did/"), "/full")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": registeredDIDKey,
				"created_at":      "2026-04-18T00:00:00Z",
				"updated_at":      "2026-04-18T00:00:00Z",
			})
		case r.URL.Path == "/api/v1/workspaces/init":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			didKey, _ := body["did"].(string)
			pubKeyB64, _ := body["public_key"].(string)
			pubKeyBytes, _ := base64.StdEncoding.DecodeString(pubKeyB64)
			stableID := awid.ComputeStableID(ed25519.PublicKey(pubKeyBytes))
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
				Team:          "default:ama.aweb.ai",
				MemberDIDKey:  didKey,
				MemberDIDAW:   stableID,
				MemberAddress: "ama.aweb.ai/ama",
				Alias:         "ama",
				IdentityScope: awid.IdentityModeGlobal,
			})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateHeader(cert)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server_url":     serverURL,
				"team_cert":      encoded,
				"alias":          "ama",
				"team_id":        "default:ama.aweb.ai",
				"workspace_id":   "ws-1",
				"did":            didKey,
				"stable_id":      stableID,
				"identity_scope": awid.IdentityModeGlobal,
				"custody":        awid.CustodySelf,
				"api_key":        "workspace-sk-ama",
			})
		case r.URL.Path == "/v1/connect":
			requireCertificateAuthForTest(t, r)
			if err := json.NewDecoder(r.Body).Decode(&connectBody); err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"team_id":      "default:ama.aweb.ai",
				"alias":        "ama",
				"agent_id":     "agent-1",
				"workspace_id": "ws-1",
				"repo_id":      "",
				"team_did_key": teamDIDKey,
			})
		case r.URL.Path == "/v1/agents/heartbeat":
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/encryption-key"):
			writeRegistryEncryptionKeyAssertionForTest(t, w, r)
		case r.URL.Path == "/v1/agents/me/encryption-key":
			writePublishEncryptionKeyResponseForTest(t, w, "agent-1", "default:ama.aweb.ai", "ama")
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})

	tmp := t.TempDir()
	runGitForTest(t, tmp, "init")
	runGitForTest(t, tmp, "remote", "add", "origin", "github-co-aweb:awebai/co.aweb.git")

	setInitAWIDRegistryFlagForTest(t, server.URL)
	if _, err := runAPIKeyBootstrapInit(apiKeyInitRequest{
		WorkingDir:  tmp,
		AwebURL:     externalLikeTestURL(t, server.URL),
		RegistryURL: server.URL,
		APIKey:      "aw_sk_test_no_repo_origin",
		Name:        "ama",
		Global:      true,
	}); err != nil {
		t.Fatalf("runAPIKeyBootstrapInit: %v", err)
	}
	if connectBody == nil {
		t.Fatal("connect request was not captured")
	}
	if value, ok := connectBody["repo_origin"]; ok {
		t.Fatalf("connect request must not carry repo_origin; got %v", value)
	}
}

func TestRunAPIKeyBootstrapInitGlobalRollsBackOnConnectFailureAndResumes(t *testing.T) {
	t.Setenv("AWID_REGISTRY_URL", "")

	teamPub, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	teamDIDKey := awid.ComputeDIDKey(teamPub)

	var registeredDIDKeys []string
	var workspaceInitDIDKeys []string
	var connectCalls int
	var server *httptest.Server
	server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
		if serveAPIKeyCreationTeamRead(w, r, "default:ama.aweb.ai") {
			return
		}
		switch {
		case r.URL.Path == "/v1/did":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			didKey, _ := body["new_did_key"].(string)
			registeredDIDKeys = append(registeredDIDKeys, didKey)
			_ = json.NewEncoder(w).Encode(map[string]any{"registered": true})
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/full"):
			stableID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/did/"), "/full")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": registeredDIDKeys[0],
				"created_at":      "2026-04-18T00:00:00Z",
				"updated_at":      "2026-04-18T00:00:00Z",
			})
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/key"):
			stableID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/did/"), "/key")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": registeredDIDKeys[0],
			})
		case r.URL.Path == "/api/v1/workspaces/init":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			didKey, _ := body["did"].(string)
			workspaceInitDIDKeys = append(workspaceInitDIDKeys, didKey)
			pubKeyB64, _ := body["public_key"].(string)
			pubKeyBytes, err := base64.StdEncoding.DecodeString(pubKeyB64)
			if err != nil {
				t.Fatalf("decode public_key: %v", err)
			}
			stableID := awid.ComputeStableID(ed25519.PublicKey(pubKeyBytes))
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
				Team:          "default:ama.aweb.ai",
				MemberDIDKey:  didKey,
				MemberDIDAW:   stableID,
				MemberAddress: "ama.aweb.ai/ama",
				Alias:         "ama",
				IdentityScope: awid.IdentityModeGlobal,
			})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateHeader(cert)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server_url":     serverURL,
				"team_cert":      encoded,
				"alias":          "ama",
				"team_id":        "default:ama.aweb.ai",
				"workspace_id":   "ws-1",
				"did":            didKey,
				"stable_id":      stableID,
				"identity_scope": awid.IdentityModeGlobal,
				"custody":        awid.CustodySelf,
				"api_key":        "workspace-sk-ama",
			})
		case r.URL.Path == "/v1/connect":
			requireCertificateAuthForTest(t, r)
			connectCalls++
			if connectCalls == 1 {
				http.Error(w, `{"detail":"induced connect failure"}`, http.StatusUnprocessableEntity)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"team_id":      "default:ama.aweb.ai",
				"alias":        "ama",
				"agent_id":     "agent-1",
				"workspace_id": "ws-1",
				"repo_id":      "",
				"team_did_key": teamDIDKey,
			})
		case r.URL.Path == "/v1/agents/heartbeat":
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/encryption-key"):
			writeRegistryEncryptionKeyAssertionForTest(t, w, r)
		case r.URL.Path == "/v1/agents/me/encryption-key":
			writePublishEncryptionKeyResponseForTest(t, w, "agent-1", "default:ama.aweb.ai", "ama")
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})
	t.Setenv("AWID_REGISTRY_URL", server.URL)

	tmp := t.TempDir()
	preExisting := filepath.Join(tmp, ".aw", "pre-existing.txt")
	if err := os.MkdirAll(filepath.Dir(preExisting), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(preExisting, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	req := apiKeyInitRequest{
		WorkingDir:  tmp,
		AwebURL:     externalLikeTestURL(t, server.URL),
		RegistryURL: server.URL,
		APIKey:      "aw_sk_test_connect_rollback",
		Name:        "ama",
		Global:      true,
	}

	if _, err := runAPIKeyBootstrapInit(req); err == nil || !strings.Contains(err.Error(), "422") {
		t.Fatalf("unexpected first-run error: %v", err)
	}
	if _, err := os.Stat(preExisting); err != nil {
		t.Fatalf("rollback must preserve pre-existing .aw content: %v", err)
	}
	for _, leftover := range []string{
		filepath.Join(tmp, ".aw", "signing.key"),
		filepath.Join(tmp, ".aw", "identity.yaml"),
		filepath.Join(tmp, ".aw", "workspace.yaml"),
		awconfig.TeamCertificatesDir(tmp),
	} {
		if _, err := os.Stat(leftover); !os.IsNotExist(err) {
			t.Fatalf("connect failure left local state behind at %s (stat err=%v)", leftover, err)
		}
	}
	if _, err := os.Stat(apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)})); err != nil {
		t.Fatalf("partial init state should survive connect failure for resume: %v", err)
	}

	result, err := runAPIKeyBootstrapInit(req)
	if err != nil {
		t.Fatalf("retry runAPIKeyBootstrapInit: %v", err)
	}
	if result.TeamID != "default:ama.aweb.ai" {
		t.Fatalf("team_id=%q", result.TeamID)
	}
	if len(workspaceInitDIDKeys) != 1 {
		t.Fatalf("resume repeated Cloud creation after its response was durable: DID keys=%v", workspaceInitDIDKeys)
	}
	signingKey, err := awid.LoadSigningKey(filepath.Join(tmp, ".aw", "signing.key"))
	if err != nil {
		t.Fatalf("load signing key after retry: %v", err)
	}
	if got := awid.ComputeDIDKey(signingKey.Public().(ed25519.PublicKey)); got != workspaceInitDIDKeys[0] {
		t.Fatalf("persisted signing key DID=%q want %q", got, workspaceInitDIDKeys[0])
	}
	if _, err := os.Stat(apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)})); !os.IsNotExist(err) {
		t.Fatalf("partial init state should be removed after success: %v", err)
	}
}

func TestRunAPIKeyBootstrapInitGlobalRefusesAlreadyRegisteredName(t *testing.T) {
	t.Setenv("AWID_REGISTRY_URL", "")

	teamPub, teamKey, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_ = teamPub

	existingPub, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	existingDIDKey := awid.ComputeDIDKey(existingPub)
	existingStableID := awid.ComputeStableID(existingPub)

	tmp := t.TempDir()
	partialBytes := make(chan []byte, 1)
	var requests atomic.Int32
	var server *httptest.Server
	server = newLocalHTTPServerHandlerWithURL(t, func(serverURL string, w http.ResponseWriter, r *http.Request) {
		if serveAPIKeyCreationTeamRead(w, r, "default:ama.aweb.ai") {
			return
		}
		requests.Add(1)
		switch {
		case r.URL.Path == "/v1/did":
			_ = json.NewEncoder(w).Encode(map[string]any{"registered": true})
		case strings.HasPrefix(r.URL.Path, "/v1/did/") && strings.HasSuffix(r.URL.Path, "/full"):
			stableID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/did/"), "/full")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"did_aw":          stableID,
				"current_did_key": existingDIDKey,
				"created_at":      "2026-04-18T00:00:00Z",
				"updated_at":      "2026-04-18T00:00:00Z",
			})
		case r.URL.Path == "/api/v1/workspaces/init":
			data, readErr := os.ReadFile(apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)}))
			if readErr != nil {
				t.Fatal(readErr)
			}
			partialBytes <- data
			// Simulate a server that already has this global name registered to a
			// different identity and returns the existing identity material.
			cert, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
				Team:          "default:ama.aweb.ai",
				MemberDIDKey:  existingDIDKey,
				MemberDIDAW:   existingStableID,
				MemberAddress: "ama.aweb.ai/ama",
				Alias:         "ama",
				IdentityScope: awid.IdentityModeGlobal,
			})
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := awid.EncodeTeamCertificateHeader(cert)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"server_url":     serverURL,
				"team_cert":      encoded,
				"alias":          "ama",
				"team_id":        "default:ama.aweb.ai",
				"workspace_id":   "ws-1",
				"did":            existingDIDKey,
				"stable_id":      existingStableID,
				"identity_scope": awid.IdentityModeGlobal,
				"custody":        awid.CustodySelf,
				"api_key":        "workspace-sk-ama",
			})
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	})
	t.Setenv("AWID_REGISTRY_URL", server.URL)

	req := apiKeyInitRequest{
		WorkingDir:  tmp,
		AwebURL:     externalLikeTestURL(t, server.URL),
		RegistryURL: server.URL,
		APIKey:      "aw_sk_test_taken_name",
		Name:        "ama",
		Global:      true,
	}
	_, err = runAPIKeyBootstrapInit(req)
	if err == nil {
		t.Fatal("expected already-registered name to fail")
	}
	if !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("error should say the name is already registered: %v", err)
	}
	if !strings.Contains(err.Error(), existingDIDKey) {
		t.Fatalf("error should name the server-side did: %v", err)
	}
	if !strings.Contains(err.Error(), "signing key") || !strings.Contains(err.Error(), "operator") {
		t.Fatalf("error should give recovery guidance: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(tmp, ".aw", "signing.key")); !os.IsNotExist(statErr) {
		t.Fatalf("already-registered name must not write a signing key: %v", statErr)
	}
	files, globErr := filepath.Glob(apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)}) + ".*.rejected")
	if globErr != nil || len(files) != 1 {
		t.Fatalf("expected one quarantined partial, got %v: %v", files, globErr)
	}
	data, readErr := os.ReadFile(files[0])
	if readErr != nil || string(data) != string(<-partialBytes) {
		t.Fatal("quarantine lost or changed signing material")
	}
	info, statErr := os.Stat(files[0])
	if statErr != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("quarantine must remain private: %v", statErr)
	}
	if !strings.Contains(err.Error(), files[0]) || strings.Contains(err.Error(), "rerun the same command") {
		t.Fatalf("wrong quarantine guidance: %v", err)
	}
	if _, statErr := os.Stat(apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)})); !os.IsNotExist(statErr) {
		t.Fatalf("partial was not renamed: %v", statErr)
	}
	beforeRetry := requests.Load()
	// Must refuse before registration, even if an operator changes the mode to LOCAL.
	for _, global := range []bool{true, false} {
		req.Global = global
		_, retryErr := runAPIKeyBootstrapInit(req)
		if retryErr == nil || !strings.Contains(retryErr.Error(), "partial_init_reconciliation_required") || !strings.Contains(retryErr.Error(), files[0]) {
			t.Fatalf("rejected state must refuse fresh init: %v", retryErr)
		}
		if _, statErr := os.Stat(apiKeyPartialInitPath(awconfig.IdentityHome{Root: awconfig.WorktreeIdentityHome(tmp)})); !os.IsNotExist(statErr) {
			t.Fatal("rerun generated fresh material")
		}
		if requests.Load() != beforeRetry {
			t.Fatal("rejected-state retry reached network")
		}
	}
}

// Constructor fixtures retain the released pending-private response: metadata
// refuses anonymous reads and an unregistered certificate has no status yet.
func servePendingPrivateTeamRead(w http.ResponseWriter, r *http.Request, canonical string) bool {
	domain, team, err := awid.ParseTeamID(canonical)
	if err != nil || r.Method != http.MethodGet {
		return false
	}
	base := "/v1/namespaces/" + domain + "/teams/" + team
	if r.URL.Path == base {
		http.Error(w, "private team", http.StatusForbidden)
		return true
	}
	if strings.HasPrefix(r.URL.Path, base+"/certificates/") && strings.HasSuffix(r.URL.Path, "/status") {
		http.Error(w, "not registered", http.StatusNotFound)
		return true
	}
	return false
}

// Existing constructor fixtures represent older servers that omit ID-tree
// response fields. The independently selected team read is still required.
func serveAPIKeyCreationTeamRead(w http.ResponseWriter, r *http.Request, canonical string) bool {
	if servePendingPrivateTeamRead(w, r, canonical) {
		return true
	}
	if r.Method != http.MethodGet || r.URL.Path != "/api/v1/teams/current" {
		return false
	}
	if err := json.NewEncoder(w).Encode(map[string]any{"team_id": "11111111-1111-4111-8111-111111111111", "canonical_team_id": canonical}); err != nil {
		panic(err)
	}
	return true
}

// setInitAWIDRegistryFlagForTest names registryURL with aw init's
// --awid-registry flag, the operator's explicit registry choice on the
// command line, for the rest of the test.
func setInitAWIDRegistryFlagForTest(t *testing.T, registryURL string) {
	t.Helper()
	old := initAWIDRegistry
	initAWIDRegistry = registryURL
	t.Cleanup(func() { initAWIDRegistry = old })
}
