package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// identityManifest is a version 4 manifest at origin with a team tool,
// present, and an identity tool, invite (aweb-aeiz item 4).
func identityManifest(origin string) []byte {
	return []byte(`{"manifest_version":4,"app":{"id":"hall","version":"1.0.0","origin":"` + origin + `"},"tools":[` +
		`{"name":"present","description":"Present a deck.","method":"POST","path":"/v1/present","input_schema":{"type":"object","properties":{"slug":{"type":"string"}}},"params":[{"name":"slug","in":"body"}],"body":{"mode":"json"},"mutation":true},` +
		`{"name":"invite","description":"Accept an invitation.","method":"POST","path":"/v1/invite","auth":"identity","input_schema":{"type":"object","properties":{"code":{"type":"string"}}},"params":[{"name":"code","in":"body"}],"body":{"mode":"json"},"mutation":true}]}`)
}

// recordingApp keeps the last request to each path.
type recordingApp struct {
	mu   sync.Mutex
	seen map[string]*http.Request
}

func (a *recordingApp) serve(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		if a.seen == nil {
			a.seen = map[string]*http.Request{}
		}
		a.seen[r.URL.Path] = r.Clone(r.Context())
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(server.Close)
	return server
}

func (a *recordingApp) request(t *testing.T, path string) *http.Request {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	seen := a.seen[path]
	if seen == nil {
		t.Fatalf("the app was not called at %s", path)
	}
	return seen
}

// signedPayload checks the request's Authorization is key's DIDKey
// signature over its signed payload, and returns the payload.
func signedPayload(t *testing.T, r *http.Request, key ed25519.PrivateKey) map[string]any {
	t.Helper()
	payload, err := base64.RawURLEncoding.DecodeString(r.Header.Get("X-AWEB-Signed-Payload"))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 3 || parts[0] != "DIDKey" || parts[1] != didOf(key) {
		t.Fatalf("Authorization %q", r.Header.Get("Authorization"))
	}
	signature, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	if err != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), payload, signature) {
		t.Fatalf("the payload is not signed by the home's key (%v)", err)
	}
	var signed map[string]any
	if err := json.Unmarshal(payload, &signed); err != nil {
		t.Fatal(err)
	}
	return signed
}

// An identity tool is signed with the identity-only team-auth v2 envelope:
// the did_aw claim in place of team_id, the home's did:aw for a global
// identity and "" for a local one, X-AWEB-DID-AW only for a did:aw, and no
// team certificate, grant, ID chain or standing, though the home holds a
// team certificate and standing. A team tool of the same manifest is signed
// as before (aweb-aeiz item 4).
func TestAnIdentityToolSendsTheIdentityOnlyEnvelope(t *testing.T) {
	for _, scope := range []string{"local", "global"} {
		t.Run(scope, func(t *testing.T) {
			app := &recordingApp{}
			server := app.serve(t)
			home, key, _ := standingResident(t, server.URL)
			installForTest(t, home.Root, identityManifest(server.URL), "", "")
			didAW := ""
			if scope == "global" {
				didAW = awid.ComputeStableID(key.Public().(ed25519.PublicKey))
				writeIdentity(t, home.Root, awconfig.WorktreeIdentity{DID: didOf(key), StableID: didAW, RegistryURL: "https://registry.example"})
			}

			result, exists, err := executeInstalledApp(home, "", nil, "hall", []string{"invite", "--code", "c0de"})
			if err != nil || !exists || result.Status != http.StatusOK {
				t.Fatalf("identity tool: exists=%v err=%v result=%+v", exists, err, result)
			}
			r := app.request(t, "/v1/invite")
			signed := signedPayload(t, r, key)
			claim, present := signed["did_aw"]
			if !present || claim != didAW {
				t.Fatalf("did_aw claim %v (present %v), want %q: %v", claim, present, didAW, signed)
			}
			for _, absent := range []string{"team_id", "standing"} {
				if _, ok := signed[absent]; ok {
					t.Fatalf("the identity envelope carries %s: %v", absent, signed)
				}
			}
			if signed["method"] != "POST" || signed["path"] != "/v1/invite" {
				t.Fatalf("signed payload %v", signed)
			}
			if got := r.Header.Get("X-AWEB-DID-AW"); got != didAW {
				t.Fatalf("X-AWEB-DID-AW %q, want %q", got, didAW)
			}
			for name := range r.Header {
				if lower := strings.ToLower(name); strings.HasPrefix(lower, "x-awid-") || strings.Contains(lower, "grant") {
					t.Fatalf("the identity tool sent %s", name)
				}
			}

			// The team tool beside it is the team's request, as before.
			if _, _, err := executeInstalledApp(home, "", nil, "hall", []string{"present", "--slug", "pitch"}); err != nil {
				t.Fatalf("team tool: %v", err)
			}
			team := app.request(t, "/v1/present")
			if team.Header.Get("X-AWID-Team-Certificate") == "" {
				t.Fatalf("the team tool sent no certificate: %#v", team.Header)
			}
			if teamSigned := signedPayload(t, team, key); teamSigned["team_id"] != dispatchTeam || teamSigned["did_aw"] != nil {
				t.Fatalf("team tool's signed payload %v", teamSigned)
			}
		})
	}
}

// A manifest before version 4 that carries an identity tool is refused at
// install, as any unsupported auth is, and nothing is stored.
func TestInstallRefusesAnIdentityToolBeforeManifestVersion4(t *testing.T) {
	home := standingTestHome(t)
	origin := serveManifest(t, func(o string) string {
		return strings.Replace(string(identityManifest(o)), `"manifest_version":4`, `"manifest_version":3`, 1)
	})
	got := installApp(t, home, origin.server.URL)
	if got.exit == 0 || got.code != "manifest_invalid" || !strings.Contains(got.stdout, `has unsupported auth`) || !strings.Contains(got.stdout, `identity`) {
		t.Fatalf("got exit %d code %q, want manifest_invalid naming the unsupported auth\n%s", got.exit, got.code, got.stdout)
	}
	assertStoreEmpty(t, home)
}
