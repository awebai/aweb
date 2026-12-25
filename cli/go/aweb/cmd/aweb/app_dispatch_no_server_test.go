package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// verifyingApp is an app that accepts a signed tool call only as an app
// checks one: the certificate is signed by the key of a team it knows (as
// hall128 holds the keys of the halls it creates); the request is signed by the
// certificate's member for this method, path and team; and the call carries
// the registry's current standing statement for that exact certificate.
// It records what it refused, how many calls it accepted for each team, and
// the member, method, path and body of each. It serves POST /v1/present, or
// the paths of served by their methods.
type verifyingApp struct {
	teamKeys map[string]ed25519.PublicKey
	served   map[string]string
	calls    []string
	mu       sync.Mutex
	accepted map[string]int
	refused  []string
}

func (a *verifyingApp) refuse(w http.ResponseWriter, format string, args ...any) {
	a.mu.Lock()
	a.refused = append(a.refused, fmt.Sprintf(format, args...))
	a.mu.Unlock()
	http.Error(w, "refused", http.StatusUnauthorized)
}

func (a *verifyingApp) serve(t *testing.T, ctx context.Context, w *teamWorld) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(a.handler(ctx, w.stack.RegistryURL, w.registry))
	t.Cleanup(server.Close)
	return server
}

func (a *verifyingApp) handler(ctx context.Context, registryURL string, registry *awid.RegistryClient) http.Handler {
	served := a.served
	if served == nil {
		served = map[string]string{"/v1/present": http.MethodPost}
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if served[r.URL.Path] != r.Method {
			a.refuse(rw, "unexpected request %s %s", r.Method, r.URL)
			return
		}
		cert, err := awid.DecodeTeamCertificateHeader(r.Header.Get("X-AWID-Team-Certificate"))
		if err != nil {
			a.refuse(rw, "certificate: %v", err)
			return
		}
		teamKey, known := a.teamKeys[cert.Team]
		if !known || awid.VerifyTeamCertificate(cert, teamKey) != nil {
			a.refuse(rw, "the certificate is not the team's: %+v", cert)
			return
		}
		payload, err := base64.RawURLEncoding.DecodeString(r.Header.Get("X-AWEB-Signed-Payload"))
		if err != nil {
			a.refuse(rw, "payload: %v", err)
			return
		}
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 3 || parts[0] != "DIDKey" || parts[1] != cert.MemberDIDKey {
			a.refuse(rw, "Authorization %q is not the certificate's member", r.Header.Get("Authorization"))
			return
		}
		memberKey, err := awid.ExtractPublicKey(cert.MemberDIDKey)
		signature, sigErr := base64.RawStdEncoding.DecodeString(strings.TrimRight(parts[2], "="))
		if err != nil || sigErr != nil || !ed25519.Verify(memberKey, payload, signature) {
			a.refuse(rw, "the payload is not signed by the certificate's member")
			return
		}
		var signed struct {
			TeamID   string            `json:"team_id"`
			Method   string            `json:"method"`
			Path     string            `json:"path"`
			Standing []json.RawMessage `json:"standing"`
		}
		if err := json.Unmarshal(payload, &signed); err != nil || signed.TeamID != cert.Team || signed.Method != r.Method || signed.Path != r.URL.Path {
			a.refuse(rw, "signed payload %s (%v)", payload, err)
			return
		}
		fingerprint, err := awid.TeamCertificateFingerprint(cert)
		if err != nil {
			a.refuse(rw, "fingerprint: %v", err)
			return
		}
		registryKey, err := registry.RegistrySigningKey(ctx, registryURL)
		if err != nil {
			a.refuse(rw, "the registry's key: %v", err)
			return
		}
		pin, err := awid.CanonicalRegistryServerOrigin(registryURL)
		if err != nil {
			a.refuse(rw, "pin: %v", err)
			return
		}
		if len(signed.Standing) != 1 {
			a.refuse(rw, "the call carries %d standing statements, not the member's one", len(signed.Standing))
			return
		}
		if _, err := awid.VerifyMemberStanding(signed.Standing[0], pin, registryKey, fingerprint, cert.MemberDIDKey, time.Now()); err != nil {
			a.refuse(rw, "standing: %v", err)
			return
		}
		a.mu.Lock()
		if a.accepted == nil {
			a.accepted = map[string]int{}
		}
		a.accepted[cert.Team]++
		body, _ := io.ReadAll(r.Body)
		a.calls = append(a.calls, strings.TrimSpace(strings.Join([]string{cert.MemberDIDAW, r.Method, r.URL.Path, string(body)}, " ")))
		a.mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"ok":true}`))
	})
}

// addGlobalSeat adds key's global identity didAW to world's team through
// add-member, as the controller does, and returns the certificate id.
func addGlobalSeat(t *testing.T, ctx context.Context, world *teamWorld, alias string, key ed25519.PrivateKey, didAW string) string {
	t.Helper()
	out, err := executeTeamAddMember(ctx, resolvedHome(t, world.controllerHome(t)), teamAddMemberRequest{
		Team: world.team, Namespace: world.domain, DID: didOf(key), Name: alias, Global: true, DIDAW: didAW, Registry: world.stack.RegistryURL,
	}, world.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add-member %s to %s: %v", alias, world.teamID, err)
	}
	return out.CertificateID
}

// A member of a team with no coordination server, such as a hall128 hall
// (a team its app creates under its namespace, with no server record), signs
// an installed app's tool call with that team's certificate (Juan, 23 Dec
// 2026: a team with no coordination server may sign app calls). The
// certificate is fetched with id team fetch-cert, which records the
// membership with no service, and `aweb --team NAME:DOMAIN <app> <tool>`
// reaches the app as that member's verified team request (aweb-aeiz item 7):
// from a home that holds only that team, and from one also connected to a
// team with a service, whose own app calls are unchanged.
func TestAMemberOfATeamWithNoServerSignsAnAppCall(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	served := newServiceTeam(t, ctx)
	hallKey := newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, served.stack.TXTResolver(), served.stack.RegistryURL, served.domain, "hall", "Hall", didOf(hallKey), served.namespaceKey); err != nil {
		t.Fatalf("create the hall: %v", err)
	}
	hall := &teamWorld{stack: served.stack, registry: served.registry, domain: served.domain, team: "hall",
		teamID: awid.BuildTeamID(served.domain, "hall"), teamKey: hallKey, namespaceKey: served.namespaceKey}
	// A global identity, which may hold the certificates of many teams.
	key := newKey(t)
	didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	hallCert := addGlobalSeat(t, ctx, hall, "member", key, didAW)
	servedCert := addGlobalSeat(t, ctx, served.teamWorld, "member", key, didAW)
	home := pinnedSeat(t, served.stack.RegistryURL, key)
	writeIdentity(t, home, awconfig.WorktreeIdentity{DID: didOf(key), StableID: didAW, RegistryURL: served.stack.RegistryURL})
	if _, err := executeTeamFetchCert(ctx, resolvedHome(t, home), hall.domain, hall.team, hallCert, false, served.stack.TXTResolver()); err != nil {
		t.Fatalf("fetch-cert of the hall: %v", err)
	}
	app := &verifyingApp{teamKeys: map[string]ed25519.PublicKey{
		hall.teamID:   hallKey.Public().(ed25519.PublicKey),
		served.teamID: served.teamKey.Public().(ed25519.PublicKey),
	}}
	server := app.serve(t, ctx, served.teamWorld)
	installForTest(t, home, helpManifest(server.URL), "", "")
	bin := buildAweb(t, ctx)
	call := func(team string, want map[string]int) {
		t.Helper()
		run := runAweb(t, ctx, bin, canonicalDir(t), "https://unused.example", nil,
			"--json", "--identity-home", home, "--team", team, "folio", "present", "--slug", "pitch")
		app.mu.Lock()
		defer app.mu.Unlock()
		if run.exit != 0 || fmt.Sprint(app.accepted) != fmt.Sprint(want) || len(app.refused) != 0 {
			t.Fatalf("app call as %s: exit %d, accepted %v (want %v), refused %v; stdout=%s stderr=%s", team, run.exit, app.accepted, want, app.refused, run.stdout, run.stderr)
		}
		if !strings.Contains(string(run.stdout), `"ok":true`) {
			t.Fatalf("app call as %s answered %s", team, run.stdout)
		}
	}

	// A home that holds only the hall. The member statement the call
	// acquired is kept for the hall's membership.
	call(hall.teamID, map[string]int{hall.teamID: 1})
	state, err := awconfig.LoadTeamStateFromIdentityHome(home)
	if err != nil {
		t.Fatal(err)
	}
	if kept := state.Membership(hall.teamID); kept == nil || kept.AwebURL != "" || kept.Standing == nil {
		t.Fatalf("the hall's membership after the call %+v, want its standing kept and no service", kept)
	}

	// The same home also connected to a team with a service.
	if _, err := executeTeamFetchCert(ctx, resolvedHome(t, home), served.domain, served.team, servedCert, false, served.stack.TXTResolver()); err != nil {
		t.Fatalf("fetch-cert of the served team: %v", err)
	}
	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, home), served.stack.ServerURL, served.teamID, served.stack.TXTResolver()); err != nil {
		t.Fatalf("connect to the served team: %v", err)
	}
	call(hall.teamID, map[string]int{hall.teamID: 2})
	call(served.teamID, map[string]int{hall.teamID: 2, served.teamID: 1})
}
