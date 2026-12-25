package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// buildCustodyCompanion builds the resident custody companion, the pair's
// framework/aweb-resident-custody, with the pair's own overlay, as its private
// fixture entry, which reads its owner binding on stdin.
func buildCustodyCompanion(t *testing.T, ctx context.Context) string {
	t.Helper()
	helper := filepath.Join(canonicalDir(t), "aweb-resident-custody")
	build := exec.CommandContext(ctx, "python3", "scripts/e2e/installed/aegi17-custody/build.py", "--private-helper", helper)
	build.Dir = filepath.Join(processDirectory, "../../../../..")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the custody companion: %v\n%s", err, output)
	}
	return helper
}

// startCustodyCompanion serves resident's custody for team on socket, bound to
// the resident's exact identity, certificate and service, until the test ends.
func startCustodyCompanion(t *testing.T, ctx context.Context, helper string, resident standinghome.Home, team, socket string, env []string) {
	t.Helper()
	signed, err := standinghome.LoadSignedService(resident, team)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := json.Marshal(map[string]string{
		"home": resident.Root, "team": signed.Team, "stable_id": signed.Identity.StableID, "did": signed.Identity.DID,
		"address": signed.Identity.Address, "certificate_id": signed.Certificate.CertificateID,
		"registry": signed.Registry, "base": signed.Base, "socket": socket,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := canonicalDir(t)
	cmd := exec.CommandContext(ctx, helper)
	cmd.Dir = dir
	cmd.Env = append(callerEnvironment(), append([]string{"HOME=" + dir, "XDG_CONFIG_HOME=" + dir}, env...)...)
	cmd.Stdin = bytes.NewReader(binding)
	log := &lockedBuffer{}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	ready, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	ticks := time.NewTicker(20 * time.Millisecond)
	defer ticks.Stop()
	custody := awid.UnixCustodyClient{SocketPath: socket}
	for {
		ops, err := custody.Ops(ready)
		if err == nil {
			for _, op := range ops {
				if op == "sign_app_request.v1" {
					return
				}
			}
			t.Fatalf("the companion does not offer sign_app_request.v1: %v", ops)
		}
		select {
		case <-ticks.C:
		case <-ready.Done():
			t.Fatalf("custody readiness: %v\n%s", ready.Err(), log.String())
		case <-done:
			t.Fatalf("custody stopped before readiness:\n%s", log.String())
		}
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// workspaceApp answers the fixture app's workspace-read tool and keeps each
// request it was sent.
type workspaceApp struct {
	mu   sync.Mutex
	seen []*http.Request
}

func (a *workspaceApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.seen = append(a.seen, r.Clone(context.Background()))
	a.mu.Unlock()
	_, _ = w.Write([]byte(`{"page":"p1"}`))
}

func (a *workspaceApp) requests() []*http.Request {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*http.Request(nil), a.seen...)
}

// A seat on a grant calls an installed app's team-auth tool through its
// resident's custody, on the real registry and server, with the custody
// companion the pair installs. The cases are aw's
// (cli/go/cmd/aw/custody_app.go:55-188; plugin.go:1404-1465): custody signs
// the tool's request from the grant's snapshot as the resident, with the
// resident's key, team certificate and standing; a tool the grant does not
// hold is refused before any request reaches the app; and a grant whose
// installation is no longer the team's is refused.
func TestAGrantSeatCallsAnAppThroughResidentCustodyOnTheRealStack(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	helper := buildCustodyCompanion(t, ctx)
	w := newOwnerActWorld(t, ctx, 2, false, func(origin string) []byte { return hookedManifest(t, origin, "1.0.0") })
	// Mint verifies the resident's service at the team's server record.
	w.publishServer(t, ctx, w.stack.ServerURL)
	app := &workspaceApp{}
	w.app.handle(app)

	resident, residentKey, _ := registeredMember(t, ctx, w.teamWorld, "resident", "agent")
	grantInstallAdmin(t, w.stack.Database, w.teamID, didOf(residentKey))
	w.run(t, resident, "plugin", "install", w.appOrigin).must(t)

	socket := socketPath(t)
	startCustodyCompanion(t, ctx, helper, resident, w.teamID, socket, w.env)
	seat := seatPath(t)
	minted, err := executeGrantMint(ctx, resident, w.teamID, grantMintRequest{
		Scopes: []string{"mail.read"}, TTL: 5 * time.Minute, Out: seat, CustodySocket: socket,
	}, w.stack.TXTResolver())
	if err != nil {
		t.Fatal(err)
	}
	if len(minted.Apps) != 1 || minted.Apps[0].AppID != "fixture" {
		t.Fatalf("the grant holds apps %+v, not the installed fixture", minted.Apps)
	}
	worker := func(args ...string) hookRun {
		t.Helper()
		out := runAweb(t, ctx, w.client, canonicalDir(t), "http://127.0.0.1:1", w.env,
			append([]string{"--json", "--identity-home", seat, "--team", w.teamID, "fixture"}, args...)...)
		var refused struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(out.stdout, &refused)
		return hookRun{awebRun: out, code: refused.Error.Code}
	}

	// The call: custody signs it as the resident and the seat sends it.
	out := worker("workspace-read", "--page_id", "p1").must(t)
	if strings.TrimSpace(string(out.stdout)) != `{"page":"p1"}` {
		t.Fatalf("the seat printed %s, not the app's answer", out.stdout)
	}
	seen := app.requests()
	if len(seen) != 1 || seen[0].Method != http.MethodGet || seen[0].URL.Path != "/v1/workspaces/p1" {
		t.Fatalf("the app received %d request(s), not the one tool call", len(seen))
	}
	signed, err := standinghome.LoadSignedService(resident, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	header := seen[0].Header
	parts := strings.Fields(header.Get("Authorization"))
	if len(parts) != 3 || parts[0] != "DIDKey" || parts[1] != didOf(residentKey) {
		t.Fatalf("Authorization %q is not the resident's key", header.Get("Authorization"))
	}
	payload, err := base64.RawURLEncoding.DecodeString(header.Get("X-AWEB-Signed-Payload"))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(parts[2], "="))
	if err != nil || !ed25519.Verify(residentKey.Public().(ed25519.PublicKey), payload, signature) {
		t.Fatalf("the request is not signed by the resident's key (%v)", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["team_id"] != w.teamID || claims["method"] != http.MethodGet || claims["path"] != "/v1/workspaces/p1" {
		t.Fatalf("signed payload %s", payload)
	}
	if standing, _ := claims["standing"].([]any); len(standing) != 1 {
		t.Fatalf("the signed payload carries %d standing statements, not the resident's one: %s", len(standing), payload)
	}
	cert, err := awid.DecodeTeamCertificateHeader(header.Get("X-AWID-Team-Certificate"))
	if err != nil || cert.CertificateID != signed.Certificate.CertificateID {
		t.Fatalf("the request carries certificate %v (%v), not the resident's", cert, err)
	}
	if header.Get("X-AWEB-DID-AW") != signed.Identity.StableID {
		t.Fatalf("X-AWEB-DID-AW %q is not the resident's", header.Get("X-AWEB-DID-AW"))
	}

	// A tool the grant does not hold reaches nothing.
	worker("workspace-nope").refused(t, "app_tool_denied")
	if n := len(app.requests()); n != 1 {
		t.Fatalf("a refused tool reached the app (%d requests)", n)
	}

	// Once the team's installation is uninstalled, the grant's installation is
	// no longer the team's.
	w.run(t, w.owner, "plugin", "uninstall", "fixture").must(t)
	worker("workspace-read", "--page_id", "p1").refused(t, "app_installation_inactive")
	if n := len(app.requests()); n != 1 {
		t.Fatalf("a call on an uninstalled app reached it (%d requests)", n)
	}
}
