package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

type standingReceipt struct {
	Service string `json:"service"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Status  int    `json:"status"`
	Count   int    `json:"standing_count"`
	Digest  string `json:"standing_sha256"`
	IDChain string `json:"id_chain_sha256"`
}

func readStandingReceipts(t *testing.T, path string) []standingReceipt {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var out []standingReceipt
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		var receipt standingReceipt
		if err := json.Unmarshal(lines.Bytes(), &receipt); err != nil {
			t.Fatal(err)
		}
		out = append(out, receipt)
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// Real registered credentials and live connect, with the server-wide standing
// switch enabled. Each invocation is a fresh process: reusing one in-memory
// client would miss the per-command registry load of the actual CLI.
func TestStandingBinaryFetchesAndReusesStatement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cache, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOMODCACHE", strings.TrimSpace(string(cache)))
	t.Setenv("HOME", canonicalDir(t))
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	// The focused DNS lane fixes the domain, so its resolver can serve the
	// fixture's zone file under that name (AW_COMMAND_DNS_ZONE_DIR).
	domain := os.Getenv("AW_TEST_STANDING_BINARY_DOMAIN")
	if domain == "" {
		domain = freshDomain(t)
	}
	world := newTeamWorldIn(t, ctx, domain, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_STANDING=true", "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	if os.Getenv("AW_TEST_STANDING_BINARY_DOMAIN") != "" {
		awaitSystemResolver(t, ctx, domain, didOf(world.namespaceKey))
	}
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	connectMember(t, ctx, world.stack.ServerURL, key, cert)
	home := boundMemberWithoutStanding(t, world, "seat", key, cert, world.stack.ServerURL)
	binary := buildAweb(t, ctx)
	for i := 0; i < 2; i++ {
		run := runAweb(t, ctx, binary, canonicalDir(t), world.stack.ServerURL, []string{"SSL_CERT_FILE=" + world.stack.RegistryCAFile},
			"--identity-home", home.Root, "workspace", "status", "--json")
		if run.exit != 0 {
			t.Fatalf("standing-enforced workspace status #%d: exit %d\nstdout: %s\nstderr: %s", i+1, run.exit, run.stdout, run.stderr)
		}
	}
	var fetches, accepted int
	var digest string
	for _, r := range readStandingReceipts(t, receipts) {
		if r.Service == "registry" && r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/certificates/"+cert.CertificateID) {
			fetches++
		}
		if r.Service == "server" && r.Method == http.MethodGet && r.Status == http.StatusOK && r.Count == 1 {
			accepted++
			if r.Digest == "" {
				t.Fatal("request carried no statement digest")
			}
			if digest != "" && digest != r.Digest {
				t.Fatal("second process did not reuse the original statement")
			}
			digest = r.Digest
		}
	}
	if fetches != 1 || accepted != 2 {
		t.Fatalf("holder fetches=%d accepted ordinary requests=%d; want one fetch and two requests", fetches, accepted)
	}
	// The channel's own client carries it too: the service takes its stream.
	streamCtx, stop := context.WithTimeout(ctx, time.Minute)
	defer stop()
	channel := exec.CommandContext(streamCtx, binary, "channel", "stdio", "--identity-home", home.Root)
	channel.Env = append(os.Environ(), "SSL_CERT_FILE="+world.stack.RegistryCAFile)
	channel.Cancel = func() error { return channel.Process.Signal(os.Interrupt) }
	channel.WaitDelay = 5 * time.Second
	channel.Stderr = os.Stderr
	if _, err := channel.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	stdout, err := channel.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := channel.Start(); err != nil {
		t.Fatal(err)
	}
	first := bufio.NewScanner(stdout)
	first.Scan()
	state := first.Text()
	stop()
	_ = channel.Wait()
	if !strings.Contains(state, `"state":"connected"`) {
		t.Fatalf("the channel's first line is not its accepted stream: %q", state)
	}
}

// A real neighbor: possession of a registered credential and a live-connected
// row alone cannot pass the enforced ordinary request boundary.
func TestStandingServiceRefusesMissingStatement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	world := newTeamWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_STANDING=true")
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	connectMember(t, ctx, world.stack.ServerURL, key, cert)
	client, err := awid.NewWithCertificate(world.stack.ServerURL, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.DoRaw(ctx, http.MethodGet, "/v1/workspaces/team", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var refusal struct {
		Detail struct {
			Code string `json:"code"`
		} `json:"detail"`
	}
	if err := json.NewDecoder(response.Body).Decode(&refusal); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusUnauthorized || refusal.Detail.Code != "standing_required" {
		t.Fatalf("missing statement: status=%d code=%q", response.StatusCode, refusal.Detail.Code)
	}
}

// The same production source and server are exercised locally with the test
// registry's explicit TLS trust. The built-binary case above also qualifies
// process startup and the operating system's CA selection.
func TestStandingTeamClientReusesVerifiedRegistryEvidence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	world := newTeamWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_STANDING=true", "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	connectMember(t, ctx, world.stack.ServerURL, key, cert)
	home := boundMemberWithoutStanding(t, world, "seat", key, cert, world.stack.ServerURL)
	for i := 0; i < 2; i++ {
		client, selected, err := signedTeamClient(ctx, home, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		client.SetMemberStandingSource(&teamStandingSource{home: home, signed: selected, cached: selected.Membership.Standing, registry: world.registry})
		if err := client.Do(ctx, http.MethodGet, "/v1/workspaces/team", nil, nil); err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
		if i == 1 {
			stream, err := client.EventStream(ctx, time.Now().Add(5*time.Second))
			if err != nil {
				t.Fatalf("enforced SSE open: %v", err)
			}
			event, err := stream.Next(ctx)
			_ = stream.Close()
			if err != nil || event.Type != awid.AgentEventConnected {
				t.Fatalf("enforced SSE preamble: %+v %v", event, err)
			}
		}
	}
	var fetches, accepted int
	for _, receipt := range readStandingReceipts(t, receipts) {
		if receipt.Service == "registry" && receipt.Method == http.MethodGet && strings.HasSuffix(receipt.Path, "/certificates/"+cert.CertificateID) {
			fetches++
		}
		if receipt.Service == "server" && receipt.Status == http.StatusOK && receipt.Count == 1 {
			accepted++
		}
	}
	if fetches != 1 || accepted != 3 {
		t.Fatalf("fetches=%d admitted=%d, want 1/3 including SSE", fetches, accepted)
	}

	selected, err := standinghome.LoadSignedService(home, world.teamID)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("another registry key is not reusable evidence", func(t *testing.T) {
		poisoned := *selected.Membership.Standing
		poisoned.RegistryKey = didOf(newKey(t))
		source := &teamStandingSource{home: home, signed: selected, cached: &poisoned, registry: world.registry}
		statements, err := source.Statements(ctx)
		if err != nil || len(statements) != 1 {
			t.Fatalf("renew rejected cache: %v", err)
		}
		fingerprint, err := awid.TeamCertificateFingerprint(cert)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := awid.VerifyMemberStanding(statements[0], world.stack.RegistryURL, source.cached.RegistryKey, fingerprint, cert.MemberDIDKey, time.Now()); err != nil {
			t.Fatal(err)
		}
		if source.cached.RegistryKey == poisoned.RegistryKey {
			t.Fatal("reused another issuer key")
		}
	})
	t.Run("publication rechecks the exact certificate", func(t *testing.T) {
		replacement, err := awid.SignTeamCertificate(world.teamKey, awid.TeamCertificateFields{Team: world.teamID, MemberDIDKey: didOf(key), Alias: "seat", IdentityScope: awid.IdentityModeLocal})
		if err != nil {
			t.Fatal(err)
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
		if err != nil {
			t.Fatal(err)
		}
		path, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: home.Root}, state.Membership(world.teamID).CertPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := awid.SaveTeamCertificate(path, replacement); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := awid.SaveTeamCertificate(path, cert); err != nil {
				t.Error(err)
			}
		}()
		if err := standinghome.StoreMemberStanding(home, selected, selected.Membership.Standing); err == nil {
			t.Fatal("published old evidence over a replaced credential")
		}
	})
	t.Run("an unusable statement is a visible stream refusal", func(t *testing.T) {
		if err := world.registry.RevokeCertificate(ctx, world.stack.RegistryURL, world.domain, world.team, cert.CertificateID, world.teamKey); err != nil {
			t.Fatal(err)
		}
		client, selected, err := signedTeamClient(ctx, home, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		client.SetMemberStandingSource(&teamStandingSource{home: home, signed: selected, registry: world.registry})
		stream, err := client.EventStream(ctx, time.Now().Add(time.Second))
		if stream != nil {
			_ = stream.Close()
		}
		if err == nil || !isFatalStreamOpenError(err) {
			t.Fatalf("unusable standing would be hidden by the stream reconnect loop: %v", err)
		}
	})
}

// The key writer uses live authority. An unseeded home proves the act does
// not acquire an ordinary prerequisite or carry a team statement.
func TestStandingLiveKeyPublicationCarriesNoStanding(t *testing.T) {
	for _, mount := range []string{"", "/api"} {
		name := "origin"
		if mount != "" {
			name = "mounted"
		}
		t.Run(name, func(t *testing.T) { checkLiveKeyPublication(t, mount) })
	}
}

func checkLiveKeyPublication(t *testing.T, mount string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cache, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOMODCACHE", strings.TrimSpace(string(cache)))
	t.Setenv("HOME", canonicalDir(t))
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	world := newTeamWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_STANDING=true", "AW_COMMAND_HTTP_RECEIPTS="+receipts, "AW_COMMAND_SERVER_MOUNT="+mount)
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	connectMember(t, ctx, world.stack.ServerURL, key, cert)
	home := boundMemberWithoutStanding(t, world, "seat", key, cert, world.stack.ServerURL)
	binary := buildAweb(t, ctx)
	run := runAweb(t, ctx, binary, canonicalDir(t), world.stack.ServerURL, []string{
		"SSL_CERT_FILE=" + world.stack.RegistryCAFile,
		"GODEBUG=x509sslcertoverrideplatform=1",
	}, "--identity-home", home.Root, "id", "encryption-key", "setup", "--json")
	if run.exit != 0 {
		t.Fatalf("key publication failed: %d %s %s", run.exit, run.stdout, run.stderr)
	}
	var publications, holderFetches int
	for _, r := range readStandingReceipts(t, receipts) {
		if r.Service == "registry" && r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/certificates/"+cert.CertificateID) {
			holderFetches++
		}
		if r.Service == "server" && r.Method == http.MethodPut && strings.HasSuffix(r.Path, "/agents/me/encryption-key") {
			publications++
			if r.Count != 0 {
				t.Errorf("live key publication carried %d standing statements (HTTP %d)", r.Count, r.Status)
			}
			if r.Status != http.StatusOK {
				t.Errorf("live key publication returned HTTP %d", r.Status)
			}
		}
	}
	if publications != 1 {
		t.Fatalf("expected one real key publication, got %d", publications)
	}
	if holderFetches != 0 {
		t.Errorf("live authority act acquired standing %d times", holderFetches)
	}
}

// Raw and typed callers share the operation boundary. The real service may
// refuse an incomplete owner act; those requests still must not acquire an
// ordinary proof. The final read is the same client's valid ordinary neighbor.
func TestStandingSharedClientSeparatesLiveOperationsFromReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	world := newTeamWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_HTTP_RECEIPTS="+receipts, "AW_COMMAND_SERVER_MOUNT=/api")
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	connectMember(t, ctx, world.stack.ServerURL, key, cert)
	home := boundMemberWithoutStanding(t, world, "seat", key, cert, world.stack.ServerURL)
	client, _, err := signedTeamClient(ctx, home, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/v1/connect", map[string]string{"hostname": "test-host", "workspace_path": home.Root}},
		{http.MethodPatch, "/v1/agents/me/inbound-mode", map[string]string{"inbound_mode": "open"}},
		{http.MethodPost, "/v1/identity-grants", map[string]any{}},
		{http.MethodPost, "/v1/apps/install", map[string]any{}},
		{http.MethodPost, "/v1/apps/requests/00000000-0000-4000-8000-000000000001/approve", map[string]any{}},
		{http.MethodPost, "/v1/apps/requests/00000000-0000-4000-8000-000000000001/decline", map[string]any{}},
		{http.MethodPost, "/v1/apps/sample/reverify", map[string]any{}},
		{http.MethodPost, "/v1/apps/sample/uninstall", map[string]any{}},
		{http.MethodPost, "/v1/apps/hook-bindings/00000000-0000-4000-8000-000000000001/activate", map[string]any{}},
		{http.MethodPost, "/v1/apps/hook-bindings/00000000-0000-4000-8000-000000000001/revoke", map[string]any{}},
	} {
		t.Run(test.method+test.path, func(t *testing.T) {
			response, err := client.DoRaw(ctx, test.method, test.path, "application/json", test.body)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			if response.StatusCode >= 500 {
				t.Fatalf("real live route returned %d", response.StatusCode)
			}
		})
	}
	for _, r := range readStandingReceipts(t, receipts) {
		if r.Service == "registry" && r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/certificates/"+cert.CertificateID) {
			t.Errorf("live requests fetched ordinary standing")
		}
		if r.Service == "server" && r.Count != 0 {
			t.Errorf("live %s %s carried %d statements", r.Method, r.Path, r.Count)
		}
	}
	response, err := client.DoRaw(ctx, http.MethodGet, "/v1/agents/me/inbound-mode", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("ordinary neighbor returned %d", response.StatusCode)
	}
	var ordinary, fetches int
	for _, r := range readStandingReceipts(t, receipts) {
		if r.Service == "registry" && r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/certificates/"+cert.CertificateID) {
			fetches++
		}
		if r.Service == "server" && r.Method == http.MethodGet && strings.HasSuffix(r.Path, "/v1/agents/me/inbound-mode") && r.Count == 1 {
			ordinary++
		}
	}
	if ordinary != 1 || fetches != 1 {
		t.Fatalf("ordinary read receipts=%d fetches=%d, want 1/1", ordinary, fetches)
	}
}

// awaitSystemResolver waits until the process's own resolver, as a built
// binary's, answers domain's _awid record with this stack's controller: a
// zone from an earlier stack, under the same name, names another.
func awaitSystemResolver(t *testing.T, ctx context.Context, domain, controller string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		records, err := net.DefaultResolver.LookupTXT(ctx, "_awid."+domain)
		if err == nil && strings.Contains(strings.Join(records, ""), "controller="+controller+";") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the system resolver does not serve this stack's _awid.%s: records %q, err %v", domain, records, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Another process reading or writing the home holds its lock while this one
// acquires standing: publishing the statement for other processes is skipped,
// and the statement, verified for this process's exact credential, is used
// all the same. Two receivers starting on one home failed here with "member
// standing: lock is held by another process" (aweb-adyx.25.5).
func TestStandingIsUsedWhenAnotherProcessHoldsTheHome(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	world := newTeamWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_STANDING=true")
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	connectMember(t, ctx, world.stack.ServerURL, key, cert)
	home := boundMemberWithoutStanding(t, world, "seat", key, cert, world.stack.ServerURL)
	selected, err := standinghome.LoadSignedService(home, world.teamID)
	if err != nil {
		t.Fatal(err)
	}

	reader, err := awconfig.TryLockShared(filepath.Join(home.Root, standinghome.MarkerFile))
	if err != nil {
		t.Fatal(err)
	}
	source := &teamStandingSource{home: home, signed: selected, registry: world.registry}
	statements, err := source.Statements(ctx)
	_ = reader.Close()
	if err != nil || len(statements) != 1 {
		t.Fatalf("standing while another process holds the home: %v", err)
	}
	if source.cached == nil {
		t.Fatal("the acquired statement was not kept for this process")
	}
	again, err := standinghome.LoadSignedService(home, world.teamID)
	if err != nil {
		t.Fatal(err)
	}
	if again.Membership.Standing != nil {
		t.Fatal("published under another process's lock")
	}
}
