package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

type standingReceipt struct {
	Service string `json:"service"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Status  int    `json:"status"`
	Count   int    `json:"standing_count"`
	Digest  string `json:"standing_sha256"`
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
	world := newTeamWorld(t, ctx, "AWEB_MEMBER_STANDING=true", "AW_COMMAND_STANDING=true", "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	key := newKey(t)
	cert := world.admit(t, ctx, "seat", key)
	connectMember(t, ctx, world.stack.ServerURL, key, cert)
	home := boundMember(t, world, "seat", key, cert, world.stack.ServerURL)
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
	home := boundMember(t, world, "seat", key, cert, world.stack.ServerURL)
	for i := 0; i < 2; i++ {
		client, selected, err := signedTeamClient(ctx, home, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		client.SetMemberStandingSource(&teamStandingSource{home: home, signed: selected, cached: selected.Membership.Standing, registry: world.registry})
		if err := client.Do(ctx, http.MethodGet, "/v1/workspaces/team", nil, nil); err != nil {
			t.Fatalf("request %d: %v", i+1, err)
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
	if fetches != 1 || accepted != 2 {
		t.Fatalf("fetches=%d admitted=%d, want 1/2", fetches, accepted)
	}
}
