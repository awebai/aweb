//go:build permanent_mail_custody && unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestInstalledDeclaredConversation(t *testing.T) {
	testInstalledDeclaredConversation(t, nil)
}

func testInstalledDeclaredConversation(t *testing.T, afterLaunch func(*testing.T, permanentMailWorld, string, string, func(*testing.T, ...string) awebRun)) {
	pair := os.Getenv("AWEB_DECLARED_TEST_PAIR")
	mirror := os.Getenv("AWEB_DECLARED_TEST_MIRROR")
	if pair == "" || mirror == "" {
		t.Skip("provide the verified disposable pair and local exact package mirror")
	}
	for _, tc := range []struct {
		name     string
		separate bool
	}{{"same-service", false}, {"separate-services", true}} {
		t.Run(tc.name, func(t *testing.T) { installedDeclaredConversation(t, pair, mirror, tc.separate, afterLaunch) })
	}
}

func installedDeclaredConversation(t *testing.T, pair, mirror string, separate bool, afterLaunch func(*testing.T, permanentMailWorld, string, string, func(*testing.T, ...string) awebRun)) {
	var owner *awid.TeamCertificate
	p := newPermanentMailWorld(t, separate, func(t *testing.T, p permanentMailWorld) (standinghome.Home, string) {
		return createMailResidentWithOwner(t, p, &owner)
	})
	selected, err := standinghome.LoadSignedService(p.resident, p.w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := p.ctx
	// The fixture registers the owner by exact stable DID and gets the
	// subject-signed certificate from that owner's independent home.
	if owner == nil || owner.MemberDIDAW != p.ownerID {
		t.Fatal("wrong registered person for the protected owner")
	}

	org := canonicalDir(t)
	soul := "oats.framework/aweb-agent"
	definition := fmt.Sprintf("organization: %s\nteams:\n  admin: {}\n  crew:\n    souls: [%s]\n    permanent-agents:\n      resident: {soul: %s, owner: %s}\n", p.w.domain, soul, soul, p.ownerID)
	write := func(path, data string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(org, "aweb-org.yaml"), definition, 0o600)
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", org, "-c", "user.name=Test", "-c", "user.email=test@example.invalid"}, args...)...)
		data, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("fixture Git %v: %s (%v)", args, data, err)
		}
		return strings.TrimSpace(string(data))
	}
	git("init", "-q")
	git("add", "aweb-org.yaml")
	git("commit", "-qm", "Declare the addressed resident")
	commit := git("rev-parse", "HEAD")
	team := func(id string, rows []any) map[string]any {
		return map[string]any{"team_id": id, "machine_ids": []any{}, "operations": []any{}, "permanent_agents": rows}
	}
	admin := awid.BuildTeamID(p.w.domain, "admin")
	record := map[string]any{
		"v": 1, "domain": p.w.domain, "issuer": p.w.stack.RegistryURL, "definition_commit": commit,
		"every_agent_answers_to_a_person": true, "admin_team_id": admin,
		"teams": []any{team(admin, []any{}), team(p.w.teamID, []any{map[string]any{"did_aw": p.target.StableID, "owner_did_aw": p.ownerID}})},
	}
	signed, err := awid.SignOrganisationRecord(record, p.w.domain, p.w.stack.RegistryURL, p.w.namespaceKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.w.registry.CreateOrganisationRecordAt(ctx, p.w.stack.RegistryURL, p.w.domain, signed, p.w.namespaceKey); err != nil {
		t.Fatal(err)
	}
	verified, err := readOrgRecord(ctx, p.w.stack.TXTResolver(), p.w.domain)
	if err != nil || verified.current["definition_commit"] != commit {
		t.Fatalf("read back the fixture's signed committed definition: %v", err)
	}

	home := canonicalDir(t)
	runtime := canonicalDir(t)
	socket := socketPath(t)
	binding, err := json.Marshal(map[string]string{
		"home": p.resident.Root, "team": selected.Team, "stable_id": selected.Identity.StableID,
		"did": selected.Identity.DID, "address": selected.Identity.Address, "certificate_id": selected.Certificate.CertificateID,
		"registry": selected.Registry, "base": selected.Base, "socket": socket,
	})
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(pair, "aweb")
	helper := filepath.Join(pair, "framework", "aweb-resident-custody")
	workerBin := canonicalDir(t)
	write(filepath.Join(workerBin, "pi"), "#!/bin/sh\nexec /bin/sleep 180\n", 0o700)
	tmuxRoot, err := os.MkdirTemp("/tmp", "aegi14-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd := exec.Command("/opt/homebrew/bin/tmux", "-L", "oats", "kill-server")
		cmd.Env = []string{"TMUX_TMPDIR=" + tmuxRoot, "HOME=" + home, "PATH=/opt/homebrew/bin:/usr/bin:/bin"}
		_ = cmd.Run()
		_ = os.RemoveAll(tmuxRoot)
	})
	env := []string{
		"HOME=" + home, "USERPROFILE=" + home, "TMPDIR=" + runtime, "AWEB_TEST_REAL_HOME=" + runtime,
		"PATH=" + workerBin + ":/opt/homebrew/bin:/usr/bin:/bin", "SHELL=/bin/sh",
		"SSL_CERT_FILE=" + p.w.stack.RegistryCAFile, "GODEBUG=x509sslcertoverrideplatform=1",
		"AWEB_URL=http://127.0.0.1:9", "AWID_REGISTRY_URL=http://127.0.0.1:9",
		"HTTP_PROXY=http://127.0.0.1:9", "HTTPS_PROXY=" + os.Getenv("HTTPS_PROXY"),
		"NO_PROXY=localhost,127.0.0.1", "TMUX_TMPDIR=" + tmuxRoot,
		"AWEB_TEST_CLIENT_ZONE=" + p.w.stack.zoneAddress(), "AW_NO_UPDATE_CHECK=1",
		"GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=url.file://" + mirror + ".insteadOf",
		"GIT_CONFIG_VALUE_0=https://github.com/awebai/aweb.git",
		"GIT_CONFIG_KEY_1=protocol.file.allow", "GIT_CONFIG_VALUE_1=always",
	}
	daemon := exec.CommandContext(ctx, helper)
	daemon.Env, daemon.Dir, daemon.Stdin = env, runtime, bytes.NewReader(binding)
	var diagnostic bytes.Buffer
	daemon.Stderr = &diagnostic
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- daemon.Wait() }()
	t.Cleanup(func() {
		_ = daemon.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("installed custody helper: %v, %s", err, diagnostic.String())
			}
		case <-time.After(5 * time.Second):
			_ = daemon.Process.Kill()
			<-done
			t.Error("installed custody helper did not stop")
		}
	})
	assertPrivatePairCustodyReady(t, ctx, socket, selected)
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get("http://local/status")
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		ID string `json:"service_id"`
	}
	err = json.NewDecoder(response.Body).Decode(&status)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || status.ID == "" {
		t.Fatalf("checked custody service ID: %v", err)
	}

	descriptor, err := json.Marshal(map[string]any{
		"version": 1, "zone": p.w.stack.zoneAddress(), "resident_did_aw": p.target.StableID,
		"team_id": p.w.teamID, "owner_did_aw": p.ownerID, "owner_certificate": owner,
		"standing_home": p.resident.Root, "custody_socket": socket,
		"custody_service_id": status.ID, "custody_service_url": selected.Base,
	})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(runtime, "owner.json")
	write(file, string(descriptor), 0o600)
	fd, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fd.Close() })
	declaration := permanentRunDeclaration{Organization: p.w.domain, TeamID: p.w.teamID, Name: "resident", Soul: soul, OwnerDID: p.ownerID}
	request, err := json.Marshal(declaration)
	if err != nil {
		t.Fatal(err)
	}
	prepare := exec.CommandContext(ctx, bin, "id", "permanent-run", "prepare", "--request-json", "-", "--json")
	prepare.Dir, prepare.Env = org, env
	prepare.ExtraFiles = []*os.File{fd}
	prepare.Stdin = bytes.NewReader(request)
	if out, err := prepare.CombinedOutput(); err != nil {
		t.Fatalf("physical native prepare: %v %s", err, out)
	}
	t.Log("physical native prepare verified the resident, owner, declaration and installed helper")
	call := fixtureDeclaredPairCall(ctx, bin, org, env, fd)
	checkDeclaredPermanentConversation(t, p, org, soul, "crew", "resident", func(t *testing.T, home, seat string) {
		if afterLaunch != nil {
			afterLaunch(t, p, home, seat, call)
		}
	}, func(t *testing.T, args ...string) awebRun {
		if args[0] == "spawn" {
			args = append(args, "--harness", "pi")
		}
		result := call(t, args...)
		if args[0] == "spawn" && result.exit != 0 {
			err := filepath.WalkDir(org, func(path string, entry os.DirEntry, err error) error {
				if err == nil && (entry.Name() == "instance.json" || entry.Name() == ".aweb-permanent-grant") {
					return fmt.Errorf("failed spawn left a run record or worker seat at %s", path)
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			client, _, clientErr := signedTeamClient(ctx, p.resident, p.w.teamID, nil)
			if clientErr != nil {
				t.Fatal(clientErr)
			}
			grants, grantErr := client.ListIdentityGrants(ctx)
			if grantErr != nil || len(grants.Grants) != 0 {
				t.Fatalf("failed spawn created a grant or its readback failed: %v", grantErr)
			}
			const body = "Delivery to the resident after refused launch"
			sent := p.sendMail(t, body)
			var inbox awid.InboxResponse
			requireMailCLIAnswer(t, "standing resident receives after refused launch",
				p.runMailCLI(t, p.resident.Root, p.w.teamID, "mail", "inbox", "--show-all"), &inbox)
			p.checkIncoming(t, inbox, sent, body)
			route := ""
			if separate {
				route = "server"
			}
			p.checkDeliveryRoute(t, route)
			t.Logf("refused spawn created neither an instance nor a grant; exact verified recipient mail delivered (federation ingress %q)", route)
		}
		return result
	})
}
