//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

type permanentSetupHandoff struct {
	pair, mirror, soul string
	senderDomain       string
	senderController   ed25519.PrivateKey
	separate           bool
}

func TestOwnDomainAppliedDeclarationAcrossInstalledRuns(t *testing.T) {
	pair, mirror := os.Getenv("AWEB_DECLARED_TEST_PAIR"), os.Getenv("AWEB_DECLARED_TEST_MIRROR")
	if pair == "" || mirror == "" {
		t.Skip("requires the exact disposable installed pair and catalog mirror")
	}
	for _, tc := range []struct {
		name     string
		separate bool
	}{{"same-service", false}, {"separate-services", true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("APP_ENV", "development")
			t.Setenv("AWEB_FEDERATION_TEST", "1")
			t.Setenv("AWEB_STANDING_WAKE_STATE_DIR", filepath.Join(canonicalDir(t), "unused-wake"))
			handoff := permanentSetupHandoff{pair: pair, mirror: mirror, soul: "oats.framework/aweb-agent",
				senderDomain: freshDomain(t), senderController: newKey(t), separate: tc.separate}
			testOwnDomainPermanentAgentSetupLauncher(t, true, true, &handoff)
		})
	}
}

func (h *permanentSetupHandoff) fixtureEnvironment() []string {
	env := []string{"AW_COMMAND_PEER_DOMAIN=" + h.senderDomain, "AW_COMMAND_PEER_CONTROLLER=" + didOf(h.senderController)}
	if h.separate {
		env = append(env, "AW_COMMAND_PEER_SERVICE=true")
	}
	return env
}

func (h *permanentSetupHandoff) consume(t *testing.T, target foundedOrg, resident standinghome.Home,
	owner *awid.TeamCertificate, enrolledIssuer, receipts, revision string) {
	t.Helper()
	ctx, resolver := t.Context(), target.stack.TXTResolver()
	registry := target.client(t)
	teamID := awid.BuildTeamID(target.domain, "crew")
	selected, err := standinghome.LoadSignedService(resident, teamID)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := readOrgRecord(ctx, resolver, target.domain)
	if err != nil || applied.current["definition_commit"] != revision {
		t.Fatalf("verified .18 readback: %v", err)
	}
	team, err := orgcreate.OpenFounderTeamAuthority(target.home, teamID)
	if err != nil {
		t.Fatal(err)
	}
	teamKey := append(ed25519.PrivateKey(nil), team.Key...)
	team.Close()
	defer clear(teamKey)
	recipientStack := target.stack
	recipientStack.RegistryURL = target.pin
	w := &teamWorld{stack: recipientStack, registry: registry, domain: target.domain,
		team: "crew", teamID: teamID, teamKey: teamKey}

	sender := &teamWorld{stack: recipientStack, registry: registry, domain: h.senderDomain,
		namespaceKey: h.senderController, team: "crew", teamID: awid.BuildTeamID(h.senderDomain, "crew"), teamKey: newKey(t)}
	if h.separate {
		sender.stack.ServerURL = target.stack.PeerServerURL
		if sender.stack.ServerURL == "" || sender.stack.ServerURL == w.stack.ServerURL {
			t.Fatal("expected two service origins")
		}
	}
	if err := sender.registry.TrustRegistryOrigin(sender.stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.registry.RegisterNamespaceAt(ctx, sender.stack.RegistryURL, sender.domain, didOf(sender.namespaceKey), sender.namespaceKey); err != nil {
		t.Fatal(err)
	}
	if _, err := standingregistry.CreateTeam(ctx, resolver, sender.stack.RegistryURL, sender.domain, sender.team, "Sender", didOf(sender.teamKey), sender.namespaceKey); err != nil {
		t.Fatal(err)
	}
	registerTeamService(t, sender.stack.ServerURL, sender.teamID, sender.teamKey)
	sender.publishServer(t, ctx, sender.stack.ServerURL)
	origin := strings.TrimSuffix(sender.stack.ServerURL, "/api")
	if _, err := sender.registry.UpdateNamespaceDeliveryOriginAt(ctx, sender.stack.RegistryURL, sender.domain, sender.namespaceKey, origin); err != nil {
		t.Fatal(err)
	}
	authorizedSender, _, _ := registeredMember(t, ctx, sender, "sender", "agent")
	cli, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p := permanentMailWorld{ctx: ctx, w: w, resident: resident, senderTeam: sender, sender: authorizedSender,
		target: readPermanentMailIdentity(t, resident), ownerID: owner.MemberDIDAW,
		enrolledIssuer: enrolledIssuer, cli: cli, cwd: canonicalDir(t), receipts: receipts}
	org, soul, pair, mirror := target.directory, h.soul, h.pair, h.mirror
	write := func(path, text string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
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
	custodyCtx, stopCustody := context.WithCancel(context.WithoutCancel(ctx))
	t.Cleanup(stopCustody)
	daemon := exec.CommandContext(custodyCtx, helper)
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
	declaration := map[string]string{"organization": p.w.domain, "team_id": p.w.teamID, "name": "keeper", "soul": soul, "owner_did_aw": p.ownerID}
	request, err := json.Marshal(declaration)
	if err != nil {
		t.Fatal(err)
	}
	prepare := exec.CommandContext(ctx, bin, "id", "permanent-run", "prepare", "--request-json", "-", "--json")
	prepare.Dir, prepare.Env = org, env
	prepare.ExtraFiles = []*os.File{fd}
	prepare.Stdin = bytes.NewReader(request)
	out, err := prepare.CombinedOutput()
	if err != nil {
		t.Fatalf("physical native prepare: %v %s", err, out)
	}
	var proof struct {
		Binding struct {
			Definition string `json:"definition_commit"`
			Team       string `json:"team_id"`
			DID        string `json:"did_aw"`
			Owner      string `json:"owner_did_aw"`
			Address    string `json:"address"`
			Registry   string `json:"registry_url"`
			Service    string `json:"service_url"`
		}
	}
	if err := json.Unmarshal(out, &proof); err != nil || proof.Binding.Definition != revision ||
		proof.Binding.Team != p.w.teamID || proof.Binding.DID != p.target.StableID || proof.Binding.Owner != owner.MemberDIDAW ||
		proof.Binding.Address != p.target.Address || proof.Binding.Registry != selected.Registry || proof.Binding.Service != selected.Base {
		t.Fatalf("physical prepare did not verify the actual .18 declaration: %v", err)
	}
	t.Log("physical native prepare verified the resident, owner, declaration and installed helper")
	call := fixtureDeclaredPairCall(ctx, bin, org, env, fd)
	cleanup := func(t *testing.T, args ...string) awebRun {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		return fixtureDeclaredPairCall(cleanupCtx, bin, org, env, fd)(t, args...)
	}
	checkDeclaredPermanentConversation(t, p, org, soul, "crew", "keeper", cleanup, func(t *testing.T, args ...string) awebRun {
		if args[0] == "spawn" {
			args = append(args, "--harness", "pi")
		}
		return call(t, args...)
	})
}

func assertPrivatePairCustodyReady(t *testing.T, ctx context.Context, socket string, expected standinghome.SignedService) {
	t.Helper()
	ready, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	ticks := time.NewTicker(20 * time.Millisecond)
	defer ticks.Stop()
	var response *http.Response
	for {
		req, err := http.NewRequestWithContext(ready, http.MethodGet, "http://local/status", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err = client.Do(req)
		if err == nil {
			break
		}
		select {
		case <-ready.Done():
			t.Fatalf("verified helper readiness: %v", err)
		case <-ticks.C:
		}
	}
	defer response.Body.Close()
	var status struct {
		ServiceID string `json:"service_id"`
		Resident  struct {
			DID    string `json:"did_key"`
			Stable string `json:"did_aw"`
		} `json:"resident"`
		Teams []struct {
			ID    string `json:"team_id"`
			Ready bool   `json:"ready"`
		} `json:"teams"`
	}
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil || response.StatusCode != http.StatusOK || status.ServiceID == "" ||
		status.Resident.DID != expected.Identity.DID || status.Resident.Stable != expected.Identity.StableID || len(status.Teams) != 1 ||
		status.Teams[0].ID != expected.Team || !status.Teams[0].Ready {
		t.Fatalf("the installed helper did not prove exact resident/team readiness: HTTP %d, %v, %+v", response.StatusCode, err, status)
	}
	t.Logf("verified pair's private helper is ready for the exact resident and team at %s", expected.Base)
}
