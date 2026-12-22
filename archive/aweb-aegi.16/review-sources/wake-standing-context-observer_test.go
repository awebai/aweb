package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const privateCustodyHelper = "aweb-resident-custody"

func proofPrivateCustodyHelper(launcher string) (string, error) {
	verified, err := frameworkbundle.Verify(frameworkBinding(), launcher)
	if err != nil {
		return "", err
	}
	path := filepath.Join(verified.Root, privateCustodyHelper)
	file, err := os.Lstat(path)
	if err != nil || !file.Mode().IsRegular() || file.Mode().Perm()&0o100 == 0 {
		return "", errors.New("the verified pair has no executable private custody helper")
	}
	return path, nil
}

// Run this test from the test-only aweb installed by the private pair
// recipe. Its expected bundle digest is stamped into this exact binary.
func TestInstalledPrivateCustodyPair(t *testing.T) {
	if os.Getenv("AWEB_PRIVATE_CUSTODY_PAIR_TEST") != "1" {
		t.Skip("requires the disposable verified private custody pair")
	}
	launcher := os.Getenv("AWEB_PRIVATE_CUSTODY_PROOF_LAUNCHER")
	if !filepath.IsAbs(launcher) {
		t.Fatal("the proof needs the absolute launcher of the unchanged installed pair")
	}
	helper, err := proofPrivateCustodyHelper(launcher)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/usr/bin/aw", "/bin/aw"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("fixture needs no legacy CLI on the child PATH: %s: %v", path, err)
		}
	}
	for _, mutation := range []struct {
		name string
		edit func(string) error
	}{{"missing", os.Remove}, {"replaced", func(path string) error { return os.WriteFile(path, []byte("not a helper\n"), 0o700) }}} {
		t.Run(mutation.name, func(t *testing.T) {
			root, err := os.MkdirTemp(filepath.Dir(filepath.Dir(filepath.Dir(launcher))), "custody-pair-control-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(root) })
			if err := os.CopyFS(root, os.DirFS(filepath.Dir(launcher))); err != nil {
				t.Fatal(err)
			}
			if _, err := proofPrivateCustodyHelper(filepath.Join(root, frameworkbundle.LauncherName)); err != nil {
				t.Fatalf("copy control before mutation: %v", err)
			}
			if err := mutation.edit(filepath.Join(root, privateCustodyHelper)); err != nil {
				t.Fatal(err)
			}
			var refusal *frameworkbundle.Refusal
			if found, err := proofPrivateCustodyHelper(filepath.Join(root, frameworkbundle.LauncherName)); found != "" ||
				!errors.As(err, &refusal) || refusal.Step != frameworkbundle.StepDigest {
				t.Fatalf("bundle mutation reached helper selection: %q %v", found, err)
			}
		})
	}

	t.Setenv("HOME", canonicalDir(t))
	t.Setenv("AWEB_MEMBER_STANDING", "true")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	bin := buildAweb(t, ctx)
	w := newPermanentTestTeam(t)
	resident, residentKey, _ := registeredMember(t, ctx, w, "resident", "agent")
	peer, _, peerWithoutStanding := member(t, ctx, w, "peer")
	if _, err := peerWithoutStanding.Inbox(ctx, awid.InboxParams{Limit: 1}); err == nil || !strings.Contains(err.Error(), "standing_required") {
		t.Fatalf("the installed helper fixture did not enforce member standing: %v", err)
	}
	peerClient, _, err := newTeamClient(ctx, peer, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := standinghome.LoadSignedService(resident, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	socket := socketPath(t)
	binding := map[string]string{
		"home": resident.Root, "team": selected.Team, "stable_id": selected.Identity.StableID,
		"did": selected.Identity.DID, "address": selected.Identity.Address, "certificate_id": selected.Certificate.CertificateID,
		"registry": selected.Registry, "base": selected.Base, "socket": socket,
	}
	if !strings.HasSuffix(selected.Base, "/api") {
		t.Fatalf("expected a mounted fixture base, got %s", selected.Base)
	}
	command := func(binding map[string]string, args ...string) *exec.Cmd {
		t.Helper()
		data, err := json.Marshal(binding)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, helper, args...)
		cmd.Dir = canonicalDir(t)
		cmd.Env = append(callerEnvironment(), "HOME="+cmd.Dir, "PATH=/usr/bin:/bin", "AWEB_URL=http://127.0.0.1:9", "AWID_REGISTRY_URL=http://127.0.0.1:9")
		cmd.Stdin = bytes.NewReader(data)
		return cmd
	}
	for field, wrong := range map[string]string{"stable_id": "did:aw:wrong", "base": strings.TrimSuffix(selected.Base, "/api")} {
		t.Run("wrong "+field, func(t *testing.T) {
			bad := make(map[string]string, len(binding))
			for k, v := range binding {
				bad[k] = v
			}
			bad[field] = wrong
			if out, err := command(bad).CombinedOutput(); err == nil || !strings.Contains(string(out), "does not match the private custody binding") {
				t.Fatalf("wrong owner binding: %v %s", err, out)
			}
			if _, err := os.Lstat(socket); !os.IsNotExist(err) {
				t.Fatalf("a refused binding opened the socket: %v", err)
			}
		})
	}
	if out, err := command(binding, "mail", "inbox").CombinedOutput(); err == nil || !strings.Contains(string(out), "accepts only its owner binding on stdin") {
		t.Fatalf("legacy command dispatch was not refused: %v %s", err, out)
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatalf("cold start socket already exists: %v", err)
	}
	cmd := command(binding)
	var log bytes.Buffer
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("private helper shutdown: %v\n%s", err, log.String())
			}
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("private helper did not stop with its test unit")
		}
	})
	assertPrivatePairCustodyReady(t, ctx, socket, selected)

	mint := func() (string, string) {
		t.Helper()
		home := seatPath(t)
		minted, err := executeGrantMint(ctx, resident, w.teamID, grantMintRequest{Scopes: []string{"mail.read", "mail.send", "events.read"},
			TTL: 5 * time.Minute, Out: home, CustodySocket: socket}, w.stack.TXTResolver())
		if err != nil || minted.CustodySocketPath != socket {
			t.Fatalf("mint after verified ready: %v", err)
		}
		return home, minted.GrantID
	}
	firstHome, firstID := mint()
	secondHome, secondID := mint()
	if firstID == secondID {
		t.Fatal("the two runs share a grant")
	}
	incoming, err := peerClient.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "resident", Subject: "private pair", Body: "scope reply"})
	if err != nil {
		t.Fatal(err)
	}
	workerReply := func(home string) awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:9", []string{"PATH=/usr/bin:/bin"},
			"--identity-home", home, "--team", w.teamID, "mail", "reply", incoming.MessageID, "--body", "scope reply accepted", "--json")
	}
	g := &grantWorld{ctx: ctx, w: w, bin: bin, resident: resident, key: residentKey}
	ended := decodeGrantRevoke(t, g.run(t, resident, "revoke", firstID, "--expect-subject", "resident")).Release
	if ended.Outcome != releaseConfirmed || ended.Target.GrantID != firstID || ended.Subject.StableID != selected.Identity.StableID ||
		g.shown(t, secondID).Status != "active" {
		t.Fatalf("ending the first run did not preserve the second: %+v", ended)
	}
	if refused := workerReply(firstHome); refused.exit != 2 || !strings.Contains(string(refused.stdout), "grant revoked") {
		t.Fatalf("ended worker reply: exit=%d stdout=%s stderr=%s", refused.exit, refused.stdout, refused.stderr)
	}
	reply := decodeSend(t, workerReply(secondHome))
	if got := received(t, ctx, peerClient.Client, reply.MessageID); got.ConversationID != incoming.ConversationID || got.FromAddress != selected.Identity.Address {
		t.Fatalf("closed grant reply did not preserve exact conversation and address: %+v", got)
	}
	if got := shownMessage(t, ctx, bin, peer, w.teamID, reply.MessageID); got.VerificationStatus != "verified" {
		t.Fatalf("reply did not verify as the resident: %+v", got)
	}
	t.Log("the standing-required peer verified the surviving run's reply in the original conversation")
	if _, err := standinghome.Resolve("", &resident.Root); err != nil {
		t.Fatalf("co-built helper changed the standing resident home's format: %v", err)
	}

	t.Run("resident standing revoked", func(t *testing.T) {
		if err := w.registry.RevokeCertificate(ctx, selected.Registry, w.domain, w.team, selected.Certificate.CertificateID, w.teamKey); err != nil {
			t.Fatal(err)
		}
		transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		// Revocation is authoritative at the service once its standing
		// follower applies the issuer feed. Wait for that observation
		// rather than requiring the first probe to race the follower.
		deadline, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		ticks := time.NewTicker(200 * time.Millisecond)
		defer ticks.Stop()
		for {
			request, err := http.NewRequestWithContext(deadline, http.MethodGet, "http://local/status", nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			var status struct {
				Teams []struct {
					ID    string `json:"team_id"`
					Ready bool   `json:"ready"`
				}
				Errors []string
			}
			err = json.NewDecoder(response.Body).Decode(&status)
			response.Body.Close()
			if err != nil || response.StatusCode != http.StatusOK || len(status.Teams) != 1 || status.Teams[0].ID != w.teamID {
				t.Fatalf("revoked resident readiness response: %+v (%v)", status, err)
			}
			if !status.Teams[0].Ready {
				if !slices.Contains(status.Errors, "grant_status_unavailable") {
					t.Fatalf("the revoked resident did not decline its grant-status probe: %+v", status)
				}
				return
			}
			select {
			case <-deadline.Done():
				t.Fatal("the selected helper still claimed readiness after the service could apply the standing revocation")
			case <-ticks.C:
			}
		}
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
