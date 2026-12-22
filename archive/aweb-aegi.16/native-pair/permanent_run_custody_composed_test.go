//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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

func checkPermanentExternalFixture(t *testing.T, w *teamWorld, selection permanentResidentSelection, binding permanentRunBinding, run permanentRunMint) {
	t.Helper()
	binaries := filepath.Join(processDirectory, "../../../../../.aegi16-fixtures")
	native := filepath.Join(binaries, "aweb")
	helper := filepath.Join(binaries, "aweb-resident-custody")
	signed, err := standinghome.LoadSignedService(selection.Home, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	socket := socketPath(t)
	authority := map[string]string{
		"home": selection.Home.Root, "team": signed.Team, "stable_id": signed.Identity.StableID,
		"did": signed.Identity.DID, "address": signed.Identity.Address, "certificate_id": signed.Certificate.CertificateID,
		"registry": signed.Registry, "base": signed.Base, "socket": socket,
	}
	startup, err := json.Marshal(authority)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	custodian := exec.CommandContext(ctx, helper)
	custodian.Stdin = bytes.NewReader(startup)
	custodian.Env = os.Environ()
	var custodyLog bytes.Buffer
	custodian.Stderr = &custodyLog
	if err := custodian.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = custodian.Process.Signal(os.Interrupt)
		if err := custodian.Wait(); err != nil {
			t.Errorf("custody helper: %v (%s)", err, custodyLog.String())
		}
	}()
	status := awid.UnixCustodyClient{SocketPath: socket}
	var audience string
	ready, stopReady := context.WithTimeout(ctx, 10*time.Second)
	defer stopReady()
	for audience == "" {
		audience, err = status.ServiceAudience(ready)
		if ready.Err() != nil {
			t.Fatalf("wait for .17 helper: %v", err)
		}
		if err != nil {
			time.Sleep(20 * time.Millisecond)
		}
	}
	startupFD := map[string]any{
		"version": 1, "zone": w.stack.zoneAddress(),
		"resident_did_aw": signed.Identity.StableID, "team_id": signed.Team, "owner_did_aw": selection.OwnerDID,
		"standing_home": selection.Home.Root, "owner_certificate": selection.OwnerCertificate,
		"custody_socket": socket, "custody_service_id": strings.TrimPrefix(audience, "local-resident-custody:"),
		"custody_service_url": signed.Base,
	}
	openSelection := func() *os.File {
		t.Helper()
		file, err := os.CreateTemp(canonicalDir(t), "selection-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		if err := json.NewEncoder(file).Encode(startupFD); err != nil {
			t.Fatal(err)
		}
		// Leave the original descriptor at EOF. Each native invocation must read from zero.
		return file
	}
	call := func(file *os.File, op string, request, answer any) ([]byte, error) {
		t.Helper()
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		child := exec.CommandContext(ctx, native, "id", "permanent-run", op, "--request-json", "-", "--json")
		child.Stdin, child.Env = bytes.NewReader(raw), os.Environ()
		if file != nil {
			child.ExtraFiles = []*os.File{file}
		}
		output, err := child.CombinedOutput()
		if err == nil {
			err = json.Unmarshal(output, answer)
		}
		return output, err
	}
	var prepared struct {
		Binding permanentRunBinding `json:"binding"`
	}
	if output, err := call(nil, "prepare", binding.permanentRunDeclaration, &prepared); err == nil {
		t.Fatalf("a caller without the protected descriptor prepared a run: %s", output)
	}
	ownerFile := openSelection()
	if output, err := call(ownerFile, "prepare", binding.permanentRunDeclaration, &prepared); err != nil || prepared.Binding != binding {
		t.Fatalf("physical native prepare did not verify the .13 selection: %v (%s)", err, output)
	}
	run.GrantHome = run.grantHome()
	rightEndpoint := startupFD["custody_service_id"]
	startupFD["custody_service_id"] = "different-startup"
	var first, retry permanentRunResult
	if output, err := call(openSelection(), "mint", run, &first); err == nil || !bytes.Contains(output, []byte("permanent_custody_mismatch")) {
		t.Fatalf("crossed endpoint did not refuse before mint: %v (%s)", err, output)
	}
	startupFD["custody_service_id"] = rightEndpoint
	if _, err := os.Stat(run.GrantHome); !os.IsNotExist(err) {
		t.Fatalf("crossed endpoint wrote the worker seat: %v", err)
	}
	if output, err := call(ownerFile, "mint", run, &first); err != nil || first.Status != "ready" {
		t.Fatalf("actual never-grant probe did not reach ready: %v (%s)", err, output)
	}
	if output, err := call(ownerFile, "mint", run, &retry); err != nil || retry.GrantID != first.GrantID || retry.RunID != first.RunID || retry.GrantHome != first.GrantHome {
		t.Fatalf("native reopen changed grant, run or home: %v (%s)", err, output)
	}
	seat, err := awconfig.LoadGrantHome(first.GrantHome)
	if err != nil || seat.ExpiresAt != "never" || seat.Custody.SocketPath != socket || seat.GrantID != first.GrantID {
		t.Fatalf("the published seat did not retain the exact never grant and endpoint: %v", err)
	}
	worker := func(args ...string) awebRun {
		t.Helper()
		argv := append([]string{"--identity-home", first.GrantHome, "--team", w.teamID, "--json"}, args...)
		return runAweb(t, ctx, native, canonicalDir(t), "http://127.0.0.1:9", nil, argv...)
	}
	var inbox awid.InboxResponse
	requireMailCLIAnswer(t, "never-grant inbox", worker("mail", "inbox", "--show-all"), &inbox)
	for _, item := range inbox.Messages {
		if item.Subject == "Permanent run custody check" {
			t.Fatal("the readiness signature probe was delivered as mail")
		}
	}
	peerHome, _, peer := member(t, ctx, w, "custody-proof-peer")
	eventCtx, stopEvents := context.WithTimeout(ctx, 10*time.Second)
	stream := exec.CommandContext(eventCtx, native, "--identity-home", first.GrantHome, "--team", w.teamID, "events", "stream", "--json")
	stream.Env = append(callerEnvironment(), "HOME="+canonicalDir(t))
	stdout, err := stream.StdoutPipe()
	if err != nil {
		stopEvents()
		t.Fatal(err)
	}
	if err := stream.Start(); err != nil {
		stopEvents()
		t.Fatal(err)
	}
	defer func() { stopEvents(); _ = stream.Wait() }()
	scanner := bufio.NewScanner(stdout)
	var event awid.AgentEvent
	if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &event) != nil || event.Type != awid.AgentEventConnected {
		t.Fatalf("the same .16 grant did not open the native event stream: %s", scanner.Text())
	}
	sent, err := peer.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: binding.Name, Subject: "Exact permanent run", Body: "Read and reply over custody"})
	if err != nil {
		t.Fatal(err)
	}
	for {
		if !scanner.Scan() {
			t.Fatal("the event stream missed the incoming permanent mail")
		}
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if event.Type == awid.AgentEventActionableMail && event.MessageID == sent.MessageID {
			break
		}
	}
	stopEvents()
	reply := decodeSend(t, worker("mail", "reply", sent.MessageID, "--body", "Signed reply from the exact permanent run"))
	if got := received(t, ctx, peer, reply.MessageID); got.FromStableID != binding.ResidentDID || got.FromAddress != binding.Address ||
		got.ConversationID != sent.ConversationID {
		t.Fatalf("the peer did not verify the exact resident reply: %+v", got)
	}
	if shown := shownMessage(t, ctx, native, peerHome, w.teamID, reply.MessageID); shown.VerificationStatus != string(awid.Verified) {
		t.Fatalf("the real recipient CLI did not verify the resident reply: %+v", shown)
	}
	var closed permanentRunResult
	if out, err := call(ownerFile, "release", permanentRunRelease{permanentRunRequest: run.permanentRunRequest, GrantID: first.GrantID}, &closed); err != nil || closed.Status != "revoked" || closed.GrantID != first.GrantID {
		t.Fatalf("native endpoint run release failed: %v (%s)", err, out)
	}
	if got := worker("mail", "inbox", "--show-all"); got.exit != 2 || !bytes.Contains(got.stdout, []byte("grant revoked")) {
		t.Fatalf("released worker still had inbox access: %d (%s)", got.exit, got.stdout)
	}
	t.Log("real FD-owned native prepare/mint/replay/release, .17 never-TTL structured signing, .1 inbox/event/signed reply and revoked-grant denial passed")
}
