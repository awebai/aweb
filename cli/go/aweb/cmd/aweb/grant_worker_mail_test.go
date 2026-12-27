package main

import (
	"bufio"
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

func TestGrantWorkerReadsAndAcknowledgesResidentInbox(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newServiceTeam(t, ctx).teamWorld
	resident, residentKey, _ := registeredMember(t, ctx, w, "resident", "agent")
	mint := func(scopes ...string) (string, string) {
		t.Helper()
		out := seatPath(t)
		minted, err := executeGrantMint(ctx, resident, w.teamID, grantMintRequest{
			Scopes: scopes, TTL: 5 * time.Minute, Out: out,
		}, w.stack.TXTResolver())
		if err != nil || minted.Address != w.domain+"/resident" {
			t.Fatalf("mint for addressed resident: %v (%+v)", err, minted)
		}
		return out, minted.GrantID
	}
	readHome, readID := mint("mail.read")
	writeHome, _ := mint("mail.read", "mail.send")
	otherHome, _ := mint("coord.read")
	grant, err := awconfig.LoadGrantHome(readHome)
	if err != nil {
		t.Fatal(err)
	}
	_, senderKey, sender := member(t, ctx, w, "sender")
	sent, err := sender.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "resident", Subject: "worker mail", Body: "for the permanent mailbox"})
	if err != nil {
		t.Fatal(err)
	}

	worker := func(home, team string, args ...string) awebRun {
		t.Helper()
		argv := append([]string{"--identity-home", home, "--team", team, "--json"}, args...)
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:9", nil, argv...)
	}
	inbox := func(home string) []awid.InboxMessage {
		t.Helper()
		run := worker(home, w.teamID, "mail", "inbox")
		var answer awid.InboxResponse
		if run.exit != 0 || json.Unmarshal(run.stdout, &answer) != nil {
			t.Fatalf("grant inbox: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
		}
		return answer.Messages
	}
	showSession := func(home, status string) {
		t.Helper()
		run := worker(home, w.teamID, "who", "--session")
		var answer whoSession
		if run.exit != 0 || json.Unmarshal(run.stdout, &answer) != nil || answer.GrantStatus != status ||
			answer.StableID != grant.Subject.DIDAW || answer.DID != grant.Subject.DIDKey || answer.Address != grant.Subject.Address ||
			answer.GrantID == "" || answer.GrantExpiresAt == "" || len(answer.GrantScopes) == 0 {
			t.Fatalf("local session diagnostic: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
		}
		if strings.Contains(string(run.stdout), home) || strings.Contains(string(run.stdout), "inbound") || strings.Contains(string(run.stdout), "socket") {
			t.Fatalf("local session exposed an unrelated field: %s", run.stdout)
		}
	}
	showSession(readHome, "unknown")
	if run := worker(canonicalDir(t), w.teamID, "who", "--session"); run.exit != 2 || !strings.Contains(string(run.stdout), `"code":"grant_home_required"`) {
		t.Fatalf("missing grant seat: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	if run := worker(readHome, w.teamID, "mail", "threads"); run.exit != 0 || !strings.Contains(string(run.stdout), sent.ConversationID) {
		t.Fatalf("grant thread list: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	if run := worker(readHome, w.teamID, "mail", "show", "--message-id", sent.MessageID); run.exit != 0 || !strings.Contains(string(run.stdout), sent.MessageID) {
		t.Fatalf("grant message show: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	messages := inbox(readHome)
	if len(messages) != 1 || messages[0].MessageID != sent.MessageID || messages[0].Body != "for the permanent mailbox" ||
		messages[0].FromDID != didOf(senderKey) || messages[0].VerificationStatus != "verified" || messages[0].ToStableID != grant.Subject.DIDAW {
		t.Fatalf("worker inbox did not present the exact verified resident mail: %+v", messages)
	}
	// Marking a mail read sends nothing, so a grant that reads mail may
	// (docs/identity.md, "Session grants"): the inbox marked what it
	// presented, and an explicit acknowledgement is admitted too.
	if run := worker(readHome, w.teamID, "mail", "ack", sent.MessageID); run.exit != 0 || !strings.Contains(string(run.stdout), sent.MessageID) {
		t.Fatalf("a reading grant's acknowledgement: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	if remaining := inbox(writeHome); len(remaining) != 0 {
		t.Fatal("presented mail is still unread")
	}
	if run := worker(readHome, "other:"+w.domain, "mail", "inbox"); run.exit != 2 || !strings.Contains(string(run.stdout), "bound to team "+w.teamID) {
		t.Fatalf("wrong team: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	if run := worker(readHome, w.teamID, "id", "grant", "list"); run.exit != 2 || !strings.Contains(string(run.stdout), "this is a grant seat") {
		t.Fatalf("resident administration: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	if run := worker(otherHome, w.teamID, "mail", "inbox", "--show-all"); run.exit != 2 || !strings.Contains(string(run.stdout), `"detail":"outside grant scope"`) {
		t.Fatalf("inbox outside grant scope: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	g := &grantWorld{ctx: ctx, w: w, bin: bin, resident: resident, key: residentKey}
	decodeGrantRevoke(t, g.run(t, resident, "revoke", readID))
	showSession(readHome, "unknown")
	if run := worker(readHome, w.teamID, "mail", "inbox", "--show-all"); run.exit != 2 || !strings.Contains(string(run.stdout), `"detail":"grant revoked"`) {
		t.Fatalf("revoked grant inbox: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	// Preserve a live server row while exercising the earlier, local expiry check.
	active, err := awconfig.LoadGrantHome(writeHome)
	if err != nil {
		t.Fatal(err)
	}
	active.ExpiresAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	if err := awconfig.SaveGrantHomeTo(filepath.Join(writeHome, standinghome.GrantFile), active); err != nil {
		t.Fatal(err)
	}
	showSession(writeHome, "expired")
	if run := worker(writeHome, w.teamID, "mail", "inbox"); run.exit != 2 || !strings.Contains(string(run.stdout), `"code":"grant_expired"`) {
		t.Fatalf("locally expired grant inbox: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
}

// The frozen daemon is used only as a disposable custody fixture. The new
// native worker executes the actual sign request against this daemon's socket.
func buildGrantCustodyFixture(t *testing.T, ctx context.Context) string {
	t.Helper()
	binary := filepath.Join(canonicalDir(t), "aw-custody-fixture")
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, "./cmd/aw")
	build.Dir = filepath.Join(processDirectory, "../../..")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build existing custody daemon: %v\n%s", err, output)
	}
	return binary
}

// The frozen daemon writes its own credential generations. Keep that test
// state in a private copy of the disposable resident's credentials so the
// native standing home retains its closed format.
func grantCustodyFixtureHome(t *testing.T, home standinghome.Home) string {
	t.Helper()
	root := copiedHome(t, home.Root).Root
	if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.Chmod(path, 0o700)
		}
		return os.Chmod(path, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	return root
}

func startGrantCustodyFixture(t *testing.T, ctx context.Context, binary, home, server string) {
	t.Helper()
	dir := canonicalDir(t)
	cmd := exec.CommandContext(ctx, binary, "--identity-home", home, "custody", "serve")
	cmd.Dir = dir
	cmd.Env = append(callerEnvironment(), "HOME="+dir, "XDG_CONFIG_HOME="+dir, "AWEB_URL="+server, "AW_NO_UPDATE_CHECK=1")
	output, err := os.Create(filepath.Join(dir, "custody.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = output.Close() })
	cmd.Stdout, cmd.Stderr = output, output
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
	ticks := time.NewTicker(20 * time.Millisecond)
	defer ticks.Stop()
	ready, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	custody := awid.UnixCustodyClient{SocketPath: awconfig.CustodySocketPath(home)}
	for {
		if _, err := custody.ServiceAudience(ready); err == nil {
			return
		}
		select {
		case <-ticks.C:
		case <-ready.Done():
			log, _ := os.ReadFile(output.Name())
			t.Fatalf("custody readiness: %v\n%s", ready.Err(), log)
		case <-done:
			log, _ := os.ReadFile(output.Name())
			t.Fatalf("custody stopped before readiness:\n%s", log)
		}
	}
}

func TestGrantWorkerSendsAndRepliesWithResidentCustody(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	bin := buildAweb(t, ctx)
	w := newServiceTeam(t, ctx).teamWorld
	resident, residentKey, _ := registeredMember(t, ctx, w, "resident", "agent")
	other, _, _ := registeredMember(t, ctx, w, "other", "agent")
	for _, home := range []standinghome.Home{resident, other} {
		identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		identity.Custody, identity.IdentityScope = awid.CustodySelf, awid.IdentityModeGlobal
		writeIdentity(t, home.Root, *identity)
	}
	peer, _, peerSDK := member(t, ctx, w, "peer")
	mint := func(socket string, scopes ...string) (string, string) {
		t.Helper()
		home := seatPath(t)
		minted, err := executeGrantMint(ctx, resident, w.teamID, grantMintRequest{
			Scopes: scopes, TTL: 5 * time.Minute, Out: home, CustodySocket: socket,
		}, w.stack.TXTResolver())
		if err != nil {
			t.Fatal(err)
		}
		return home, minted.GrantID
	}
	run := func(home string, args ...string) awebRun {
		t.Helper()
		argv := append([]string{"--identity-home", home, "--team", w.teamID, "--json"}, args...)
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:9", nil, argv...)
	}
	// A seat minted without a custody socket sends unverified, as the landed
	// grant seat does (TestGrantSeatSendsMailAsItsResident); ruling Fable
	// 9f197560. This test covers the attested send through custody.
	sendArgs := []string{"mail", "send", "--to", "peer", "--subject", "worker start", "--body", "attested from the resident"}

	residentCustody := grantCustodyFixtureHome(t, resident)
	otherCustody := grantCustodyFixtureHome(t, other)
	socket := awconfig.CustodySocketPath(residentCustody)
	home, firstID := mint(socket, "mail.read", "mail.send", "events.read")
	survivor, secondID := mint(socket, "mail.read", "mail.send", "events.read")
	if firstID == secondID {
		t.Fatal("two runs received the same grant")
	}
	readOnly, _ := mint(socket, "mail.read")
	wrong, _ := mint(awconfig.CustodySocketPath(otherCustody), "mail.read", "mail.send")
	// A recorded socket with nothing listening: the resident's custody home,
	// never started. Only a seat with no socket recorded signs with its
	// session key; a recorded but unreachable one must not fall back to it.
	unreachable, _ := mint(awconfig.CustodySocketPath(grantCustodyFixtureHome(t, resident)), "mail.read", "mail.send")
	custodyBin := buildGrantCustodyFixture(t, ctx)
	startGrantCustodyFixture(t, ctx, custodyBin, residentCustody, w.stack.ServerURL)
	startGrantCustodyFixture(t, ctx, custodyBin, otherCustody, w.stack.ServerURL)
	if got := run(unreachable, sendArgs...); got.exit == 0 || strings.Contains(string(got.stdout), "message_id") || !strings.Contains(string(got.stdout), "custody_unavailable") {
		t.Fatalf("unreachable recorded custody sent anyway: exit=%d stdout=%s stderr=%s", got.exit, got.stdout, got.stderr)
	} else {
		t.Logf("unreachable recorded custody refused: exit=%d stdout=%s stderr=%s", got.exit, strings.TrimSpace(string(got.stdout)), strings.TrimSpace(string(got.stderr)))
	}
	if got := run(readOnly, sendArgs...); got.exit != 2 || !strings.Contains(string(got.stdout), "grant_scope_denied") {
		t.Fatalf("read-only custody: exit=%d stdout=%s stderr=%s", got.exit, got.stdout, got.stderr)
	}
	if got := run(wrong, sendArgs...); got.exit != 2 || !strings.Contains(string(got.stdout), "message_not_allowed") {
		t.Fatalf("wrong resident custody: exit=%d stdout=%s stderr=%s", got.exit, got.stdout, got.stderr)
	}

	sent := decodeSend(t, run(home, sendArgs...))
	if got := received(t, ctx, peerSDK, sent.MessageID); got.FromAddress != w.domain+"/resident" || got.FromStableID == "" {
		t.Fatalf("send did not use the permanent address: %+v", got)
	}
	if got := shownMessage(t, ctx, bin, peer, w.teamID, sent.MessageID); got.VerificationStatus != "verified" {
		t.Fatalf("recipient did not verify resident custody send: %+v", got)
	}
	if got := run(readOnly, "events", "stream", "--timeout", "3"); got.exit != 2 || !strings.Contains(string(got.stdout), `"detail":"outside grant scope"`) {
		t.Fatalf("events outside grant scope: exit=%d stdout=%s stderr=%s", got.exit, got.stdout, got.stderr)
	}
	eventCtx, stopEvents := context.WithTimeout(ctx, 10*time.Second)
	streamCmd := exec.CommandContext(eventCtx, bin, "--identity-home", home, "--team", w.teamID, "events", "stream", "--json")
	streamCmd.Dir = canonicalDir(t)
	streamCmd.Env = append(callerEnvironment(), "HOME="+streamCmd.Dir)
	streamStdout, err := streamCmd.StdoutPipe()
	if err != nil {
		stopEvents()
		t.Fatal(err)
	}
	if err := streamCmd.Start(); err != nil {
		stopEvents()
		t.Fatal(err)
	}
	defer func() { stopEvents(); _ = streamCmd.Wait() }()
	events := bufio.NewScanner(streamStdout)
	if !events.Scan() {
		t.Fatalf("grant stream did not connect: %v", events.Err())
	}
	var connected awid.AgentEvent
	if err := json.Unmarshal(events.Bytes(), &connected); err != nil || connected.Type != awid.AgentEventConnected {
		t.Fatalf("grant stream first event = %s", events.Text())
	}
	incoming, err := peerSDK.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "resident", Subject: "reply check", Body: "ask the resident"})
	if err != nil {
		t.Fatal(err)
	}
	for {
		if !events.Scan() {
			t.Fatalf("grant stream did not deliver mail %s: %v", incoming.MessageID, events.Err())
		}
		var event awid.AgentEvent
		if err := json.Unmarshal(events.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		if event.Type == awid.AgentEventActionableMail && event.MessageID == incoming.MessageID {
			break
		}
	}
	stopEvents()
	g := &grantWorld{ctx: ctx, w: w, bin: bin, resident: resident, key: residentKey}
	revoked := g.run(t, resident, "revoke", firstID, "--expect-subject", "resident")
	if revoked.exit != 0 {
		t.Fatalf("end the first run: exit=%d stdout=%s stderr=%s", revoked.exit, revoked.stdout, revoked.stderr)
	}
	release := decodeGrantRevoke(t, revoked).Release
	if release.Outcome != releaseConfirmed || release.Target.GrantID != firstID || release.TeamID != w.teamID ||
		g.shown(t, secondID).Status != "active" {
		t.Fatalf("ending one run did not preserve the other: %+v", release)
	}
	if got := run(home, "mail", "send", "--to", "peer", "--subject", "revoked", "--body", "must not send"); got.exit != 2 || !strings.Contains(string(got.stdout), "grant revoked") {
		t.Fatalf("revoked worker: exit=%d stdout=%s stderr=%s", got.exit, got.stdout, got.stderr)
	}
	reply := decodeSend(t, run(survivor, "mail", "reply", incoming.MessageID, "--body", "reply from the resident"))
	if got := received(t, ctx, peerSDK, reply.MessageID); got.FromAddress != w.domain+"/resident" || got.ConversationID != incoming.ConversationID {
		t.Fatalf("reply did not keep the permanent address and conversation: %+v", got)
	}
	if got := shownMessage(t, ctx, bin, peer, w.teamID, reply.MessageID); got.VerificationStatus != "verified" || got.Body != "reply from the resident" {
		t.Fatalf("recipient did not verify resident custody reply: %+v", got)
	}
}
