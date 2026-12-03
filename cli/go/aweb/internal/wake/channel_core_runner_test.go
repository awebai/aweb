package wake

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	awid "github.com/awebai/aw/aweb/awid"
)

func TestChannelCoreRunnerReportsMissingSystemNode(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runner := NewChannelCoreRunner(store)
	t.Setenv("PATH", "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	child := runner.StartChild(ctx, Registration{Home: t.TempDir()}, channelCoreChildConfig{AdmissionSize: 1})
	defer child.Stop()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		status := child.Status()
		if strings.Contains(status.LastError, "system Node executable not found") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("status did not report missing node: %#v", child.Status())
}

func TestBundledGrantMailReadOnlyUsesManualAckAndDeliveryStore(t *testing.T) {
	if _, err := os.Stat("channel_core_runner_bundle.mjs"); err != nil {
		t.Skipf("bundle unavailable: %v", err)
	}
	root := t.TempDir()
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(root, "input.txt")
	oats := writeFakeOATS(t, root, inputPath)
	var mu sync.Mutex
	acks := 0
	fetches := 0
	fetchAuth := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveWakeSender(w, r) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/messages/inbox":
			fetches++
			fetchAuth = r.Header.Get("Authorization")
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{signedWakeMessage(t, "mail", map[string]any{
				"message_id": "mail-1", "conversation_id": "conv-1", "from_agent_id": "agent-bob", "from_alias": "bob", "subject": "hello", "body": "grant mail", "priority": "normal", "created_at": "2026-01-01T00:00:00Z",
			})}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/messages/mail-1/ack":
			acks++
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	grantHome := writeGrantHome(t, root, server.URL, []string{"events.read", "mail.read"})
	reg := Registration{Home: filepath.Join(root, "terminal"), IdentityHome: grantHome, Delivery: DeliverySession}
	if err := os.MkdirAll(reg.Home, 0o700); err != nil {
		t.Fatal(err)
	}

	runner := NewChannelCoreRunner(store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	child := runner.StartChild(ctx, reg, channelCoreChildConfig{PinStorePath: testPinStore(t), OatsBin: oats, AWCommand: writeFakeAW(t, root, "")})
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.Running && st.LastError == "" })
	child.Offer(reg.ReceiveBindings()[0], awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "mail-1", ConversationID: "conv-1"})
	waitForFileContains(t, inputPath, "grant mail")
	waitForFileContains(t, deliveredIDsPath(t, store, reg), "mail-1")
	child.Stop()

	mu.Lock()
	gotAuth, gotAcks := fetchAuth, acks
	mu.Unlock()
	if !strings.HasPrefix(gotAuth, "AWEB-Grant DIDKey ") {
		t.Fatalf("fetch auth=%q, want grant auth", gotAuth)
	}
	if gotAcks != 0 {
		t.Fatalf("read-only grant mail acked %d times", gotAcks)
	}

	before, _ := os.ReadFile(inputPath)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	child2 := runner.StartChild(ctx2, reg, channelCoreChildConfig{PinStorePath: testPinStore(t), OatsBin: oats, AWCommand: writeFakeAW(t, root, "")})
	waitForStatus(t, child2, func(st ChannelCoreStatus) bool { return st.Running && st.LastError == "" })
	child2.Offer(reg.ReceiveBindings()[0], awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "mail-1", ConversationID: "conv-1"})
	waitForStatus(t, child2, func(st ChannelCoreStatus) bool {
		return st.TraceStage == "lane_job_completed" && st.TraceMessageID == "mail-1"
	})
	child2.Stop()
	after, _ := os.ReadFile(inputPath)
	if string(after) != string(before) {
		t.Fatalf("delivery store did not suppress restart re-presentation\nbefore=%q\nafter=%q", before, after)
	}
}

func TestBundledSafetyInspectFailureRetriesOnNormalDeliveryPath(t *testing.T) {
	if _, err := os.Stat("channel_core_runner_bundle.mjs"); err != nil {
		t.Skipf("bundle unavailable: %v", err)
	}
	root := t.TempDir()
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(root, "input.txt")
	failPath := filepath.Join(root, "inspect-fails")
	if err := os.WriteFile(failPath, []byte("fail"), 0o600); err != nil {
		t.Fatal(err)
	}
	oats := writeFailingThenIdleOATS(t, root, inputPath, failPath)
	server := mailServer(t, "ready mail")
	grantHome := writeGrantHome(t, root, server.URL, []string{"events.read", "mail.read", "mail.send"})
	reg := Registration{Home: filepath.Join(root, "terminal"), IdentityHome: grantHome, Delivery: DeliverySession}
	if err := os.MkdirAll(reg.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	child := NewChannelCoreRunner(store).StartChild(context.Background(), reg, channelCoreChildConfig{PinStorePath: testPinStore(t), OatsBin: oats, AWCommand: writeFakeAW(t, root, "")})
	defer child.Stop()
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.Running })
	child.Offer(reg.ReceiveBindings()[0], awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "mail-wait", ConversationID: "conv"})
	waitForStatus(t, child, func(st ChannelCoreStatus) bool {
		return st.ReadinessWaiting == "inspect_error" && strings.Contains(st.ReadinessError, "inspect unavailable")
	})
	if err := os.Remove(failPath); err != nil {
		t.Fatal(err)
	}
	waitForFileContains(t, inputPath, "ready mail")
	waitForStatus(t, child, func(st ChannelCoreStatus) bool {
		return st.TraceStage == "lane_job_completed" && st.ReadinessState == "idle" && st.ReadinessError == "" && st.ReadinessWaiting == "inspect_done"
	})
}

func TestChannelCoreRestartReportsExitAndClearsPerRunStatus(t *testing.T) {
	for _, tc := range []struct{ name, awCommand string }{
		{"default-init", ""},
		{"pipe-spanning-init", strings.Repeat("x", 1<<20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			marker := filepath.Join(root, "crashed-once")
			// Consume init before crashing so this exercises process exit42,
			// not a race between an unread init pipe and the process wait.
			writeFakeNode(t, root, "#!/bin/sh\nIFS= read -r init || exit 1\nif [ ! -f "+shellQuoteForTest(marker)+" ]; then\n  printf '{\"type\":\"status\",\"ready\":true,\"trace_stage\":\"lane_job_started\",\"trace_message_id\":\"dead\",\"readiness_waiting\":\"inspect_start\",\"readiness_error\":\"dead readiness\",\"ambient_queued\":7,\"ambient_dropped\":8}\n'\n  printf 'uncaught Error: write EPIPE\n' >&2\n  printf x > "+shellQuoteForTest(marker)+"\n  exit 42\nfi\nprintf '{\"type\":\"status\",\"ready\":true}\n'\nwhile IFS= read -r line; do :; done\n")
			store, err := NewStore(filepath.Join(root, "state"))
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", root)
			child := NewChannelCoreRunner(store).StartChild(context.Background(), Registration{Home: filepath.Join(root, "terminal")}, channelCoreChildConfig{AWCommand: tc.awCommand})
			defer child.Stop()
			waitForStatus(t, child, func(st ChannelCoreStatus) bool {
				return st.Running && st.RestartCount == 1 && strings.Contains(st.LastExit, "exit status 42") && strings.Contains(st.LastExit, "write EPIPE")
			})
			st := child.Status()
			if st.TraceStage != "" || st.TraceMessageID != "" || st.ReadinessWaiting != "" || st.ReadinessError != "" || st.AmbientQueued != 0 || st.AmbientDropped != 0 {
				t.Fatalf("stale per-run status survived restart: %#v", st)
			}
		})
	}
}

func TestChannelCoreDrainsFinalInactiveStatusBeforeClosingPipes(t *testing.T) {
	root := t.TempDir()
	writeFakeNode(t, root, "#!/bin/sh\nprintf '{\"type\":\"status\",\"inactive\":\"stopped\"}\\n'\nexit 0\n")
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root)
	inactive := make(chan string, 1)
	child := NewChannelCoreRunner(store).StartChild(context.Background(), Registration{Home: filepath.Join(root, "terminal")}, channelCoreChildConfig{
		RestartBackoffMin: time.Hour,
		RestartBackoffMax: time.Hour,
		OnInactive: func(state string) {
			inactive <- state
		},
	})
	defer child.Stop()
	select {
	case got := <-inactive:
		if got != "stopped" {
			t.Fatalf("inactive=%q want stopped", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for final inactive status; status=%#v", child.Status())
	}
}

func TestOpenChildPipesClosesPartialAllocationOnFailure(t *testing.T) {
	baseline, ok := openFDCount(t)
	if !ok {
		t.Skip("fd count unavailable on this platform")
	}
	origPipe := wakePipe
	calls := 0
	wakePipe = func() (*os.File, *os.File, error) {
		calls++
		if calls == 2 {
			return nil, nil, os.ErrPermission
		}
		return origPipe()
	}
	defer func() { wakePipe = origPipe }()
	if _, err := openChildPipes(); err == nil {
		t.Fatal("openChildPipes succeeded; want injected failure")
	}
	count, _ := openFDCount(t)
	if count > baseline+1 {
		t.Fatalf("partial pipe failure retained descriptors: baseline=%d after=%d", baseline, count)
	}
}

func TestChannelCoreCrashLoopBackoffReportsNextRetry(t *testing.T) {
	root := t.TempDir()
	writeFakeNode(t, root, "#!/bin/sh\nprintf 'boom\\n' >&2\nexit 42\n")
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	child := NewChannelCoreRunner(store).StartChild(ctx, Registration{Home: filepath.Join(root, "terminal")}, channelCoreChildConfig{
		RestartBackoffMin: 60 * time.Second,
		RestartBackoffMax: 60 * time.Second,
	})
	defer child.Stop()
	waitForStatus(t, child, func(st ChannelCoreStatus) bool {
		return st.RestartCount == 1 && st.NextRetryAt.After(time.Now().Add(47*time.Second)) && !st.NextRetryAt.After(time.Now().Add(60*time.Second)) && strings.Contains(st.LastExit, "boom")
	})
}

func TestChannelCoreCrashLoopDoesNotRetainFDs(t *testing.T) {
	baseline, ok := openFDCount(t)
	if !ok {
		t.Skip("fd count unavailable on this platform")
	}
	root := t.TempDir()
	writeFakeNode(t, root, "#!/bin/sh\nprintf '{\"type\":\"status\",\"ready\":true}\\n'\nexit 42\n")
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root)
	child := NewChannelCoreRunner(store).StartChild(context.Background(), Registration{Home: filepath.Join(root, "terminal")}, channelCoreChildConfig{
		RestartBackoffMin: time.Nanosecond,
		RestartBackoffMax: time.Nanosecond,
	})
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.RestartCount >= 50 })
	child.Stop()
	assertNoZombieChildren(t)
	waitForCond(t, "fd count returns to baseline", func() bool {
		count, ok := openFDCount(t)
		return ok && count <= baseline+2
	})
}

func TestBundledGrantChatReadMarksReadWithGrantAuth(t *testing.T) {
	root := t.TempDir()
	store, _ := NewStore(filepath.Join(root, "state"))
	inputPath := filepath.Join(root, "input.txt")
	oats := writeFakeOATS(t, root, inputPath)
	var mu sync.Mutex
	readAuth := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveWakeSender(w, r) {
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/chat/sessions/sess-1/messages":
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{signedWakeMessage(t, "chat", map[string]any{
				"message_id": "chat-1", "conversation_id": "sess-1", "from_agent": "bob", "body": "grant chat", "timestamp": "2026-01-01T00:00:00Z", "sender_leaving": false,
			})}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/chat/sessions/sess-1/read":
			mu.Lock()
			readAuth = r.Header.Get("Authorization")
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	grantHome := writeGrantHome(t, root, server.URL, []string{"events.read", "chat.read"})
	reg := Registration{Home: filepath.Join(root, "terminal"), IdentityHome: grantHome, Delivery: DeliverySession}
	_ = os.MkdirAll(reg.Home, 0o700)
	child := NewChannelCoreRunner(store).StartChild(context.Background(), reg, channelCoreChildConfig{PinStorePath: testPinStore(t), OatsBin: oats, AWCommand: writeFakeAW(t, root, "")})
	defer child.Stop()
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.Running && st.LastError == "" })
	child.Offer(reg.ReceiveBindings()[0], awid.AgentEvent{Type: awid.AgentEventActionableChat, MessageID: "chat-1", SessionID: "sess-1", ConversationID: "sess-1"})
	waitForFileContains(t, inputPath, "grant chat")
	waitForCond(t, "grant chat markRead", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return strings.HasPrefix(readAuth, "AWEB-Grant DIDKey ")
	})
}

func TestChannelCoreControlBypassesEventEviction(t *testing.T) {
	root := t.TempDir()
	logPath := filepath.Join(root, "stdin.log")
	writeFakeNode(t, root, "#!/bin/sh\nprintf '{\"type\":\"status\",\"ready\":true}\\n'\nwhile IFS= read -r line; do printf '%s\\n' \"$line\" >> "+shellQuoteForTest(logPath)+"; done\n")
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root)
	child := NewChannelCoreRunner(store).StartChild(context.Background(), Registration{Home: filepath.Join(root, "terminal")}, channelCoreChildConfig{AdmissionSize: 1})
	defer child.Stop()
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.Running })
	for i := 0; i < 100; i++ {
		child.Offer(ReceiveIdentity{IdentityHome: root, TeamID: "team"}, awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "mail"})
	}
	child.Pause(true)
	waitForFileContains(t, logPath, `"type":"pause"`)
}

func TestChannelCorePauseSurvivesChildRestartWithoutNewEvent(t *testing.T) {
	root := t.TempDir()
	logPath := filepath.Join(root, "stdin.log")
	countPath := filepath.Join(root, "count")
	writeFakeNode(t, root, "#!/bin/sh\nn=0; [ -f "+shellQuoteForTest(countPath)+" ] && read -r n < "+shellQuoteForTest(countPath)+"; n=$((n+1)); printf '%s' \"$n\" > "+shellQuoteForTest(countPath)+"\nprintf '{\"type\":\"status\",\"ready\":true}\\n'\nIFS= read -r line || exit 0\nprintf '%s\\n' \"$line\" >> "+shellQuoteForTest(logPath)+"\nif [ \"$n\" -eq 1 ]; then exit 0; fi\nwhile IFS= read -r line; do printf '%s\\n' \"$line\" >> "+shellQuoteForTest(logPath)+"; done\n")
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root)
	child := NewChannelCoreRunner(store).StartChild(context.Background(), Registration{Home: filepath.Join(root, "terminal")}, channelCoreChildConfig{})
	defer child.Stop()
	child.Pause(true)
	waitForCond(t, "child restart", func() bool {
		data, _ := os.ReadFile(countPath)
		return strings.TrimSpace(string(data)) == "2"
	})
	waitForCond(t, "paused init after restart", func() bool {
		data, _ := os.ReadFile(logPath)
		return strings.Count(string(data), `"paused":true`) >= 2
	})
}

func TestChannelCoreStatusPreservesBindingErrorsAndZeroQueueCounts(t *testing.T) {
	root := t.TempDir()
	writeFakeNode(t, root, "#!/bin/sh\nprintf '{\"type\":\"status\",\"ambient_queued\":5,\"ambient_dropped\":3,\"binding_id\":\"b1\",\"error\":\"first\"}\\n'\nprintf '{\"type\":\"status\",\"ambient_queued\":0,\"ambient_dropped\":0,\"binding_id\":\"b2\",\"error\":\"second\"}\\n'\nwhile IFS= read -r line; do :; done\n")
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root)
	child := NewChannelCoreRunner(store).StartChild(context.Background(), Registration{Home: filepath.Join(root, "terminal")}, channelCoreChildConfig{})
	defer child.Stop()
	waitForStatus(t, child, func(st ChannelCoreStatus) bool {
		return st.AmbientQueued == 0 && st.AmbientDropped == 0 && st.BindingErrors["b1"] == "first" && st.BindingErrors["b2"] == "second"
	})
}

func TestChannelCoreBindingErrorClearsOnlyOnCompletedTrace(t *testing.T) {
	reader, writer := io.Pipe()
	child := &ChannelCoreChild{done: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		child.readStatus(reader, make(chan struct{}), childStatusOptions{})
		close(done)
	}()
	writeLine := func(line string) {
		t.Helper()
		if _, err := writer.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	writeLine(`{"type":"status","binding_id":"b1","error":"boom"}`)
	waitForCond(t, "binding error recorded", func() bool { return child.Status().BindingErrors["b1"] == "boom" })
	writeLine(`{"type":"status","binding_id":"b1","trace_stage":"lane_job_started","trace_message_id":"m1"}`)
	time.Sleep(50 * time.Millisecond)
	if got := child.Status().BindingErrors["b1"]; got != "boom" {
		t.Fatalf("lane_job_started cleared error: %q", got)
	}
	writeLine(`{"type":"status","binding_id":"b1","trace_stage":"lane_job_completed","trace_message_id":"m1"}`)
	waitForCond(t, "binding error cleared", func() bool { _, ok := child.Status().BindingErrors["b1"]; return !ok })
	_ = writer.Close()
	<-done
}

func TestBundledEncryptedSecondaryRootUsesBindingIdentityForDecrypt(t *testing.T) {
	root := t.TempDir()
	store, _ := NewStore(filepath.Join(root, "state"))
	inputPath := filepath.Join(root, "input.txt")
	oats := writeFakeOATS(t, root, inputPath)
	awLog := filepath.Join(root, "aw.log")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveWakeSender(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{{
			"message_id": "mail-enc", "conversation_id": "conv-1", "from_agent_id": "agent-bob", "from_alias": "bob", "subject": "encrypted", "body": "", "priority": "normal", "created_at": "2026-01-01T00:00:00Z", "content_mode": "encrypted_v2", "message_version": 2, "encrypted_envelope": map[string]any{},
		}}})
	}))
	defer server.Close()
	terminalHome := filepath.Join(root, "terminal")
	secondary := writeGrantHome(t, root, server.URL, []string{"events.read", "mail.read"})
	reg := Registration{Home: terminalHome, Delivery: DeliverySession, RuntimeDelivery: RuntimeDeliveryExternalSession, ReceiveIdentities: []ReceiveIdentity{{IdentityHome: secondary, TeamID: "backend:acme.com", DeliveryOwner: ReceiveOwnerSessionHints, Controls: true}}}
	_ = os.MkdirAll(terminalHome, 0o700)
	child := NewChannelCoreRunner(store).StartChild(context.Background(), reg, channelCoreChildConfig{PinStorePath: testPinStore(t), OatsBin: oats, AWCommand: writeFakeAW(t, root, awLog)})
	defer child.Stop()
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.Running && st.LastError == "" })
	child.Offer(reg.ReceiveBindings()[0], awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "mail-enc", ConversationID: "conv-1"})
	waitForStatus(t, child, func(st ChannelCoreStatus) bool {
		return st.TraceStage == "lane_job_failed" && strings.Contains(st.LastError, "could not decrypt")
	})
	assertFileNotContains(t, inputPath, "decrypted: false")
	canonicalSecondary, _ := filepath.EvalSymlinks(secondary)
	waitForFileContains(t, awLog, "--identity-home "+canonicalSecondary)
	if data, _ := os.ReadFile(awLog); strings.Contains(string(data), terminalHome+"/.aw") {
		t.Fatalf("decrypt leaked terminal default identity: %s", data)
	}
}

func TestBundledSecondaryIdentityFullMessage(t *testing.T) {
	for _, kind := range []string{"mail", "chat"} {
		states := []string{"unknown", "idle", "working"}
		if kind == "mail" {
			states = []string{"unknown", "idle"}
		}
		for _, state := range states {
			t.Run(kind+"/"+state, func(t *testing.T) {
				root := t.TempDir()
				store, _ := NewStore(filepath.Join(root, "state"))
				inputPath := filepath.Join(root, "input.txt")
				messageID := "12345678-1234-1234-1234-123456789abc"
				sessionID := "87654321-4321-4321-4321-cba987654321"
				primaryServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if serveWakeSender(w, r) {
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"messages": []any{}})
				}))
				defer primaryServer.Close()
				var ackMu sync.Mutex
				acks := 0
				secondaryServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if serveWakeSender(w, r) {
						return
					}
					if r.Method == http.MethodPost {
						ackMu.Lock()
						acks++
						ackMu.Unlock()
						_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{signedWakeMessage(t, kind, map[string]any{
						"message_id": messageID, "from_alias": "bob", "from_agent": "bob", "body": "secondary private\u001b\u0007 message", "subject": "secondary mail", "priority": "normal", "created_at": "2026-01-01T00:00:00Z", "timestamp": "2026-01-01T00:00:00Z",
					})}})
				}))
				defer secondaryServer.Close()
				scopes := []string{"events.read", "mail.read", "mail.send", "chat.read"}
				primary := writeGrantHome(t, filepath.Join(root, "primary"), primaryServer.URL, scopes)
				secondary := writeGrantHome(t, filepath.Join(root, "secondary identity's home"), secondaryServer.URL, scopes)
				reg := Registration{Home: filepath.Join(root, "terminal"), Delivery: DeliverySession, RuntimeDelivery: RuntimeDeliveryExternalSession, ReceiveIdentities: []ReceiveIdentity{
					{IdentityHome: primary, TeamID: "backend:acme.com", DeliveryOwner: ReceiveOwnerSessionHints},
					{IdentityHome: secondary, TeamID: "backend:acme.com", DeliveryOwner: ReceiveOwnerSessionHints},
				}}
				_ = os.MkdirAll(reg.Home, 0o700)
				awCommand := writeFakeAW(t, root, "")
				child := NewChannelCoreRunner(store).StartChild(context.Background(), reg, channelCoreChildConfig{PinStorePath: testPinStore(t), OatsBin: writeStateOATS(t, root, inputPath, state), AWCommand: awCommand})
				defer child.Stop()
				waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.ReadinessState != "" })
				event := awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: messageID}
				if kind == "chat" {
					event.Type = awid.AgentEventActionableChat
					event.SessionID = sessionID
				}
				child.Offer(reg.ReceiveBindings()[0], event)
				waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.TraceStage == "lane_job_completed" })
				if data, err := os.ReadFile(inputPath); err == nil {
					t.Fatalf("empty primary inbox produced terminal input: %s", data)
				} else if !os.IsNotExist(err) {
					t.Fatal(err)
				}
				child.Offer(reg.ReceiveBindings()[1], event)
				waitForFileContains(t, inputPath, messageID)
				data, _ := os.ReadFile(inputPath)
				if !strings.Contains(string(data), "secondary private message") || !strings.Contains(string(data), "trust_status:") {
					t.Fatalf("missing full sanitized message/trust: %s", data)
				}
				if strings.ContainsAny(string(data), "\x1b\x07") || strings.Contains(string(data), "waiting — run") {
					t.Fatalf("unsafe or ID-only notice: %s", data)
				}
				waitForCond(t, "accepted full message marked read", func() bool {
					ackMu.Lock()
					defer ackMu.Unlock()
					return acks == 1
				})
				canonicalSecondary, _ := filepath.EvalSymlinks(secondary)
				// The notice teaches the executable the runner was bound to, never
				// an aw found on PATH.
				bound := shellQuoteForTest(awCommand)
				teaching := "Use the " + bound + " CLI to respond"
				if kind == "mail" {
					teaching = "Answer in the conversation: " + bound + " mail reply <message_id>"
				}
				if !strings.Contains(string(data), teaching) {
					t.Fatalf("missing the bound executable's teaching %q in %s", teaching, data)
				}
				command := bound + " --identity-home " + shellQuoteForTest(canonicalSecondary)
				if kind == "mail" {
					command += " mail show --message-id " + messageID
				} else {
					command += " chat history --session-id " + sessionID + " --message-id " + messageID
				}
				if !strings.HasSuffix(strings.TrimSpace(string(data)), "Recovery: "+command) {
					t.Fatalf("missing receiving-binding command %q in %s", command, data)
				}
				if strings.Contains(string(data), primary) {
					t.Fatalf("notice selected primary identity: %s", data)
				}
			})
		}
	}
}

func writeGrantHome(t *testing.T, root, serverURL string, scopes []string) string {
	t.Helper()
	home := filepath.Join(root, "grant-"+strings.ReplaceAll(strings.Join(scopes, "-"), ".", "_"))
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.SaveSigningKey(awconfig.GrantHomeSigningKeyPath(home), key); err != nil {
		t.Fatal(err)
	}
	if err := awconfig.SaveGrantHomeTo(awconfig.GrantHomeStatePath(home), &awconfig.GrantHome{Version: awconfig.GrantHomeSchemaVersion, GrantID: "99999999-9999-4999-8999-999999999999", TeamID: "backend:acme.com", Subject: awconfig.GrantSubject{DIDAW: "did:aw:alice", DIDKey: "did:key:zSubjectRoot", Address: "acme.com/alice", Alias: "alice"}, Scopes: scopes, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339), AwebURL: serverURL}); err != nil {
		t.Fatal(err)
	}
	return home
}

func writeFakeNode(t *testing.T, root, script string) string {
	t.Helper()
	path := filepath.Join(root, "node")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFakeOATS(t *testing.T, root, inputPath string) string {
	t.Helper()
	return writeStateOATS(t, root, inputPath, "idle")
}

func writeStateOATS(t *testing.T, root, inputPath, state string) string {
	t.Helper()
	path := filepath.Join(root, "oats")
	script := "#!/bin/sh\nif [ \"$1 $2\" = \"session inspect\" ]; then printf '{\"ok\":true,\"result\":{\"present\":true,\"state\":\"" + state + "\"}}\\n'; exit 0; fi\nif [ \"$1 $2\" = \"session input\" ]; then cat >> " + shellQuoteForTest(inputPath) + "; printf '{\"ok\":true,\"result\":{\"submitted\":true}}\\n'; exit 0; fi\nprintf '{\"ok\":false,\"error\":{\"message\":\"bad oats\"}}\\n'; exit 1\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFailingThenIdleOATS(t *testing.T, root, inputPath, failPath string) string {
	t.Helper()
	path := filepath.Join(root, "oats")
	script := "#!/bin/sh\nif [ \"$1 $2\" = \"session inspect\" ]; then if [ -f " + shellQuoteForTest(failPath) + " ]; then printf '{\"ok\":false,\"error\":{\"message\":\"inspect unavailable\"}}\\n'; exit 1; fi; printf '{\"ok\":true,\"result\":{\"present\":true,\"state\":\"idle\"}}\\n'; exit 0; fi\nif [ \"$1 $2\" = \"session input\" ]; then cat >> " + shellQuoteForTest(inputPath) + "; printf '{\"ok\":true,\"result\":{\"submitted\":true}}\\n'; exit 0; fi\nprintf '{\"ok\":false,\"error\":{\"message\":\"bad oats\"}}\\n'; exit 1\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFakeAW(t *testing.T, root, logPath string) string {
	t.Helper()
	path := filepath.Join(root, "aw")
	logLine := ""
	if logPath != "" {
		logLine = "printf '%s\\n' \"$*\" >> " + shellQuoteForTest(logPath) + "\n"
	}
	script := "#!/bin/sh\n" + logLine + "printf '{\"messages\":[]}\\n'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func shellQuoteForTest(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func assertNoZombieChildren(t *testing.T) {
	t.Helper()
	var status syscall.WaitStatus
	pid, err := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
	if pid > 0 {
		t.Fatalf("found unreaped child process pid=%d status=%v", pid, status)
	}
	if err != nil && err != syscall.ECHILD {
		t.Fatalf("checking child process state: %v", err)
	}
}

func openFDCount(t *testing.T) (int, bool) {
	t.Helper()
	candidates := []string{"/proc/self/fd"}
	if runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" {
		candidates = append(candidates, "/dev/fd")
	}
	for _, dir := range candidates {
		entries, err := os.ReadDir(dir)
		if err == nil {
			return len(entries), true
		}
	}
	return 0, false
}

func waitForStatus(t *testing.T, child *ChannelCoreChild, cond func(ChannelCoreStatus) bool) {
	t.Helper()
	defer func() {
		if t.Failed() {
			t.Logf("last channel-core status: %+v", child.Status())
		}
	}()
	waitForCond(t, "channel-core status", func() bool { return cond(child.Status()) })
}

func waitForFileContains(t *testing.T, path, needle string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var data []byte
	for time.Now().Before(deadline) {
		data, _ = os.ReadFile(path)
		if strings.Contains(string(data), needle) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s to contain %q; content=%q", path, needle, string(data))
}

func waitForCond(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestFreshChildStatusIncludesZeroRestartCount(t *testing.T) {
	child := &ChannelCoreChild{}
	data, err := json.Marshal(child.Status())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if got := string(fields["restart_count"]); got != "0" {
		t.Fatalf("restart_count=%q, want explicit 0 in fresh child status: %s", got, data)
	}
}

// The worker never inherits the frozen client's selectors, which channel-core
// would read before the binding's own configuration. The environment is
// observed through the worker's own oats child, which inherits node's
// environment unchanged (oats_command.ts). The worker still delivers, and a
// neighbouring variable still reaches it.
func TestBundledWorkerRunsWithoutTheFrozenSelectors(t *testing.T) {
	if _, err := os.Stat("channel_core_runner_bundle.mjs"); err != nil {
		t.Skipf("bundle unavailable: %v", err)
	}
	selectors := map[string]string{
		"AWEB_URL":           "https://frozen.example",
		"AWID_REGISTRY_URL":  "https://registry.frozen.example",
		"AWEB_IDENTITY_HOME": "/frozen/.aw",
		"AW_BIN":             "/frozen/bin/aw",
		"AW_WAKE_STATE_DIR":  "/frozen/wake",
	}
	for name, value := range selectors {
		t.Setenv(name, value)
	}
	t.Setenv("AWEB_WAKE_TEST_NEIGHBOUR", "kept")
	root := t.TempDir()
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(root, "input.txt")
	envPath := filepath.Join(root, "oats-env.txt")
	oats := filepath.Join(root, "oats")
	script := "#!/bin/sh\nif [ \"$1 $2\" = \"session inspect\" ]; then printf '{\"ok\":true,\"result\":{\"present\":true,\"state\":\"idle\"}}\\n'; exit 0; fi\nif [ \"$1 $2\" = \"session input\" ]; then env > " + shellQuoteForTest(envPath) + "; cat >> " + shellQuoteForTest(inputPath) + "; printf '{\"ok\":true,\"result\":{\"submitted\":true}}\\n'; exit 0; fi\nprintf '{\"ok\":false,\"error\":{\"message\":\"bad oats\"}}\\n'; exit 1\n"
	if err := os.WriteFile(oats, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveWakeSender(w, r) {
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/messages/inbox":
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{signedWakeMessage(t, "mail", map[string]any{
				"message_id": "mail-env", "conversation_id": "conv-env", "from_agent_id": "agent-bob", "from_alias": "bob", "subject": "hello", "body": "scrubbed worker", "priority": "normal", "created_at": "2026-01-01T00:00:00Z",
			})}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	grantHome := writeGrantHome(t, root, server.URL, []string{"events.read", "mail.read"})
	reg := Registration{Home: filepath.Join(root, "terminal"), IdentityHome: grantHome, Delivery: DeliverySession}
	if err := os.MkdirAll(reg.Home, 0o700); err != nil {
		t.Fatal(err)
	}

	runner := NewChannelCoreRunner(store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	child := runner.StartChild(ctx, reg, channelCoreChildConfig{PinStorePath: testPinStore(t), OatsBin: oats, AWCommand: writeFakeAW(t, root, "")})
	defer child.Stop()
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.Running && st.LastError == "" })
	child.Offer(reg.ReceiveBindings()[0], awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "mail-env", ConversationID: "conv-env"})
	waitForFileContains(t, inputPath, "scrubbed worker")

	recorded, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	environment := map[string]string{}
	for _, line := range strings.Split(string(recorded), "\n") {
		if name, value, ok := strings.Cut(line, "="); ok {
			environment[name] = value
		}
	}
	for name := range selectors {
		if value, ok := environment[name]; ok {
			t.Errorf("the worker inherited %s=%s", name, value)
		}
	}
	if environment["AWEB_WAKE_TEST_NEIGHBOUR"] != "kept" {
		t.Errorf("the worker lost a neighbouring variable: %q", environment["AWEB_WAKE_TEST_NEIGHBOUR"])
	}
	if environment["PATH"] != os.Getenv("PATH") {
		t.Errorf("the worker's PATH is %q, want the broker's %q", environment["PATH"], os.Getenv("PATH"))
	}
}
