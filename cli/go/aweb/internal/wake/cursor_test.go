//go:build !windows

package wake

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/wake/session"
)

func TestBrokerCursorReplaysIncompleteDelivery(t *testing.T) {
	for _, mode := range []string{"crash", "broker-restart", "eviction", "failed-receipt"} {
		t.Run(mode, func(t *testing.T) { testBrokerCursorReplay(t, mode) })
	}
}

func testBrokerCursorReplay(t *testing.T, mode string) {
	t.Helper()
	start := make(chan struct{})
	firstInbox := make(chan struct{})
	failInbox := make(chan struct{})
	var inboxCalls, resumed, consumed atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if serveWakeSender(w, request) {
			return
		}
		switch request.URL.Path {
		case "/v1/events/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := w.(http.Flusher)
			fmt.Fprint(w, sseEvent("connected", "{}"))
			flusher.Flush()
			query := request.URL.Query()
			if !query.Has("after") {
				<-request.Context().Done()
				return
			}
			after := query.Get("after")
			if after == "" {
				fmt.Fprint(w, sseEvent("cursor", `{"cursor":"start","reset":true}`))
				flusher.Flush()
				select {
				case <-request.Context().Done():
					return
				case <-start:
				}
			}
			if after == "start" {
				resumed.Add(1)
			}
			if after == "" || after == "start" {
				fmt.Fprint(w, sseEvent("actionable_mail", `{"message_id":"first-mail","cursor":"mail-position"}`))
				fmt.Fprint(w, sseEvent("app_event", `{"event_id":"second-event","app_event_type":"second-cursor-event","delivery_intent":"wake","cursor":"app-position"}`))
				if consumed.CompareAndSwap(0, 1) {
					fmt.Fprint(w, sseEvent("control_interrupt", `{"signal_id":"only-once","cursor":"control-position"}`))
				} else {
					fmt.Fprint(w, sseEvent("cursor", `{"cursor":"control-position"}`))
				}
				flusher.Flush()
			}
			<-request.Context().Done()
		case "/v1/messages/inbox":
			if request.URL.Query().Get("message_id") != "first-mail" {
				http.Error(w, "unexpected inbox query", http.StatusBadRequest)
				return
			}
			if inboxCalls.Add(1) == 1 && mode != "eviction" {
				close(firstInbox)
				if mode == "failed-receipt" {
					select {
					case <-failInbox:
						http.Error(w, "synthetic read failure", http.StatusServiceUnavailable)
					case <-request.Context().Done():
					}
				} else {
					<-request.Context().Done()
				}
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{signedWakeMessage(t, "mail", map[string]any{
				"message_id": "first-mail", "conversation_id": "conv", "from_agent_id": "agent-bob",
				"from_alias": "bob", "subject": "retained mail", "body": "recovered cursor mail",
				"priority": "normal", "created_at": "2026-01-01T00:00:00Z",
			})}})
		case "/v1/messages/first-mail/ack":
			_, _ = fmt.Fprint(w, `{"ok":true}`)
		default:
			http.NotFound(w, request)
		}
	}))
	t.Cleanup(server.Close)

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(root, "input.txt")
	framework := frameworktest.Write(t, writeFakeOATS(t, root, inputPath))
	broker, cancel, reg, path := cursorBrokerFixture(t, root, server.URL, framework)
	defer cancel()
	waitForCond(t, "first durable cursor", func() bool {
		position, _ := readWakeCursor(path)
		return position == "start"
	})
	broker.mu.Lock()
	runner := broker.instances[HomeKey(reg.Home)]
	binding := reg.ReceiveBindings()[0]
	key, err := bindingKey(binding.IdentityHome, binding.TeamID)
	stream := broker.streams[key]
	broker.mu.Unlock()
	if err != nil || stream == nil {
		t.Fatalf("fixture stream not registered: %s, %v", key, err)
	}

	var before []byte
	if mode == "eviction" {
		// Hold the real instance loop at an ordinary state write while the
		// stream keeps offering work. The second producer shares its queue.
		runner.persistMu.Lock()
		func() {
			defer runner.persistMu.Unlock()
			pause := pauseRequest{done: make(chan struct{})}
			runner.pauses <- pause
			waitForCond(t, "instance loop at state write", func() bool { return len(runner.pauses) == 0 })
			close(start)
			waitForCond(t, "mail offered to the instance", func() bool { return len(runner.events) >= 2 })
			binding, generation, ok := runner.bindingForStreamKey(key)
			if !ok {
				t.Fatal("missing instance binding")
			}
			for range cap(runner.events) {
				runner.offerEvent(awid.AgentEvent{Type: awid.AgentEventConnected}, binding, generation)
			}
			if state := runner.snapshot(); state.Evicted == 0 {
				t.Fatal("fixture did not evict from the instance queue")
			}
		}()
	} else {
		close(start)
		select {
		case <-firstInbox:
		case <-time.After(5 * time.Second):
			t.Fatal("worker did not start the earlier fetch")
		}
		waitForFileContains(t, inputPath, "second-cursor-event")
		deliveryPath := broker.cfg.ChannelCore.deliveryStorePath(binding.IdentityHome, binding.TeamID)
		waitForFileContains(t, deliveryPath, "second-event")
		waitForFileContains(t, inputPath, "interrupt")
		before, err = os.ReadFile(inputPath)
		if err != nil {
			t.Fatal(err)
		}
	}

	if got, err := readWakeCursor(path); err != nil || got != "start" {
		t.Fatalf("later completion crossed the earlier incomplete lane: %q, %v", got, err)
	}
	if mode == "crash" {
		runner.mu.Lock()
		child := runner.child
		runner.mu.Unlock()
		child.mu.Lock()
		pid := child.ownedProcessGroups[len(child.ownedProcessGroups)-1]
		child.mu.Unlock()
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
	} else if mode == "broker-restart" {
		cfg := broker.cfg
		cancel()
		select {
		case <-runner.done:
		case <-time.After(5 * time.Second):
			t.Fatal("runner did not shut down")
		}
		select {
		case <-stream.done:
		case <-time.After(5 * time.Second):
			t.Fatal("stream did not shut down")
		}
		_, stop := liveBroker(t, cfg)
		defer stop()
	} else {
		if mode == "failed-receipt" {
			close(failInbox)
		}
		waitForCond(t, "failed receipt or eviction scheduled replay", func() bool {
			stream.mu.Lock()
			defer stream.mu.Unlock()
			return stream.snapshotTimer != nil
		})
		stream.requestSnapshot(0)
	}
	waitForFileContains(t, inputPath, "recovered cursor mail")
	waitForCond(t, "applied replay checkpoint", func() bool {
		position, _ := readWakeCursor(path)
		return position == "control-position"
	})
	wantFetches := int32(2)
	if mode == "eviction" {
		wantFetches = 1
	}
	if resumed.Load() == 0 || inboxCalls.Load() != wantFetches {
		t.Fatalf("replay attempts=%d, mail fetches=%d, want %d fetches", resumed.Load(), inboxCalls.Load(), wantFetches)
	}
	input, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(input), "recovered cursor mail"); got != 1 {
		t.Fatalf("recovered mail presentations=%d; want one", got)
	}
	if mode != "eviction" {
		for _, text := range []string{"second-cursor-event", "interrupt"} {
			if got, want := strings.Count(string(input), text), strings.Count(string(before), text); got != want {
				t.Fatalf("replay presented %q again: got %d occurrences, want %d", text, got, want)
			}
		}
	}
}

func TestBrokerCursorLegacyWorkerOmitsAfter(t *testing.T) {
	open := make(chan bool, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		open <- r.URL.Query().Has("after")
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, sseEvent("connected", "{}"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	framework := writeFakeNode(t, "#!/bin/sh\nprintf '{\"type\":\"status\",\"ready\":true}\\n'\nwhile IFS= read -r line; do :; done\n")
	broker, cancel, reg, path := cursorBrokerFixture(t, root, server.URL, framework)
	defer cancel()
	waitForInstance(t, broker, reg.Home, func(inst InstanceStatus) bool { return inst.ChannelCore.Running })
	select {
	case after := <-open:
		if after {
			t.Fatal("old worker caused a cursor-mode open")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old worker never opened the legacy stream")
	}
	binding := reg.ReceiveBindings()[0]
	key, err := bindingKey(binding.IdentityHome, binding.TeamID)
	if err != nil {
		t.Fatal(err)
	}
	broker.mu.Lock()
	stream := broker.streams[key]
	broker.mu.Unlock()
	waitForCond(t, "legacy transport connected", func() bool {
		return stream.snapshot().Phase == string(StreamLive)
	})
	stream.requestSnapshot(0)
	select {
	case after := <-open:
		if after {
			t.Fatal("old worker's ready status enabled cursor mode on reconnect")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("legacy worker stream did not reopen")
	}
	if got, err := readWakeCursor(path); err != nil || got != "" {
		t.Fatalf("legacy stream created a cursor: %q, %v", got, err)
	}
}

func cursorBrokerFixture(t *testing.T, root, baseURL string, framework frameworkbundle.Framework) (*Broker, context.CancelFunc, Registration, string) {
	t.Helper()
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := awid.New(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	grantHome := writeGrantHome(t, root, baseURL, []string{"events.read", "mail.read", "mail.send"})
	reg := Registration{Home: filepath.Join(root, "terminal"), IdentityHome: grantHome, Delivery: DeliverySession}
	if err := os.Mkdir(reg.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	source := CursorStream{
		Identity: "fixture-identity", Team: "backend:acme.com", Service: baseURL,
		Open: func(ctx context.Context, deadline time.Time, after *string) (awid.EventSource, error) {
			if after == nil {
				return client.EventStream(ctx, deadline)
			}
			return client.EventStreamAfter(ctx, deadline, *after)
		},
	}
	broker, cancel := liveBroker(t, Config{
		Framework: framework, Store: store, Session: session.NewFake(session.Inspection{}),
		ChannelCore: NewChannelCoreRunner(store), PinStorePath: testPinStore(t),
		OpenCursorStream: func(context.Context, string, string) (CursorStream, error) { return source, nil },
	})
	if err := broker.Register(reg); err != nil {
		t.Fatal(err)
	}
	broker.mu.Lock()
	registered := broker.instances[HomeKey(reg.Home)].registrationSnapshot()
	broker.mu.Unlock()
	return broker, cancel, registered, wakeCursorFile(store.Dir(), grantHome, source)
}

func TestWakeCursorAtomicCrashKeepsLastAppliedPosition(t *testing.T) {
	if path := os.Getenv("AWEB_TEST_CURSOR_CRASH"); path != "" {
		wakeBeforeCommit = func(string) { os.Exit(71) }
		if err := writeWakeCursor(path, "next"); err != nil {
			os.Exit(72)
		}
		os.Exit(73)
	}

	path := filepath.Join(t.TempDir(), "event-cursors", "cursor")
	if err := writeWakeCursor(path, "previous"); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestWakeCursorAtomicCrashKeepsLastAppliedPosition$")
	cmd.Env = append(os.Environ(), "AWEB_TEST_CURSOR_CRASH="+path)
	err := cmd.Run()
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 71 {
		t.Fatalf("writer did not stop before the rename: %v", err)
	}
	if got, err := readWakeCursor(path); err != nil || got != "previous" {
		t.Fatalf("after crash got %q, %v; want previous", got, err)
	}
}

func TestWakeCursorChildInputEvictionKeepsSnapshotPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "event-cursors", "cursor")
	if err := writeWakeCursor(path, "previous"); err != nil {
		t.Fatal(err)
	}
	retry := make(chan struct{}, 1)
	attempt, err := newWakeCursorAttempt(context.Background(), path, func() { retry <- struct{}{} }, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer attempt.close()

	binding := ReceiveIdentity{IdentityHome: t.TempDir(), TeamID: "fixture"}
	child := ChannelCoreChild{in: make(chan childLine, 1)}
	first := attempt.enqueue("", 1)
	child.offerWithReceipt(binding, awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "first"}, first)
	later := attempt.enqueue("", 1)
	child.offerWithReceipt(binding, awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "later"}, later)
	attempt.enqueue("reset", 0)

	select {
	case <-retry:
	default:
		t.Fatal("child input queue eviction did not request replay")
	}
	receipts := workerReceipts{pending: make(map[uint64]workerReceipt)}
	ticket := receipts.add(<-child.in)
	receipts.accept(bindingID(binding), ticket, "applied")
	if got, err := readWakeCursor(path); err != nil || got != "previous" {
		t.Fatalf("end of snapshot crossed the evicted first frame: %q, %v", got, err)
	}
}
