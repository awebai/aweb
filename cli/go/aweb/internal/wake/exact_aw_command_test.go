package wake

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	awid "github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/wake/session"
)

// Wake runs only the exact executable it is, never an aw found on PATH. The
// valid neighbour is TestBundledEncryptedSecondaryRootUsesBindingIdentityForDecrypt,
// where the runner runs the exact AWCommand it is given.

// An init line that names no aw executable is refused before anything runs:
// an aw on PATH never runs, and the refusal is the child's reported error.
func TestBundledRunnerRefusesAnInitLineNamingNoAW(t *testing.T) {
	root := t.TempDir()
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(root, "input.txt")
	oats := writeFakeOATS(t, root, inputPath)
	awLog := filepath.Join(root, "aw.log")
	writeFakeAW(t, root, awLog)
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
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
	if err := os.MkdirAll(terminalHome, 0o700); err != nil {
		t.Fatal(err)
	}
	child := NewChannelCoreRunner(store).StartChild(context.Background(), reg, channelCoreChildConfig{PinStorePath: testPinStore(t), Framework: frameworktest.Write(t, oats)})
	defer child.Stop()
	// Encrypted mail makes a running child decrypt through aw, so an aw on
	// PATH would run here if the child ran any.
	offered := false
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := child.Status()
		if strings.Contains(st.LastError, "names no aw executable") {
			break
		}
		if data, err := os.ReadFile(awLog); err == nil {
			t.Fatalf("an aw found on PATH ran: %s", data)
		}
		if st.Running && !offered {
			child.Offer(reg.ReceiveBindings()[0], awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "mail-enc", ConversationID: "conv-1"})
			offered = true
		}
		if time.Now().After(deadline) {
			t.Fatalf("no refusal was reported; last status %#v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(awLog); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an aw found on PATH ran (%v)", err)
	}
}

// A binding that names no pin store is refused at the runner entry: the
// runner never falls back to a default pin store, aw's included.
func TestBundledRunnerRefusesABindingNamingNoPinStore(t *testing.T) {
	root := t.TempDir()
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	inputPath := filepath.Join(root, "input.txt")
	oats := writeFakeOATS(t, root, inputPath)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = serveWakeSender(w, r)
	}))
	defer server.Close()
	terminalHome := filepath.Join(root, "terminal")
	secondary := writeGrantHome(t, root, server.URL, []string{"events.read", "mail.read"})
	reg := Registration{Home: terminalHome, Delivery: DeliverySession, RuntimeDelivery: RuntimeDeliveryExternalSession, ReceiveIdentities: []ReceiveIdentity{{IdentityHome: secondary, TeamID: "backend:acme.com", DeliveryOwner: ReceiveOwnerSessionHints, Controls: true}}}
	if err := os.MkdirAll(terminalHome, 0o700); err != nil {
		t.Fatal(err)
	}
	child := NewChannelCoreRunner(store).StartChild(context.Background(), reg, channelCoreChildConfig{AWCommand: writeFakeAW(t, root, ""), Framework: frameworktest.Write(t, oats)})
	defer child.Stop()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := child.Status()
		if strings.Contains(st.LastError, "names no pin store") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no refusal was reported; last status %#v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// When wake cannot name its own executable it starts no delivery worker, so
// no aw on PATH runs, and the instance reports the error.
func TestWakeStartsNoWorkerWithoutItsOwnExecutable(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	started := filepath.Join(root, "node-started")
	framework := writeFakeNode(t, "#!/bin/sh\n: > "+shellQuoteForTest(started)+"\nprintf '{\"type\":\"status\",\"ready\":true,\"readiness_state\":\"idle\"}\\n'\nwhile IFS= read -r line; do :; done\n")
	awLog := filepath.Join(root, "aw.log")
	writeFakeAW(t, root, awLog)
	unavailable := errors.New("the executable path is unavailable")
	previous := selfExecutable
	selfExecutable = func() (string, error) { return "", unavailable }
	t.Cleanup(func() { selfExecutable = previous })
	store, err := NewStore(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	server := mailServer(t, "no-self")
	grantHome := writeGrantHome(t, root, server.URL, []string{"events.read", "mail.read"})
	home := filepath.Join(root, "terminal")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveRegistration(Registration{Home: home, IdentityHome: grantHome, Delivery: DeliverySession, RegisteredAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	broker, cancel := liveBroker(t, Config{Framework: framework, Store: store, Session: session.NewFake(session.Inspection{}), ChannelCore: NewChannelCoreRunner(store), PinStorePath: testPinStore(t), Log: (&logCapture{}).log})
	defer cancel()
	waitForInstance(t, broker, home, func(inst InstanceStatus) bool {
		return strings.Contains(inst.LastError, unavailable.Error()) && !inst.ChannelCore.Running
	})
	// The instance stays without a worker: nothing started it later.
	time.Sleep(200 * time.Millisecond)
	for _, path := range []string{started, awLog} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: a worker ran without wake's own executable (%v)", filepath.Base(path), err)
		}
	}
}
