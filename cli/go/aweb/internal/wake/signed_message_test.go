package wake

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

var wakeSenderKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

// signedWakeMessage signs the message as mail or chat from the wake sender.
func signedWakeMessage(t *testing.T, kind string, message map[string]any) map[string]any {
	t.Helper()
	return signedMessageFrom(t, wakeSenderKey, kind, message)
}

// signedMessageFrom signs the message as mail or chat with the sender's key. A
// message signer always signs type, subject and body.
func signedMessageFrom(t *testing.T, key ed25519.PrivateKey, kind string, message map[string]any) map[string]any {
	t.Helper()
	payload := map[string]any{
		"type": kind, "subject": "", "body": "",
		"from": "bob", "from_did": awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)),
	}
	for _, field := range []string{"message_id", "conversation_id", "subject", "body"} {
		if value, ok := message[field]; ok {
			payload[field] = value
		}
	}
	payload["timestamp"] = "2026-01-01T00:00:00Z"
	canonical, err := awid.CanonicalJSONValue(payload)
	if err != nil {
		t.Fatal(err)
	}
	message["from_did"] = payload["from_did"]
	// The service's member row for the sender, as it comes with every message.
	message["sender_membership"] = map[string]any{
		"team_id": "backend:acme.com", "state": "active", "member_did_aw": nil, "member_did_key": payload["from_did"], "member_alias": "bob",
	}
	message["signature"] = base64.RawStdEncoding.EncodeToString(ed25519.Sign(key, []byte(canonical)))
	message["signed_payload"] = canonical
	return message
}

// waitForHeldLine waits for the one line that tells the agent what waits, and
// checks that nothing of a message is in it.
func waitForHeldLine(t *testing.T, inputPath, what, awCommand string) {
	t.Helper()
	want := "[aweb] Messages wait that were not shown: " + what + ". To list them: " + shellQuoteForTest(awCommand) + " mail inbox"
	deadline := time.Now().Add(20 * time.Second)
	for {
		data, err := os.ReadFile(inputPath)
		if string(data) == want {
			return
		}
		if len(data) > 0 || time.Now().After(deadline) {
			t.Fatalf("typed %q, %v; want %q", data, err, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestBundledHoldsInvalidSenderUntilVerified(t *testing.T) {
	root := t.TempDir()
	store, _ := NewStore(filepath.Join(root, "state"))
	inputPath := filepath.Join(root, "input.txt")
	var valid atomic.Bool
	var acks atomic.Int32
	// The worker's requests are sent as the broker's own.
	previous := awid.DefaultUserAgent()
	awid.SetDefaultUserAgent("aweb-wake/9.9.9 (test/arch)")
	t.Cleanup(func() { awid.SetDefaultUserAgent(previous) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if agent := r.Header.Get("User-Agent"); agent != "aweb-wake/9.9.9 (test/arch)" {
			t.Errorf("the worker's %s %s was sent as %q", r.Method, r.URL.Path, agent)
		}
		if r.Method == http.MethodPost {
			acks.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
			return
		}
		message := signedWakeMessage(t, "mail", map[string]any{"message_id": "held-mail", "from_alias": "bob", "body": "verified later", "created_at": "2026-01-01T00:00:00Z"})
		if !valid.Load() {
			message["signature"] = base64.RawStdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{message}})
	}))
	defer server.Close()
	identity := writeGrantHome(t, root, server.URL, []string{"events.read", "mail.read", "mail.send"})
	reg := Registration{Home: root, IdentityHome: identity, Delivery: DeliverySession}
	awCommand := writeFakeAW(t, root, "")
	child := NewChannelCoreRunner(store).StartChild(context.Background(), reg, channelCoreChildConfig{PinStorePath: testPinStore(t), Framework: frameworktest.Write(t, writeFakeOATS(t, root, inputPath)), AWCommand: awCommand})
	defer child.Stop()
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.Running })
	event := awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "held-mail"}
	child.Offer(reg.ReceiveBindings()[0], event)
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.TraceStage == "lane_job_completed" })
	waitForHeldLine(t, inputPath, "1 refused (the sender is contradicted, or the text cannot be opened)", awCommand)
	if acks.Load() != 0 {
		t.Fatal("held sender acknowledged")
	}
	deliveryPath := deliveredIDsPath(t, store, reg)
	if data, _ := os.ReadFile(deliveryPath); strings.Count(string(data), "held-mail") != strings.Count(string(data), "held:[") {
		t.Fatalf("held sender marked delivered: %s", data)
	}
	valid.Store(true)
	child.Offer(reg.ReceiveBindings()[0], event)
	waitForFileContains(t, inputPath, "verified later")
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.TraceStage == "lane_job_completed" })
	if acks.Load() != 1 {
		t.Fatalf("verified sender ack count: %d", acks.Load())
	}
}

// A server older than the member key sends a member row without it. Its roster
// names the key, which is not enough: the roster says nothing of the standing of
// the member's certificate. The wake holds the message, says so in one line, and
// leaves it unread; it comes when the row names the key.
func TestBundledHoldsASenderWhoseRowNamesNoKey(t *testing.T) {
	root := t.TempDir()
	store, _ := NewStore(filepath.Join(root, "state"))
	inputPath := filepath.Join(root, "input.txt")
	var upgraded atomic.Bool
	var acks atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			acks.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/agents/by-") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/v1/agents" {
			_ = json.NewEncoder(w).Encode(map[string]any{"team_id": "backend:acme.com", "agents": []map[string]any{{
				"alias": "bob", "did_key": awid.ComputeDIDKey(wakeSenderKey.Public().(ed25519.PublicKey)), "identity_scope": "local",
			}}})
			return
		}
		message := signedWakeMessage(t, "mail", map[string]any{"message_id": "older-mail", "from_alias": "bob", "body": "from an older server", "created_at": "2026-01-01T00:00:00Z"})
		if !upgraded.Load() {
			row := message["sender_membership"].(map[string]any)
			delete(row, "member_did_key")
			delete(row, "member_alias")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": []map[string]any{message}})
	}))
	defer server.Close()
	identity := writeGrantHome(t, root, server.URL, []string{"events.read", "mail.read", "mail.send"})
	reg := Registration{Home: root, IdentityHome: identity, Delivery: DeliverySession}
	awCommand := writeFakeAW(t, root, "")
	child := NewChannelCoreRunner(store).StartChild(context.Background(), reg, channelCoreChildConfig{PinStorePath: testPinStore(t), Framework: frameworktest.Write(t, writeFakeOATS(t, root, inputPath)), AWCommand: awCommand})
	defer child.Stop()
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.Running })
	event := awid.AgentEvent{Type: awid.AgentEventActionableMail, MessageID: "older-mail"}
	child.Offer(reg.ReceiveBindings()[0], event)
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.TraceStage == "lane_job_completed" })
	waitForHeldLine(t, inputPath, "1 whose sender cannot be checked now (tried again by itself)", awCommand)
	if delivered, _ := os.ReadFile(deliveredIDsPath(t, store, reg)); acks.Load() != 0 || strings.Count(string(delivered), "older-mail") != strings.Count(string(delivered), "held:[") {
		t.Fatalf("a held message was acknowledged %d times; delivered: %s", acks.Load(), delivered)
	}
	upgraded.Store(true)
	child.Offer(reg.ReceiveBindings()[0], event)
	waitForFileContains(t, inputPath, "from an older server")
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.TraceStage == "lane_job_completed" })
	if acks.Load() != 1 {
		t.Fatalf("the verified message was acknowledged %d times", acks.Load())
	}
}
