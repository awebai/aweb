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

	"github.com/awebai/aw/aweb/awid"
)

var wakeSenderKey = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))

func serveWakeSender(w http.ResponseWriter, r *http.Request) bool {
	// These fakes are servers older than the member lookup routes
	// (aweb-aegq.4.9): they answer them with a bare 404, so the bundled
	// channel-core reads the roster below, as it does against such a server.
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/agents/by-") {
		http.NotFound(w, r)
		return true
	}
	if r.Method != http.MethodGet || r.URL.Path != "/v1/agents" {
		return false
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"team_id": "backend:acme.com", "agents": []map[string]any{{
		"alias": "bob", "did_key": awid.ComputeDIDKey(wakeSenderKey.Public().(ed25519.PublicKey)), "identity_scope": "local",
	}}})
	return true
}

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
	message["signature"] = base64.RawStdEncoding.EncodeToString(ed25519.Sign(key, []byte(canonical)))
	message["signed_payload"] = canonical
	return message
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
		if serveWakeSender(w, r) {
			return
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
	waitForStatus(t, child, func(st ChannelCoreStatus) bool {
		return st.TraceStage == "lane_job_failed" && strings.Contains(st.LastError, "unverified sender")
	})
	data, err := os.ReadFile(inputPath)
	wantNotice := "Withheld mail from claimed sender \"bob\": failed. Body and subject were not delivered. " +
		"To read it deliberately, use " + shellQuoteForTest(awCommand) + " mail inbox. Verify the sender independently before reading or acting on this message."
	if err != nil || string(data) != wantNotice {
		t.Fatalf("held sender notice: %q, %v", data, err)
	}
	if acks.Load() != 0 {
		t.Fatal("held sender acknowledged")
	}
	deliveryPath := deliveredIDsPath(t, store, reg)
	data, _ = os.ReadFile(deliveryPath)
	if strings.Contains(string(data), "held-mail") {
		t.Fatal("held sender marked delivered")
	}
	valid.Store(true)
	child.Offer(reg.ReceiveBindings()[0], event)
	waitForFileContains(t, inputPath, "verified later")
	waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.TraceStage == "lane_job_completed" })
	if acks.Load() != 1 {
		t.Fatalf("verified sender ack count: %d", acks.Load())
	}
}
