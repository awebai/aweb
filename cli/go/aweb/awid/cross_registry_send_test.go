package awid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type crossRegistryStubTXT map[string]FederationTXTLookup

func (m crossRegistryStubTXT) LookupFederationTXT(_ context.Context, name string) (FederationTXTLookup, error) {
	if result, ok := m[strings.ToLower(name)]; ok {
		return result, nil
	}
	return FederationTXTLookup{Outcome: "nxdomain"}, nil
}

type crossRegistryFixture struct {
	didAW         string
	initialDIDKey string
	rotatedDIDKey string
	homeRegistry  *httptest.Server
	homeAsked     int
	extOrigin     string
	extAsked      int
	resolver      *ChainResolver
}

func newCrossRegistryFixture(t *testing.T, extMissingAddress bool, tamperKey bool) *crossRegistryFixture {
	t.Helper()
	var identity struct {
		Mapping struct {
			DIDAW         string `json:"did_aw"`
			InitialDIDKey string `json:"initial_did_key"`
			RotatedDIDKey string `json:"rotated_did_key"`
		} `json:"mapping"`
		Entries []struct {
			EntryPayload map[string]interface{} `json:"entry_payload"`
			EntryHash    string                 `json:"entry_hash"`
			Signature    string                 `json:"signature_b64"`
		} `json:"entries"`
	}
	loadFederationVector(t, "identity-log-v1.json", &identity)
	entries := make([]map[string]interface{}, 0, len(identity.Entries))
	for _, item := range identity.Entries {
		entry := item.EntryPayload
		entry["entry_hash"] = item.EntryHash
		entry["signature"] = item.Signature
		entries = append(entries, entry)
	}

	fx := &crossRegistryFixture{
		didAW:         identity.Mapping.DIDAW,
		initialDIDKey: identity.Mapping.InitialDIDKey,
		rotatedDIDKey: identity.Mapping.RotatedDIDKey,
		extOrigin:     "https://ext-registry.example",
	}

	// Stub 1: home registry holds only reyero.io and returns 404 for alpha.example.com.
	fx.homeRegistry = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fx.homeAsked++
		http.NotFound(w, r)
	}))
	t.Cleanup(fx.homeRegistry.Close)

	// Stub 2: external registry discovered via strict _awid DNS TXT for alpha.example.com.
	keyDID := identity.Mapping.RotatedDIDKey
	if tamperKey {
		keyDID = identity.Mapping.InitialDIDKey
	}
	extResponses := map[string]interface{}{
		"/v1/namespaces/alpha.example.com": map[string]interface{}{
			"domain": "alpha.example.com", "controller_did": identity.Mapping.InitialDIDKey,
		},
		"/v1/namespaces/alpha.example.com/addresses/alice": map[string]interface{}{
			"address_id": "addr-alpha-alice", "domain": "alpha.example.com", "name": "alice",
			"did_aw": identity.Mapping.DIDAW, "current_did_key": identity.Mapping.RotatedDIDKey,
			"delivery": map[string]interface{}{"origin": "https://aweb-alpha.example"},
		},
		"/key": map[string]interface{}{
			"did_aw": identity.Mapping.DIDAW, "current_did_key": keyDID,
			"log_head": entries[len(entries)-1], "status": "OK_DEGRADED",
		},
		"/log": entries,
	}
	extHTTP := &http.Client{Transport: strictRoundTrip(func(req *http.Request) (*http.Response, error) {
		fx.extAsked++
		if extMissingAddress && strings.Contains(req.URL.Path, "/addresses/") {
			return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
		}
		key := req.URL.Path
		if strings.HasSuffix(key, "/key") {
			key = "/key"
		} else if strings.HasSuffix(key, "/log") {
			key = "/log"
		}
		body, ok := extResponses[key]
		if !ok {
			return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: req}, nil
		}
		raw, _ := json.Marshal(body)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), Request: req}, nil
	})}

	dns := crossRegistryStubTXT{
		"_awid.alpha.example.com": {
			Outcome: "record",
			Records: []string{"awid=v1; controller=" + identity.Mapping.InitialDIDKey + "; registry=" + fx.extOrigin + ";"},
		},
	}

	homeResolver := NewRegistryResolver(fx.homeRegistry.Client(), nil)
	if err := homeResolver.TrustRegistryOrigin(fx.homeRegistry.URL); err != nil {
		t.Fatal(err)
	}
	if err := homeResolver.SetFallbackRegistryURL(fx.homeRegistry.URL); err != nil {
		t.Fatal(err)
	}

	fx.resolver = &ChainResolver{
		Registry: homeResolver,
		External: &StrictFederationExternalResolver{
			TXTResolver:  dns,
			HostResolver: &strictTestHosts{},
			HTTPFactory:  func(_ string, _ []string, _ int64) (*http.Client, error) { return extHTTP, nil },
		},
	}
	return fx
}

func TestCrossRegistryMailSendBindsToDIDAndToStableID(t *testing.T) {
	fx := newCrossRegistryFixture(t, false, false)

	var posted map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/messages" && r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
				t.Errorf("decode mail post: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"message_id":"m-1","status":"delivered","delivered_at":"2026-12-18T00:00:00Z"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	senderDID := ComputeDIDKey(pub)
	c, err := NewWithIdentity(server.URL, priv, senderDID)
	if err != nil {
		t.Fatal(err)
	}
	// Local-seat agent: requireRecipientBinding is false (just like reyero.io seats).
	c.SetRequireRecipientBindingForDirectAddresses(false)
	c.SetResolver(fx.resolver)

	_, err = c.SendMessage(context.Background(), &SendMessageRequest{
		ToAddress: "alpha.example.com/alice",
		Subject:   "Hello across registries",
		Body:      "Cross-registry test body",
	})
	if err != nil {
		t.Fatalf("SendMessage failed: %v", err)
	}
	if fx.homeAsked == 0 || fx.extAsked == 0 {
		t.Fatalf("expected both home (%d) and external (%d) registries to be asked", fx.homeAsked, fx.extAsked)
	}
	if posted["to_did"] != fx.rotatedDIDKey {
		t.Fatalf("to_did = %v, want %q", posted["to_did"], fx.rotatedDIDKey)
	}
	if posted["to_stable_id"] != fx.didAW {
		t.Fatalf("to_stable_id = %v, want %q", posted["to_stable_id"], fx.didAW)
	}
	signedRaw, _ := posted["signed_payload"].(string)
	var signed map[string]any
	if err := json.Unmarshal([]byte(signedRaw), &signed); err != nil {
		t.Fatalf("parse signed_payload %q: %v", signedRaw, err)
	}
	if signed["to_did"] != fx.rotatedDIDKey || signed["to_stable_id"] != fx.didAW {
		t.Fatalf("signed_payload binding = (to_did=%v, to_stable_id=%v), want (%q, %q)", signed["to_did"], signed["to_stable_id"], fx.rotatedDIDKey, fx.didAW)
	}
}

func TestCrossRegistryChatSendBindsToDIDAndToStableID(t *testing.T) {
	fx := newCrossRegistryFixture(t, false, false)

	var posted map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/chat/sessions" && r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
				t.Errorf("decode chat post: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"session_id":"s-1","message_id":"m-1","participants":[],"sse_url":"/v1/chat/sessions/s-1/stream","targets_connected":[],"targets_left":[]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewWithIdentity(server.URL, priv, ComputeDIDKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	c.SetRequireRecipientBindingForDirectAddresses(false)
	c.SetResolver(fx.resolver)

	_, err = c.ChatCreateSession(context.Background(), &ChatCreateSessionRequest{
		ToAddresses: []string{"alpha.example.com/alice"},
		Message:     "Hello chat across registries",
	})
	if err != nil {
		t.Fatalf("ChatCreateSession failed: %v", err)
	}
	signedRaw, _ := posted["signed_payload"].(string)
	var signed map[string]any
	if err := json.Unmarshal([]byte(signedRaw), &signed); err != nil {
		t.Fatalf("parse signed_payload %q: %v", signedRaw, err)
	}
	if signed["to_did"] != fx.rotatedDIDKey || signed["to_stable_id"] != fx.didAW {
		t.Fatalf("chat signed_payload binding = (to_did=%v, to_stable_id=%v), want (%q, %q)", signed["to_did"], signed["to_stable_id"], fx.rotatedDIDKey, fx.didAW)
	}
}

func TestCrossRegistryRefusesBeforeSendWhenNoRegistryHoldsAddress(t *testing.T) {
	fx := newCrossRegistryFixture(t, true, false)

	postCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		postCount++
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer server.Close()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewWithIdentity(server.URL, priv, ComputeDIDKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	c.SetRequireRecipientBindingForDirectAddresses(false)
	c.SetResolver(fx.resolver)

	_, err = c.SendMessage(context.Background(), &SendMessageRequest{
		ToAddress: "alpha.example.com/nobody",
		Subject:   "Should fail",
		Body:      "Never sent",
	})
	if err == nil {
		t.Fatalf("expected error when no registry holds address")
	}
	if postCount != 0 {
		t.Fatalf("postCount = %d, want 0 (nothing sent)", postCount)
	}
	var crossErr *CrossRegistryNotFoundError
	if !errors.As(err, &crossErr) {
		t.Fatalf("expected CrossRegistryNotFoundError, got %T: %v", err, err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "alpha.example.com/nobody") ||
		!strings.Contains(msg, fx.homeRegistry.URL) ||
		!strings.Contains(msg, fx.extOrigin) ||
		!strings.Contains(msg, "Nothing was sent") {
		t.Fatalf("error = %q, want address, both registries, and Nothing was sent", msg)
	}
}

func TestCrossRegistryRefusesBeforeSendWhenExternalKeyMismatches(t *testing.T) {
	fx := newCrossRegistryFixture(t, false, true)

	postCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		postCount++
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer server.Close()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewWithIdentity(server.URL, priv, ComputeDIDKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	c.SetRequireRecipientBindingForDirectAddresses(false)
	c.SetResolver(fx.resolver)

	_, err = c.SendMessage(context.Background(), &SendMessageRequest{
		ToAddress: "alpha.example.com/alice",
		Subject:   "Tampered key",
		Body:      "Never sent",
	})
	if err == nil {
		t.Fatalf("expected error on mismatched external key")
	}
	if postCount != 0 {
		t.Fatalf("postCount = %d, want 0", postCount)
	}
	if !strings.Contains(err.Error(), "sender_current_key_mismatch") ||
		!strings.Contains(err.Error(), "could not be checked") {
		t.Fatalf("error = %q, want 'could not be checked' with sender_current_key_mismatch", err.Error())
	}
}

func TestCrossRegistryRefusesWithOutageReasonWhenExternalDiscoveryFails(t *testing.T) {
	fx := newCrossRegistryFixture(t, false, false)
	fx.resolver.External.TXTResolver = crossRegistryStubTXT{
		"_awid.alpha.example.com": {Outcome: "error"},
	}

	postCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		postCount++
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer server.Close()

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewWithIdentity(server.URL, priv, ComputeDIDKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	c.SetRequireRecipientBindingForDirectAddresses(false)
	c.SetResolver(fx.resolver)

	_, err = c.SendMessage(context.Background(), &SendMessageRequest{
		ToAddress: "alpha.example.com/alice",
		Subject:   "DNS failure",
		Body:      "Never sent",
	})
	if err == nil {
		t.Fatalf("expected error on DNS outage")
	}
	if postCount != 0 {
		t.Fatalf("postCount = %d, want 0", postCount)
	}
	msg := err.Error()
	if !strings.Contains(msg, "could not be checked") || strings.Contains(msg, "no registry holds") {
		t.Fatalf("error = %q, want 'could not be checked' (not 'no registry holds')", msg)
	}
}

func TestCrossRegistryInboundPinnedOldKeyStaysVerificationStale(t *testing.T) {
	fx := newCrossRegistryFixture(t, false, false)

	// Generate a key pair and pin alpha.example.com/alice to it as an older key,
	// while the external registry reports a different (rotated) current key.
	oldPub, oldPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDID := ComputeDIDKey(oldPub)

	_, recvPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recvPub := recvPriv.Public().(ed25519.PublicKey)
	recvDID := ComputeDIDKey(recvPub)

	env := &MessageEnvelope{
		From:      "alpha.example.com/alice",
		FromDID:   oldDID,
		To:        "reyero.io/weasley",
		ToDID:     recvDID,
		Type:      "mail",
		Subject:   "Hi",
		Body:      "Signed with old key",
		Timestamp: "2026-12-18T12:00:00Z",
		MessageID: "11111111-2222-3333-4444-555555555555",
	}
	sig, err := SignMessage(oldPriv, env)
	if err != nil {
		t.Fatal(err)
	}
	inboxBody, _ := json.Marshal(map[string]any{
		"messages": []map[string]any{{
			"message_id":     env.MessageID,
			"from_alias":     "alice",
			"from_address":   env.From,
			"from_did":       env.FromDID,
			"to_did":         env.ToDID,
			"subject":        env.Subject,
			"body":           env.Body,
			"signature":      sig,
			"signing_key_id": oldDID,
			"signed_payload": CanonicalJSON(env),
			"created_at":     env.Timestamp,
		}},
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/messages/inbox" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(inboxBody)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	for _, withExternal := range []bool{false, true} {
		name := "without_external"
		if withExternal {
			name = "with_external"
		}
		t.Run(name, func(t *testing.T) {
			pins := NewPinStore()
			pins.StorePin(oldDID, "alpha.example.com/alice", "", "")

			resolver := &ChainResolver{
				Registry: fx.resolver.Registry,
				Pin:      &PinResolver{Store: pins},
			}
			if withExternal {
				resolver.External = fx.resolver.External
			}

			c, err := NewWithIdentity(server.URL, recvPriv, recvDID)
			if err != nil {
				t.Fatal(err)
			}
			c.SetPinStore(pins, "")
			c.SetResolver(resolver)

			resp, err := c.Inbox(context.Background(), InboxParams{})
			if err != nil {
				t.Fatalf("Inbox failed: %v", err)
			}
			if len(resp.Messages) != 1 {
				t.Fatalf("len(messages) = %d, want 1", len(resp.Messages))
			}
			if got := resp.Messages[0].VerificationStatus; got != VerificationStale {
				t.Fatalf("withExternal=%v: status = %q, want %q", withExternal, got, VerificationStale)
			}
		})
	}
}
