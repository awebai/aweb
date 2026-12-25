package awid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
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
		if req.Header.Get("Cache-Control") != "no-cache" {
			t.Errorf("strict recipient read of %s did not require cache revalidation", req.URL.Path)
		}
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
	if fx.homeAsked != 0 || fx.extAsked == 0 {
		t.Fatalf("expected only the independently selected registry to be asked (home %d, external %d)", fx.homeAsked, fx.extAsked)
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

func TestCrossRegistryChatCreateBindsToDIDAndToStableID(t *testing.T) {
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

func TestCrossRegistryChatSendBindsSingleAddressOnly(t *testing.T) {
	for _, addresses := range [][]string{
		{"alpha.example.com/alice"},
		{"alpha.example.com/alice", "alpha.example.com/bob"},
	} {
		t.Run(strings.Join(addresses, ","), func(t *testing.T) {
			fx := newCrossRegistryFixture(t, false, false)
			const sender = "reyero.io/weasley"
			var posted ChatSendMessageRequest
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/chat/sessions":
					_ = json.NewEncoder(w).Encode(ChatListSessionsResponse{Sessions: []ChatSessionItem{{
						SessionID: "session", ParticipantAddresses: append([]string{sender}, addresses...),
					}}})
				case "/v1/chat/sessions/session/messages":
					if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
						t.Errorf("decode chat: %v", err)
					}
					_ = json.NewEncoder(w).Encode(ChatSendMessageResponse{MessageID: "message", Delivered: true})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			pub, priv, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			client, err := NewWithIdentity(server.URL, priv, ComputeDIDKey(pub))
			if err != nil {
				t.Fatal(err)
			}
			client.SetAddress(sender)
			client.SetResolver(fx.resolver)
			client.SetRequireRecipientBindingForDirectAddresses(true)
			if _, err := client.ChatSendMessage(context.Background(), "session", &ChatSendMessageRequest{Body: "hello"}); err != nil {
				t.Fatal(err)
			}
			var signed MessageEnvelope
			if err := json.Unmarshal([]byte(posted.SignedPayload), &signed); err != nil {
				t.Fatal(err)
			}
			if signed.To != strings.Join(addresses, ",") {
				t.Fatalf("signed target = %q, want %v", signed.To, addresses)
			}
			if len(addresses) == 1 {
				if signed.ToDID != fx.rotatedDIDKey || signed.ToStableID != fx.didAW || fx.extAsked == 0 {
					t.Fatalf("single-address binding = %q/%q, authoritative reads = %d", signed.ToStableID, signed.ToDID, fx.extAsked)
				}
			} else if signed.ToDID != "" || signed.ToStableID != "" || fx.extAsked != 0 {
				t.Fatalf("multi-address binding = %q/%q, authoritative reads = %d", signed.ToStableID, signed.ToDID, fx.extAsked)
			}
		})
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
	c.SetRequireRecipientBindingForDirectAddresses(true)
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
		strings.Contains(msg, fx.homeRegistry.URL) ||
		!strings.Contains(msg, fx.extOrigin) ||
		!strings.Contains(msg, "Nothing was sent") {
		t.Fatalf("error = %q, want address, only the authoritative registry, and Nothing was sent", msg)
	}
	// A person has no address outside the teams that admit them (spec
	// Appendix F): the refusal says so, and how to write to them instead
	// (walk 0.1.4; Protocol 8ac4283a).
	if !strings.HasPrefix(msg, `No one has the address "alpha.example.com/nobody" (asked: `) ||
		!strings.HasSuffix(msg, "). A person has no address outside the teams that admit them: to write to them, be in a team with them (aweb team invite). Nothing was sent") {
		t.Fatalf("error = %q, want the words for an address no one has", msg)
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
	c.SetRequireRecipientBindingForDirectAddresses(true)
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
	c.SetRequireRecipientBindingForDirectAddresses(true)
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

func TestCrossRegistryRecipientDoesNotTrustHomeSuccess(t *testing.T) {
	fx := newCrossRegistryFixture(t, false, false)
	staleReads := 0
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		staleReads++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"did_aw": fx.didAW, "current_did_key": fx.initialDIDKey, "status": "OK_DEGRADED",
		})
	}))
	defer home.Close()
	if err := fx.resolver.Registry.TrustRegistryOrigin(home.URL); err != nil {
		t.Fatal(err)
	}
	if err := fx.resolver.Registry.SetFallbackRegistryURL(home.URL); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const address = "alpha.example.com/alice"
	stale, err := fx.resolver.Resolve(ctx, address)
	if err != nil || stale.DID != fx.initialDIDKey {
		t.Fatalf("ordinary lookup should return the old home record in this fixture: %+v, %v", stale, err)
	}
	before := staleReads
	for _, sameTeam := range []bool{false, true} {
		if sameTeam {
			fx.resolver.Team = &TeamRosterResolver{TeamID: "builders:alpha.example.com"}
		}
		current, err := fx.resolver.ResolveRecipient(ctx, address)
		if err != nil || current.DID != fx.rotatedDIDKey || current.StableID != fx.didAW || current.RegistryURL != fx.extOrigin {
			t.Errorf("same team namespace = %v: recipient lookup should use current authoritative evidence: %+v, %v", sameTeam, current, err)
		}
	}
	if staleReads != before || fx.extAsked == 0 {
		t.Fatalf("home reads after ordinary lookup = %d, authoritative reads = %d", staleReads-before, fx.extAsked)
	}
}

func TestCrossRegistryMailContinuationKeepsStoredAddressRoute(t *testing.T) {
	fx := newCrossRegistryFixture(t, false, false)
	client := &Client{resolver: fx.resolver}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.signingKey, client.did = priv, ComputeDIDKey(pub)
	_, err = client.signEnvelope(context.Background(), &MessageEnvelope{
		Type: "mail", To: "alpha.example.com/alice", ConversationID: "saved", AllowStoredRouteGlobalBinding: true,
	})
	if err != nil || fx.homeAsked != 1 || fx.extAsked != 0 {
		t.Fatalf("stored route: ordinary reads = %d, strict reads = %d, error = %v", fx.homeAsked, fx.extAsked, err)
	}
}

func TestCrossRegistryRecipientDistinguishesAddressAndKeyFailures(t *testing.T) {
	for _, tc := range []struct {
		name, suffix, reason string
		status               int
		notFound             bool
	}{
		{"missing address", "/addresses/alice", "recipient_identity_not_found", http.StatusNotFound, true},
		{"missing namespace", "/namespaces/alpha.example.com", "sender_identity_unverifiable", http.StatusNotFound, false},
		{"missing key", "/key", "sender_identity_unverifiable", http.StatusNotFound, false},
		{"unavailable key", "/key", "sender_registry_unavailable", http.StatusServiceUnavailable, false},
		{"unavailable log", "/log", "sender_registry_unavailable", http.StatusServiceUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newCrossRegistryFixture(t, false, false)
			factory := fx.resolver.External.HTTPFactory
			fx.resolver.External.HTTPFactory = func(origin string, ips []string, generation int64) (*http.Client, error) {
				client, err := factory(origin, ips, generation)
				if err != nil {
					return nil, err
				}
				transport := client.Transport
				client.Transport = strictRoundTrip(func(req *http.Request) (*http.Response, error) {
					if strings.HasSuffix(req.URL.Path, tc.suffix) {
						return &http.Response{
							StatusCode: tc.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: req,
						}, nil
					}
					return transport.RoundTrip(req)
				})
				return client, nil
			}
			_, err := fx.resolver.ResolveRecipient(context.Background(), "alpha.example.com/alice")
			var failure *CrossRegistryNotFoundError
			if !errors.As(err, &failure) || failure.NotFound != tc.notFound || !IsFederationReason(err, tc.reason) {
				t.Fatalf("lookup failure = %v, want notFound %v with %s", err, tc.notFound, tc.reason)
			}
		})
	}
}

// The registry says no delivery origin for a recipient whose namespace names no
// service. The client still signs to the recipient's key, and the service that
// takes the mail delivers it or refuses the route. An origin that is there must
// be canonical.
func TestCrossRegistryRecipientWithoutDeliveryOriginIsStillBound(t *testing.T) {
	for _, tc := range []struct {
		delivery, reason string
		wrongKey, badLog bool
	}{
		{delivery: `null`},
		{delivery: `{"origin":null,"source":"namespace"}`},
		{delivery: `{"origin":"https://Mail.example.com/","source":"namespace"}`, reason: "sender_registry_protocol_invalid"},
		{delivery: `{"origin":"  ","source":"namespace"}`, reason: "sender_route_missing"},
		{delivery: `null`, wrongKey: true, reason: "sender_current_key_mismatch"},
		{delivery: `null`, badLog: true, reason: "sender_identity_unverifiable"},
	} {
		fx := newCrossRegistryFixture(t, false, tc.wrongKey)
		client, err := fx.resolver.External.HTTPFactory(fx.extOrigin, nil, 1)
		if err != nil {
			t.Fatal(err)
		}
		transport := client.Transport
		client.Transport = strictRoundTrip(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/addresses/alice") {
				body := fmt.Sprintf(`{"domain":"alpha.example.com","name":"alice","did_aw":%q,"current_did_key":%q,"delivery":%s}`, fx.didAW, fx.rotatedDIDKey, tc.delivery)
				return &http.Response{
					StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req,
				}, nil
			}
			if tc.badLog && strings.HasSuffix(req.URL.Path, "/log") {
				return &http.Response{
					StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`[]`)), Request: req,
				}, nil
			}
			return transport.RoundTrip(req)
		})
		got, err := fx.resolver.ResolveRecipient(context.Background(), "alpha.example.com/alice")
		if tc.reason != "" {
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("delivery %s: recipient = %+v, %v; want %s", tc.delivery, got, err, tc.reason)
			}
			continue
		}
		if err != nil || got.DID != fx.rotatedDIDKey || got.StableID != fx.didAW || got.DeliveryOrigin != "" {
			t.Fatalf("delivery %s: recipient = %+v, %v; want its identity with no origin", tc.delivery, got, err)
		}
	}
}

func TestCrossRegistryOptionalBindingRetainsServerRouting(t *testing.T) {
	fx := newCrossRegistryFixture(t, true, false)
	const address = "alpha.example.com/alice"
	var posted map[string]any
	var posts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		posts++
		if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
			t.Errorf("decode mail post: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"detail": "fixture server rejected the address route"})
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
	c.SetResolver(fx.resolver)
	c.SetRequireRecipientBindingForDirectAddresses(false)
	_, err = c.SendMessage(context.Background(), &SendMessageRequest{ToAddress: address, Body: "hello"})
	if posts != 1 || posted["to_address"] != address || err == nil || !strings.Contains(err.Error(), "fixture server rejected the address route") {
		t.Fatalf("server route decision: posts = %d, address = %v, error = %v", posts, posted["to_address"], err)
	}
	var envelope MessageEnvelope
	signed, _ := posted["signed_payload"].(string)
	if err := json.Unmarshal([]byte(signed), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.To != address || envelope.ToDID != "" || envelope.ToStableID != "" {
		t.Fatalf("signed target = %q, binding = %q/%q", envelope.To, envelope.ToStableID, envelope.ToDID)
	}
}

func TestCrossRegistryRecipientUsesConfiguredPinWhenAllowed(t *testing.T) {
	for _, tc := range []struct {
		name, identityDomain, dnsOutcome string
		wantPin                          bool
	}{
		{"own domain ignores DNS", "alpha.example.com", "refused", true},
		{"foreign domain without a record", "home.example.com", "nxdomain", true},
		{"addressless home without a record", "", "nxdomain", true},
		{"temporary discovery failure", "home.example.com", "servfail", false},
		{"DNS timeout", "home.example.com", "timeout", false},
		{"unreachable DNS resolver", "home.example.com", "unreachable", false},
		{"connection refused by DNS transport", "home.example.com", "connection_refused", false},
		{"refused DNS response", "home.example.com", "refused", false},
		{"malformed DNS response", "home.example.com", "malformed", false},
		{"malformed record", "home.example.com", "record", false},
		{"ambiguous records", "home.example.com", "record", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newCrossRegistryFixture(t, false, false)
			const address = "alpha.example.com/alice"
			transport, err := fx.resolver.External.HTTPFactory(fx.extOrigin, nil, 1)
			if err != nil {
				t.Fatal(err)
			}
			pinReads := 0
			pin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				pinReads++
				resp, err := transport.Transport.RoundTrip(req)
				if err != nil {
					t.Errorf("fixture evidence: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				defer resp.Body.Close()
				w.WriteHeader(resp.StatusCode)
				_, _ = io.Copy(w, resp.Body)
			}))
			defer pin.Close()
			if err := fx.resolver.Registry.TrustRegistryOrigin(pin.URL); err != nil {
				t.Fatal(err)
			}
			if tc.identityDomain == "" {
				err = fx.resolver.Registry.SetFallbackRegistryURL(pin.URL)
			} else {
				err = fx.resolver.Registry.SetIdentityRegistryURL(pin.URL, tc.identityDomain)
			}
			if err != nil {
				t.Fatal(err)
			}
			lookup := FederationTXTLookup{Outcome: tc.dnsOutcome}
			if tc.name == "malformed record" {
				lookup.Records = []string{"awid=v1; controller=bad; registry=" + pin.URL}
			}
			if tc.name == "ambiguous records" {
				record := "awid=v1; controller=" + fx.initialDIDKey + "; registry=" + fx.extOrigin
				lookup.Records = []string{record, record}
			}
			fx.resolver.External.TXTResolver = crossRegistryStubTXT{"_awid.alpha.example.com": lookup}
			got, err := fx.resolver.ResolveRecipient(context.Background(), address)
			if !tc.wantPin {
				if !IsFederationReason(err, "sender_registry_discovery_failed") || pinReads != 0 {
					t.Fatalf("lookup = %+v, %v, pin reads = %d", got, err, pinReads)
				}
				return
			}
			if err != nil || got.DID != fx.rotatedDIDKey || got.StableID != fx.didAW || got.RegistryURL != pin.URL || pinReads != 4 {
				t.Fatalf("lookup = %+v, %v, pin evidence reads = %d, want all four fresh reads", got, err, pinReads)
			}
		})
	}
}
