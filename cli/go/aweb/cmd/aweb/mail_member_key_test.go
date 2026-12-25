package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A same-team local sender is verified from the read's own sender_membership
// projection, which carries the member's current key (member_did_key), with
// no roster read (aweb-aegq.3.1). The projection also sees a registry-only
// certificate revocation the roster misses (aweb-aegm.9), and its current key
// refuses mail signed before a replace-key.
func TestMailInboxVerifiesSameTeamSendersFromTheMembershipProjection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	w := newTeamWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	bin := buildAweb(t, ctx)

	aliceKey := newKey(t)
	aliceCert := w.admit(t, ctx, "alice", aliceKey)
	connectMember(t, ctx, w.stack.ServerURL, aliceKey, aliceCert)
	alice := boundMember(t, w, "alice", aliceKey, aliceCert, w.stack.ServerURL)
	readInbox := func(wantRows int, operation string) map[string][]awid.VerificationStatus {
		t.Helper()
		before := len(readStandingReceipts(t, receipts))
		result := runAweb(t, ctx, bin, canonicalDir(t), w.stack.ServerURL, nil,
			"--identity-home", alice.Root, "--team", w.teamID, "mail", "inbox", "--show-all", "--limit", "60", "--json")
		if result.exit != 0 {
			t.Fatalf("mail inbox exit %d: %s %s", result.exit, result.stdout, result.stderr)
		}
		var inbox awid.InboxResponse
		if err := json.Unmarshal(result.stdout, &inbox); err != nil {
			t.Fatalf("decode inbox: %v", err)
		}
		if len(inbox.Messages) != wantRows {
			t.Fatalf("got %d messages, want %d", len(inbox.Messages), wantRows)
		}
		if reads := rosterReads(t, receipts, before); reads != 0 {
			t.Errorf("%s made %d roster reads, want 0", operation, reads)
		}
		statuses := map[string][]awid.VerificationStatus{}
		for _, message := range inbox.Messages {
			statuses[message.FromAlias] = append(statuses[message.FromAlias], message.VerificationStatus)
		}
		return statuses
	}
	expectAll := func(statuses map[string][]awid.VerificationStatus, alias string, count int, want awid.VerificationStatus) {
		t.Helper()
		if len(statuses[alias]) != count {
			t.Fatalf("%s has %d messages, want %d", alias, len(statuses[alias]), count)
		}
		for _, got := range statuses[alias] {
			if got != want {
				t.Fatalf("%s's message has status %s, want %s (all: %v)", alias, got, want, statuses[alias])
			}
		}
	}

	bobKey := newKey(t)
	bobCert := w.admit(t, ctx, "bob", bobKey)
	connectMember(t, ctx, w.stack.ServerURL, bobKey, bobCert)
	carolKey := newKey(t)
	carolCert := w.admit(t, ctx, "carol", carolKey)
	connectMember(t, ctx, w.stack.ServerURL, carolKey, carolCert)
	daveKey := newKey(t)
	daveCert := w.admit(t, ctx, "dave", daveKey)
	connectMember(t, ctx, w.stack.ServerURL, daveKey, daveCert)
	sendMail(t, ctx, w.stack.ServerURL, bobKey, bobCert, 48)
	sendMail(t, ctx, w.stack.ServerURL, carolKey, carolCert, 1)
	sendMail(t, ctx, w.stack.ServerURL, daveKey, daveCert, 1)
	// A registry-only revocation leaves carol's row in place: the roster the
	// item 2 path reads still lists her row (aweb-aegm.9). The projection's
	// certificate standing does not.
	if err := w.registry.RevokeCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, carolCert.CertificateID, w.teamKey); err != nil {
		t.Fatalf("revoke carol's certificate: %v", err)
	}

	// The server's revocation evidence for the team may be up to its cache
	// life old (60 s, awid/registry.py _TEAM_REVOCATIONS_CACHE_TTL_SECONDS),
	// and carol's send just read it; every read in the meantime still makes
	// no roster read.
	revokedAt := time.Now()
	statuses := readInbox(50, "fifty same-team messages")
	for len(statuses["carol"]) == 1 && statuses["carol"][0] == awid.Verified && time.Since(revokedAt) < 90*time.Second {
		time.Sleep(3 * time.Second)
		statuses = readInbox(50, "fifty same-team messages")
	}
	t.Logf("carol's revocation reached the projection after %s", time.Since(revokedAt).Round(time.Second))
	expectAll(statuses, "bob", 48, awid.Verified)
	expectAll(statuses, "dave", 1, awid.Verified)
	expectAll(statuses, "carol", 1, awid.IdentityMismatch)

	// The team controller replaces bob's key in place: the same agent row
	// now holds the new key, so the projection's member_did_key is the new
	// key and mail signed with the old one no longer verifies.
	// The registry frees the alias only once the old certificate is revoked;
	// the replacement then moves the same agent row to the new key and
	// certificate.
	if err := w.registry.RevokeCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, bobCert.CertificateID, w.teamKey); err != nil {
		t.Fatalf("revoke bob's old certificate: %v", err)
	}
	newBobKey := newKey(t)
	newBobCert := w.admit(t, ctx, "bob", newBobKey)
	replaceMemberKey(t, ctx, w, "bob", map[string]string{
		"team_id": w.teamID, "old_did_key": didOf(bobKey), "new_did_key": didOf(newBobKey),
		"old_certificate_id": bobCert.CertificateID, "new_certificate_id": newBobCert.CertificateID,
	})
	connectMember(t, ctx, w.stack.ServerURL, newBobKey, newBobCert)
	sendMail(t, ctx, w.stack.ServerURL, newBobKey, newBobCert, 1)
	statuses = readInbox(51, "after bob's key replacement")
	if len(statuses["bob"]) != 49 {
		t.Fatalf("bob has %d messages, want 49", len(statuses["bob"]))
	}
	counts := map[awid.VerificationStatus]int{}
	for _, status := range statuses["bob"] {
		counts[status]++
	}
	if counts[awid.IdentityMismatch] != 48 || counts[awid.Verified] != 1 {
		t.Fatalf("bob's statuses after replace-key: %v; want 48 identity_mismatch (old key) and 1 verified (new key)", counts)
	}
}

// replaceMemberKey has the team's controller replace alias's key at the
// service, as the released aw's `team admin replace-key` does (docs/aweb-sot.md,
// `POST /v1/agents/{alias}/replace-key`). This client has no command for it.
func replaceMemberKey(t *testing.T, ctx context.Context, w *teamWorld, alias string, change map[string]string) {
	t.Helper()
	body, err := json.Marshal(change)
	if err != nil {
		t.Fatal(err)
	}
	timestamp := time.Now().UTC().Format(time.RFC3339)
	signed := map[string]any{"operation": "replace_local_identity_key", "agent_alias": alias, "timestamp": timestamp}
	for field, value := range change {
		signed[field] = value
	}
	payload, err := awid.CanonicalJSONValue(signed)
	if err != nil {
		t.Fatal(err)
	}
	controller, signature, err := awid.KeySigner(w.teamKey)([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, w.stack.ServerURL+"/v1/agents/"+alias+"/replace-key", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "DIDKey "+controller+" "+base64.RawStdEncoding.EncodeToString(signature))
	request.Header.Set("X-AWEB-Timestamp", timestamp)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if answer, _ := io.ReadAll(response.Body); response.StatusCode != http.StatusOK {
		t.Fatalf("replace %s's key: HTTP %d: %s", alias, response.StatusCode, answer)
	}
}

func sendMail(t *testing.T, ctx context.Context, service string, key []byte, cert *awid.TeamCertificate, count int) {
	t.Helper()
	client, err := awid.NewWithCertificate(service, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	var conversation string
	for range count {
		message, err := client.SendMessage(ctx, &awid.SendMessageRequest{
			ToAlias: "alice", Subject: "Member key", Body: "A teammate's message", ConversationID: conversation,
		})
		if err != nil {
			t.Fatalf("send: %v", err)
		}
		conversation = message.ConversationID
	}
}

func rosterReads(t *testing.T, receipts string, before int) int {
	t.Helper()
	var hits int
	for _, request := range readStandingReceipts(t, receipts)[before:] {
		if request.Service == "server" && request.Method == http.MethodGet && request.Path == "/v1/agents" {
			hits++
		}
	}
	return hits
}

// newOlderServerWorld is newTeamWorld whose server predates
// sender_membership.member_did_key and the member lookup routes
// (aweb-aegq.4.9).
func newOlderServerWorld(t *testing.T, ctx context.Context, env ...string) *teamWorld {
	t.Helper()
	return newRewrittenWorld(t, ctx, "/v1/agents/by-", stripMemberDIDKey, env...)
}

// newRewrittenWorld is newTeamWorld behind a proxy that gives each JSON
// response to rewrite, which says whether it changed it, and has no route
// under missing when that is set. The proxy is the server's public origin, so
// signed requests name it as their audience.
func newRewrittenWorld(t *testing.T, ctx context.Context, missing string, rewrite func(value any) bool, env ...string) *teamWorld {
	t.Helper()
	var backend atomic.Pointer[string]
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := backend.Load()
		if target == nil {
			http.Error(w, "the server has not started", http.StatusServiceUnavailable)
			return
		}
		if missing != "" && strings.HasPrefix(r.URL.Path, missing) {
			http.Error(w, `{"detail":"Not Found"}`, http.StatusNotFound)
			return
		}
		request, err := http.NewRequestWithContext(r.Context(), r.Method, *target+r.URL.RequestURI(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		request.Header = r.Header.Clone()
		request.Header.Del("Accept-Encoding")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer response.Body.Close()
		if strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
			// Events pass as they come, and name messages without their content.
			(&httputil.ReverseProxy{Rewrite: func(*httputil.ProxyRequest) {}, Transport: answered{response}, FlushInterval: -1}).ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(response.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		var value any
		if json.Unmarshal(body, &value) == nil && rewrite(value) {
			if body, err = json.Marshal(value); err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
		}
		for name, values := range response.Header {
			for _, value := range values {
				w.Header().Add(name, value)
			}
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(response.StatusCode)
		_, _ = w.Write(body)
	}))
	t.Cleanup(proxy.Close)
	w := newTeamWorld(t, ctx, append(env, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+proxy.URL)...)
	listener := w.stack.ServerListenerURL
	backend.Store(&listener)
	return w
}

// answered is a transport whose answer has already come.
type answered struct{ response *http.Response }

func (a answered) RoundTrip(*http.Request) (*http.Response, error) { return a.response, nil }

func stripMemberDIDKey(value any) bool {
	stripped := false
	switch node := value.(type) {
	case map[string]any:
		if membership, ok := node["sender_membership"].(map[string]any); ok {
			if _, present := membership["member_did_key"]; present {
				delete(membership, "member_did_key")
				stripped = true
			}
		}
		for _, child := range node {
			stripped = stripMemberDIDKey(child) || stripped
		}
	case []any:
		for _, child := range node {
			stripped = stripMemberDIDKey(child) || stripped
		}
	}
	return stripped
}
