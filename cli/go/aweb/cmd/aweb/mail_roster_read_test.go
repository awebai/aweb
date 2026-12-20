package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// Against a server without sender_membership.member_did_key (one that
// predates aweb-aegq.3.1), a same-team local sender takes the live roster
// path: one authenticated roster read per command.
func TestMailInboxBoundsAuthenticatedRosterReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	w := newOlderServerWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	bin := buildAweb(t, ctx)

	aliceKey := newKey(t)
	aliceCert := w.admit(t, ctx, "alice", aliceKey)
	connectMember(t, ctx, w.stack.ServerURL, aliceKey, aliceCert)
	alice := boundMember(t, w, "alice", aliceKey, aliceCert, w.stack.ServerURL)

	expectRosterReads := func(before int, want int, operation string) {
		t.Helper()
		var hits int
		for _, request := range readStandingReceipts(t, receipts)[before:] {
			if request.Service == "server" && request.Method == http.MethodGet && request.Path == "/v1/agents" {
				hits++
				if request.Status != http.StatusOK {
					t.Errorf("roster returned HTTP %d", request.Status)
				}
			}
		}
		t.Logf("%s made %d authenticated roster reads", operation, hits)
		if hits != want {
			t.Errorf("%s made %d roster reads, want %d", operation, hits, want)
		}
	}
	readInbox := func(wantRows int, wantReads int) []awid.InboxMessage {
		t.Helper()
		before := len(readStandingReceipts(t, receipts))
		result := runAweb(t, ctx, bin, canonicalDir(t), w.stack.ServerURL, nil,
			"--identity-home", alice.Root, "--team", w.teamID, "mail", "inbox", "--show-all", "--limit", "50", "--json")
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
		expectRosterReads(before, wantReads, "inbox")

		return inbox.Messages
	}

	readInbox(0, 0)
	var revoked *awid.TeamCertificate
	for _, sender := range []struct {
		alias string
		count int
	}{{"bob", 49}, {"carol", 1}} {
		key := newKey(t)
		cert := w.admit(t, ctx, sender.alias, key)
		connectMember(t, ctx, w.stack.ServerURL, key, cert)
		if sender.alias == "bob" {
			revoked = cert
		}
		client, err := awid.NewWithCertificate(w.stack.ServerURL, key, cert)
		if err != nil {
			t.Fatal(err)
		}
		var conversation string
		for range sender.count {
			message, err := client.SendMessage(ctx, &awid.SendMessageRequest{
				ToAlias: "alice", Subject: "Roster read", Body: "A teammate's message", ConversationID: conversation,
			})
			if err != nil {
				t.Fatalf("%s sends: %v", sender.alias, err)
			}
			conversation = message.ConversationID
		}
	}
	for _, message := range readInbox(50, 1) {
		if message.VerificationStatus != awid.Verified {
			t.Fatalf("active sender %s has status %s", message.FromAlias, message.VerificationStatus)
		}
	}

	// One CLI invocation reads both histories through separate SDK calls.
	before := len(readStandingReceipts(t, receipts))
	threads := runAweb(t, ctx, bin, canonicalDir(t), w.stack.ServerURL, nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "threads", "--state", "--json")
	var answer mailThreadsAnswer
	if threads.exit != 0 || json.Unmarshal(threads.stdout, &answer) != nil || len(answer.Conversations) != 2 {
		t.Fatalf("read two thread states: exit %d, stdout %s, stderr %s", threads.exit, threads.stdout, threads.stderr)
	}
	expectRosterReads(before, 1, "two thread states")

	if err := w.registry.RevokeCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, revoked.CertificateID, w.teamKey); err != nil {
		t.Fatalf("revoke Bob's membership: %v", err)
	}
	// Set the removed-member state in the disposable service database.
	// Registry-only revocation does not remove this row (aweb-aegm.9).
	if host := os.Getenv("PGHOST"); !isLoopbackHost(host) || !strings.HasPrefix(w.stack.Database, "aw_command_") {
		t.Fatalf("member removal requires the disposable loopback database, PGHOST=%q", host)
	}
	remove := exec.CommandContext(ctx, "psql", "-X", "-qAt", "-d", w.stack.Database,
		"-v", "ON_ERROR_STOP=1", "-v", "team="+w.teamID, "-v", "did="+revoked.MemberDIDKey)
	remove.Stdin = strings.NewReader(`UPDATE aweb.agents SET status = 'archived', deleted_at = NOW()
		WHERE team_id = :'team' AND did_key = :'did' AND deleted_at IS NULL RETURNING alias;`)
	out, err := remove.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "bob" {
		t.Fatalf("remove Bob from the disposable roster: %q %v", out, err)
	}
	for _, message := range readInbox(50, 1) {
		want := awid.Verified
		if message.FromAlias == "bob" {
			want = awid.IdentityMismatch
		}
		if message.VerificationStatus != want {
			t.Fatalf("sender %s has status %s after revocation, want %s", message.FromAlias, message.VerificationStatus, want)
		}
	}
}
