package main

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A send to a teammate's alias reads that one member by key, never the
// roster, the encrypted send included (aweb-aegq.4.9).
func TestMailSendByAliasReadsOneMemberAndNoRoster(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	w := newTeamWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
	bin := buildAweb(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bobHome, bobKey, bob := member(t, ctx, w, "bob")
	publishKey(t, ctx, bobHome, bobKey, bob, time.Now)

	before := len(readStandingReceipts(t, receipts))
	sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--to", "bob",
		"--subject", "hello", "--body-file", bodyFile(t, "by alias"), "--json"))
	var rosters, lookups int
	for _, request := range readStandingReceipts(t, receipts)[before:] {
		if request.Service != "server" || request.Method != http.MethodGet {
			continue
		}
		switch {
		case request.Path == "/v1/agents":
			rosters++
		case strings.HasPrefix(request.Path, "/v1/agents/by-"):
			lookups++
		}
	}
	if lookups != 1 || rosters != 0 {
		t.Fatalf("send by alias made %d lookups and %d roster reads, want 1 and 0", lookups, rosters)
	}
	got := shownMessage(t, ctx, bin, bobHome, w.teamID, sent.MessageID)
	if got.Body != "by alias" || got.VerificationStatus != "verified" {
		t.Fatalf("bob received %+v", got)
	}
}
