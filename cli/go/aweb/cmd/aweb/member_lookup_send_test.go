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
// roster, the encrypted send included (aweb-aegq.4.9). Against a server
// that predates the lookup routes the client reads the roster, as before.
func TestMailSendByAliasReadsOneMemberAndNoRoster(t *testing.T) {
	for _, older := range []bool{false, true} {
		name := "lookup"
		if older {
			name = "older server"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			receipts := filepath.Join(t.TempDir(), "requests.jsonl")
			var w *teamWorld
			if older {
				w = newOlderServerWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
			} else {
				w = newTeamWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts)
			}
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
			t.Logf("send by alias: %d lookups, %d roster reads", lookups, rosters)
			// Counted at the server. The older-server proxy refuses the
			// lookup itself, so that server sees only its roster read.
			wantLookups, wantRosters := 1, 0
			if older {
				wantLookups, wantRosters = 0, 1
			}
			if lookups != wantLookups || rosters != wantRosters {
				t.Fatalf("send by alias made %d lookups and %d roster reads, want %d and %d", lookups, rosters, wantLookups, wantRosters)
			}
			got := shownMessage(t, ctx, bin, bobHome, w.teamID, sent.MessageID)
			if got.Body != "by alias" || got.VerificationStatus != "verified" {
				t.Fatalf("bob received %+v", got)
			}
		})
	}
}
