package main

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// On the real service, a thread between two teammates goes on encrypted when
// one of them has a permanent ID and no address, whoever writes first. The
// service stores such a teammate under <team's domain>/<name>, which is
// nobody's address, and an envelope names none for them.
func TestAnEncryptedThreadWithATeammateWithoutAnAddressGoesOn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	homes := map[string]standinghome.Home{}
	for alias, is := range map[string]struct{ kind, custody string }{
		"pia": {"human", string(awid.AddressClaimCustodySelf)}, "ada": {"agent", string(awid.AddressClaimCustodySelf)},
		"paul": {"human", ""}, "abe": {"agent", ""},
	} {
		home, key, _ := registeredMemberAt(t, ctx, w, alias, is.kind, nil, is.custody)
		publishAtRegistry(t, ctx, w, home, key)
		homes[alias] = home
	}
	for _, tc := range []struct {
		name, first, second string
		encryptedFrom       int
	}{
		// aweb starts no encrypted thread to a teammate without an address, so
		// these two start in plain text, and the answer encrypts them.
		{"a person writes to an agent without an address", "pia", "abe", 2},
		{"an agent writes to a person without an address", "ada", "paul", 2},
		{"a person without an address writes first", "paul", "ada", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			last := ""
			for number := 1; number <= 5; number++ {
				from, reader := tc.first, tc.second
				if number%2 == 0 {
					from, reader = reader, from
				}
				body := fmt.Sprintf("mail %d", number)
				args := []string{"--team", w.teamID, "mail", "reply", last, "--body-file", bodyFile(t, body)}
				if number == 1 {
					args = []string{"--team", w.teamID, "mail", "send", "--to", tc.second, "--subject", "Plan", "--body-file", bodyFile(t, body)}
				}
				if number == tc.encryptedFrom {
					args = append(args, "--e2ee")
				}
				run := runCommandLine(t, w.stack.TXTResolver(), homes[from].Root, args...)
				var sent awid.SendMessageResponse
				if err := json.Unmarshal(run.stdout, &sent); err != nil || run.exit != 0 {
					t.Fatalf("%s, from %s: %v: exit %d; stdout=%s stderr=%s", body, from, err, run.exit, run.stdout, run.stderr)
				}
				read := runCommandLine(t, w.stack.TXTResolver(), homes[reader].Root, "--team", w.teamID, "mail", "show", "--message-id", sent.MessageID)
				var shown struct {
					Messages []awid.InboxMessage `json:"messages"`
				}
				if err := json.Unmarshal(read.stdout, &shown); err != nil || len(shown.Messages) != 1 {
					t.Fatalf("%s as %s reads it: %v; stdout=%s stderr=%s", body, reader, err, read.stdout, read.stderr)
				}
				got := shown.Messages[0]
				encrypted := got.ContentMode == awid.ContentModeEncryptedV2
				if got.Body != body || encrypted != (number >= tc.encryptedFrom) || got.VerificationStatus != awid.Verified {
					t.Fatalf("%s as %s reads it: %q, %s, %s", body, reader, got.Body, got.ContentMode, got.VerificationStatus)
				}
				last = sent.MessageID
			}
		})
	}
}
