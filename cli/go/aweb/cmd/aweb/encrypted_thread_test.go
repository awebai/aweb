package main

import (
	"context"
	"crypto/ed25519"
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
	homes, keys := map[string]standinghome.Home{}, map[string]ed25519.PrivateKey{}
	for alias, is := range map[string]struct{ kind, custody string }{
		"pia": {"human", string(awid.AddressClaimCustodySelf)}, "ada": {"agent", string(awid.AddressClaimCustodySelf)},
		"paul": {"human", ""}, "abe": {"agent", ""},
	} {
		home, key, _ := registeredMemberAt(t, ctx, w, alias, is.kind, nil, is.custody)
		publishAtRegistry(t, ctx, w, home, key)
		homes[alias], keys[alias] = home, key
	}
	for _, tc := range []struct {
		name, first, second string
		encryptedFrom       int
	}{
		// These two start in plain text, and the answer encrypts them. One that
		// starts encrypted: TestAThreadStartsEncryptedToATeammateWithoutAnAddress.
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

	// aweb encrypts no answer to an agent without an address in a chat, so ada
	// writes here as a hosted agent does: her envelope names none for abe.
	t.Run("a chat with an agent without an address", func(t *testing.T) {
		party := func(alias, address string) awid.E2EESenderKey {
			active, err := standinghome.LoadActiveEncryptionKey(homes[alias].Root)
			if err != nil {
				t.Fatal(err)
			}
			return awid.E2EESenderKey{SigningKey: keys[alias], DID: didOf(keys[alias]), StableID: awid.ComputeStableID(keys[alias].Public().(ed25519.PublicKey)),
				Address: address, TeamID: w.teamID, EncryptionKey: active.Assertion}
		}
		previous := teamServiceResolver
		teamServiceResolver = w.stack.TXTResolver()
		ada, _, err := newTeamClient(ctx, homes["ada"], w.teamID)
		teamServiceResolver = previous
		if err != nil {
			t.Fatal(err)
		}
		session := ""
		for number := 1; number <= 5; number++ {
			body, reader := fmt.Sprintf("chat %d", number), "ada"
			if number%2 == 0 {
				reader = "abe"
				abe, now := party("abe", ""), time.Now().UTC().Truncate(time.Second)
				id, err := awid.GenerateUUID4()
				if err != nil {
					t.Fatal(err)
				}
				envelope, err := awid.EncryptE2EEMessage(awid.E2EEEncryptMessageParams{
					Kind: "chat", MessageID: id, ConversationID: session, Body: body, CreatedAt: now, Sender: party("ada", w.domain+"/ada"),
					Recipients: []awid.E2EERecipientKey{{DID: abe.DID, StableID: abe.StableID, EncryptionKey: abe.EncryptionKey}},
				})
				if err != nil {
					t.Fatal(err)
				}
				if err := ada.Post(ctx, "/v1/chat/sessions/"+session+"/messages", &awid.ChatSendMessageRequest{
					ContentMode: awid.ContentModeEncryptedV2, MessageVersion: 2, Encrypted: envelope,
					FromDID: didOf(keys["ada"]), Timestamp: envelope.CreatedAt, MessageID: id,
				}, nil); err != nil {
					t.Fatalf("%s, from ada: %v", body, err)
				}
			} else {
				args := []string{"--team", w.teamID, "chat", "send", "--session-id", session, "--e2ee", "--body-file", bodyFile(t, body)}
				if number == 1 {
					args = []string{"--team", w.teamID, "chat", "send-and-leave", "ada", "--start-conversation", "--e2ee", "--body-file", bodyFile(t, body)}
				}
				run := runCommandLine(t, w.stack.TXTResolver(), homes["abe"].Root, args...)
				var sent struct {
					SessionID string `json:"session_id"`
				}
				if err := json.Unmarshal(run.stdout, &sent); err != nil || run.exit != 0 {
					t.Fatalf("%s, from abe: %v: exit %d; stdout=%s stderr=%s", body, err, run.exit, run.stdout, run.stderr)
				}
				if number == 1 {
					session = sent.SessionID
				}
			}
			read := runCommandLine(t, w.stack.TXTResolver(), homes[reader].Root, "--team", w.teamID, "chat", "history", "--session-id", session)
			var history struct {
				Messages []awid.ChatMessage `json:"messages"`
			}
			if err := json.Unmarshal(read.stdout, &history); err != nil || len(history.Messages) != number {
				t.Fatalf("%s as %s reads it: %v; stdout=%s stderr=%s", body, reader, err, read.stdout, read.stderr)
			}
			got := history.Messages[number-1]
			if got.Body != body || got.ContentMode != awid.ContentModeEncryptedV2 || got.VerificationStatus != awid.Verified {
				t.Fatalf("%s as %s reads it: %q, %s, %s", body, reader, got.Body, got.ContentMode, got.VerificationStatus)
			}
		}
	})
}
