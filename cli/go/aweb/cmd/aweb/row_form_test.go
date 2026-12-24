package main

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// A mail or chat row that carries both an encrypted and a plaintext form is
// refused (the coordinator's core review of 24 Dec, finding 1): the read of
// that one message fails and prints neither text nor envelope, and a listing
// shows the row as failed with neither.
func TestARowThatCarriesBothFormsIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	const sealedText, plainText = "the sealed text", "the plaintext beside it"
	var both sync.Map
	w := newRewrittenWorld(t, ctx, "", func(answer any) bool {
		page, _ := answer.(map[string]any)
		listed, _ := page["messages"].([]any)
		changed := false
		for _, value := range append(listed, answer) {
			row, _ := value.(map[string]any)
			if _, ok := both.Load(row["message_id"]); ok {
				row["content_mode"], row["message_version"] = "legacy_plaintext_v1", 1
				row["signed_payload"], row["signature"], row["body"] = "{}", "signature", plainText
				changed = true
			}
		}
		return changed
	})
	_, _, yara := keyedMember(t, ctx, w, "yara")
	home, _, _ := keyedMember(t, ctx, w, "bob")

	mail, err := yara.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "bob", Subject: "sealed", Body: sealedText, EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	chat, err := yara.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"bob"}, Message: sealedText, EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append([]string{"--identity-home", home.Root, "--team", w.teamID}, args...)...)
	}
	exact := map[string][]string{
		"mail": {"mail", "show", "--message-id", mail.MessageID},
		"chat": {"chat", "history", "--session-id", chat.SessionID, "--message-id", chat.MessageID, "--limit", "1"},
	}
	for kind, args := range exact {
		if got := run(append(args, "--json")...); got.exit != 0 || !strings.Contains(string(got.stdout), sealedText) {
			t.Fatalf("%s as the service stores it: exit %d; stdout=%s stderr=%s", kind, got.exit, got.stdout, got.stderr)
		}
	}

	both.Store(mail.MessageID, true)
	both.Store(chat.MessageID, true)
	silent := func(what string, got awebRun) {
		t.Helper()
		printed := string(got.stdout) + string(got.stderr)
		for _, withheld := range []string{sealedText, plainText, "ciphertext"} {
			if strings.Contains(printed, withheld) {
				t.Errorf("%s printed %q: stdout=%s stderr=%s", what, withheld, got.stdout, got.stderr)
			}
		}
	}
	for kind, args := range exact {
		for _, form := range [][]string{nil, {"--json"}} {
			got := run(append(append([]string{}, args...), form...)...)
			silent("the exact read of one "+kind, got)
			if got.exit == 0 {
				t.Errorf("the exact read of one %s exits 0: stdout=%s", kind, got.stdout)
			}
		}
	}
	for what, args := range map[string][]string{
		"the inbox":        {"mail", "inbox", "--show-all"},
		"the mail thread":  {"mail", "show", "--conversation-id", mail.ConversationID},
		"the chat history": {"chat", "history", "--session-id", chat.SessionID},
	} {
		text := run(args...)
		silent(what, text)
		if text.exit != 0 || !strings.Contains(string(text.stdout), "[undecryptable: decrypt_failed]") {
			t.Errorf("%s in text: exit %d; stdout=%s stderr=%s", what, text.exit, text.stdout, text.stderr)
		}
		got := run(append(args, "--json")...)
		silent(what+" in JSON", got)
		var answer struct {
			Messages []struct {
				Status       string `json:"verification_status"`
				DecryptError string `json:"decrypt_error"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(got.stdout, &answer); err != nil || got.exit != 0 || len(answer.Messages) != 1 ||
			answer.Messages[0].Status != string(awid.Failed) || answer.Messages[0].DecryptError != "decrypt_failed" {
			t.Errorf("%s in JSON: %v: exit %d; stdout=%s stderr=%s", what, err, got.exit, got.stdout, got.stderr)
		}
	}
}
