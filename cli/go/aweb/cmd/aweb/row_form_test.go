package main

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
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
	var elsewhere atomic.Bool
	w := newRewrittenWorld(t, ctx, "", func(answer any) bool {
		page, _ := answer.(map[string]any)
		listed, _ := page["messages"].([]any)
		changed := false
		for _, value := range append(listed, answer) {
			row, _ := value.(map[string]any)
			if _, ok := both.Load(row["message_id"]); ok {
				row["content_mode"], row["message_version"] = "legacy_plaintext_v1", 1
				row["signed_payload"], row["signature"], row["body"] = "{}", "signature", plainText
				if elsewhere.Load() {
					row["conversation_id"] = "11111111-1111-4111-8111-111111111111"
				}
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
	refusedAlone := func(what string) {
		t.Helper()
		for kind, args := range exact {
			for _, form := range [][]string{nil, {"--json"}} {
				got := run(append(append([]string{}, args...), form...)...)
				silent("the exact read of one "+kind+what, got)
				if got.exit == 0 {
					t.Errorf("the exact read of one %s%s exits 0: stdout=%s", kind, what, got.stdout)
				}
			}
		}
	}
	refusedAlone("")
	elsewhere.Store(true)
	refusedAlone(" that names another conversation")
	elsewhere.Store(false)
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

// chat pending shows an encrypted preview only when the row has the encrypted
// form and its envelope is this session's, signed by the sender the row names.
// Any other preview is empty with its own error, and hides no other session.
func TestAPendingPreviewIsItsSessionsAndItsSenders(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	var change atomic.Pointer[func(rows map[string]map[string]any)]
	w := newRewrittenWorld(t, ctx, "", func(answer any) bool {
		page, _ := answer.(map[string]any)
		listed, _ := page["pending"].([]any)
		changing := change.Load()
		if changing == nil || len(listed) == 0 {
			return false
		}
		rows := map[string]map[string]any{}
		for _, value := range listed {
			row := value.(map[string]any)
			rows[row["session_id"].(string)] = row
		}
		(*changing)(rows)
		return true
	})
	_, _, yara := keyedMember(t, ctx, w, "yara")
	_, _, carol := keyedMember(t, ctx, w, "carol")
	home, _, _ := keyedMember(t, ctx, w, "bob")
	begin := func(sender *awid.Client, text string) string {
		t.Helper()
		session, err := sender.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"bob"}, Message: text, EncryptE2EE: true})
		if err != nil {
			t.Fatal(err)
		}
		return session.SessionID
	}
	fromYara, fromCarol := begin(yara, "from yara"), begin(carol, "from carol")

	for name, c := range map[string]struct {
		change func(rows map[string]map[string]any)
		shown  string
	}{
		"as the service stores it": {func(map[string]map[string]any) {}, "from yara"},
		"an envelope under the plaintext mode": {func(rows map[string]map[string]any) {
			rows[fromYara]["last_message_content_mode"], rows[fromYara]["last_message_version"] = "legacy_plaintext_v1", 1
			rows[fromYara]["last_message"] = "the plaintext beside it"
		}, ""},
		"the envelope of another session": {func(rows map[string]map[string]any) {
			rows[fromYara]["last_encrypted_envelope"] = rows[fromCarol]["last_encrypted_envelope"]
			rows[fromYara]["last_from_did"], rows[fromYara]["last_from_stable_id"] = rows[fromCarol]["last_from_did"], rows[fromCarol]["last_from_stable_id"]
		}, ""},
		"another sender named": {func(rows map[string]map[string]any) {
			rows[fromYara]["last_from_did"], rows[fromYara]["last_from_stable_id"] = rows[fromCarol]["last_from_did"], rows[fromCarol]["last_from_stable_id"]
		}, ""},
	} {
		change.Store(&c.change)
		got := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, "--identity-home", home.Root, "--team", w.teamID, "chat", "pending", "--json")
		var answer chatPendingAnswer
		if err := json.Unmarshal(got.stdout, &answer); err != nil || got.exit != 0 || len(answer.Pending) != 2 {
			t.Fatalf("%s: %v: exit %d; stdout=%s stderr=%s", name, err, got.exit, got.stdout, got.stderr)
		}
		for _, row := range answer.Pending {
			want := "from carol"
			if row.SessionID == fromYara {
				want = c.shown
			}
			refused := row.LastDecryptError != nil && *row.LastDecryptError == "decrypt_failed"
			if row.LastMessage != want || refused != (want == "") {
				t.Errorf("%s: a preview shows %q (refused %v), want %q: %s", name, row.LastMessage, refused, want, got.stdout)
			}
		}
	}
}

// A send repeated under its message ID is settled by the stored row. A row
// that carries both forms proves nothing, so the outcome stays unknown.
func TestARowThatCarriesBothFormsSettlesNoSend(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	id := newMessageID(t)
	var both atomic.Bool
	w := newRewrittenWorld(t, ctx, "", func(answer any) bool {
		row, _ := answer.(map[string]any)
		if !both.Load() || row["message_id"] != id || row["encrypted_envelope"] == nil {
			return false
		}
		row["signed_payload"], row["signature"] = "{}", "signature"
		return true
	})
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	keyedMember(t, ctx, w, "bob")
	send := func() commandRun {
		return runCommandLine(t, w.stack.TXTResolver(), alice.Root, "--team", w.teamID, "mail",
			"send", "--to", "bob", "--subject", "Sealed", "--body", "A secret", "--e2ee", "--message-id", id)
	}
	result(t, send(), resultSent, id)
	result(t, send(), resultSentBefore, id)
	both.Store(true)
	failure(t, send(), resultUnknown, id)
}
