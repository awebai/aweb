package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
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
// form, its envelope is this session's, and every sender field the row gives is
// the signer's. The sender beside it is the signer. Any other preview is empty
// with its own error, and hides no other session.
func TestAPendingPreviewIsItsSessionsAndItsSenders(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	bin := buildAweb(t, ctx)
	type pendingRows map[string]map[string]any
	var change atomic.Pointer[func(pendingRows)]
	sessions := map[string]string{} // the sender's alias, by session ID
	w := newRewrittenWorld(t, ctx, "", func(answer any) bool {
		page, _ := answer.(map[string]any)
		listed, _ := page["pending"].([]any)
		changing := change.Load()
		if changing == nil || len(listed) == 0 {
			return false
		}
		rows := pendingRows{}
		for _, value := range listed {
			row := value.(map[string]any)
			rows[sessions[row["session_id"].(string)]] = row
		}
		(*changing)(rows)
		return true
	})
	_, yaraKey, yara := keyedMember(t, ctx, w, "yara")
	_, _, carol := keyedMember(t, ctx, w, "carol")
	home, _, _ := keyedMember(t, ctx, w, "bob")
	dana, danaKey, _ := registeredMember(t, ctx, w, "dana", "agent")
	danaStable, danaAddress := awid.ComputeStableID(danaKey.Public().(ed25519.PublicKey)), w.domain+"/dana"
	yaraDID := didOf(yaraKey)
	for alias, sender := range map[string]*awid.Client{"yara": yara, "carol": carol} {
		session, err := sender.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"bob"}, Message: "from " + alias, EncryptE2EE: true})
		if err != nil {
			t.Fatal(err)
		}
		sessions[session.SessionID] = alias
	}
	var sent struct {
		SessionID string `json:"session_id"`
	}
	got := runCommandLine(t, w.stack.TXTResolver(), dana.Root, "--team", w.teamID, "chat", "send-and-leave", "bob", "from dana", "--start-conversation", "--e2ee", "--json")
	if err := json.Unmarshal(got.stdout, &sent); err != nil || got.exit != 0 || sent.SessionID == "" {
		t.Fatalf("dana's chat: %v: exit %d; stdout=%s stderr=%s", err, got.exit, got.stdout, got.stderr)
	}
	sessions[sent.SessionID] = "dana"

	senderFields := []string{"last_from", "last_from_did", "last_from_stable_id", "last_from_address"}
	for name, c := range map[string]struct {
		change  func(rows pendingRows)
		refused string // whose preview is empty
		named   string // whose last_from is not the alias, and what it is
		as      string
	}{
		"as the service stores it": {change: func(pendingRows) {}},
		"an envelope under the plaintext mode": {refused: "yara", change: func(rows pendingRows) {
			rows["yara"]["last_message_content_mode"], rows["yara"]["last_message_version"] = "legacy_plaintext_v1", 1
			rows["yara"]["last_message"] = "the plaintext beside it"
		}},
		"no envelope": {refused: "yara", change: func(rows pendingRows) {
			rows["yara"]["last_encrypted_envelope"] = nil
		}},
		"the envelope of another session": {refused: "yara", change: func(rows pendingRows) {
			rows["yara"]["last_encrypted_envelope"] = rows["carol"]["last_encrypted_envelope"]
			for _, field := range senderFields {
				rows["yara"][field] = rows["carol"][field]
			}
		}},
		"another sender": {refused: "yara", change: func(rows pendingRows) {
			for _, field := range senderFields {
				rows["yara"][field] = rows["carol"][field]
			}
		}},
		"another DID beside the signer's stable ID": {refused: "dana", change: func(rows pendingRows) {
			rows["dana"]["last_from_did"] = rows["carol"]["last_from_did"]
		}},
		"another stable ID beside the signer's DID": {refused: "dana", change: func(rows pendingRows) {
			rows["dana"]["last_from_stable_id"] = "did:aw:another"
		}},
		"another address": {refused: "dana", change: func(rows pendingRows) {
			rows["dana"]["last_from_address"] = w.domain + "/carol"
		}},
		"no sender ID": {refused: "dana", change: func(rows pendingRows) {
			rows["dana"]["last_from_did"], rows["dana"]["last_from_stable_id"] = "", ""
		}},
		"the stable ID alone": {change: func(rows pendingRows) {
			rows["dana"]["last_from_did"] = ""
		}},
		"another alias of a sender with an address": {named: "dana", as: danaAddress, change: func(rows pendingRows) {
			rows["dana"]["last_from"] = "carol"
		}},
		"another alias, stable ID and address of a sender who signs none": {named: "yara", as: yaraDID, change: func(rows pendingRows) {
			rows["yara"]["last_from"] = "carol"
			rows["yara"]["last_from_stable_id"], rows["yara"]["last_from_address"] = danaStable, danaAddress
		}},
	} {
		change.Store(&c.change)
		got := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, "--identity-home", home.Root, "--team", w.teamID, "chat", "pending", "--json")
		var answer chatPendingAnswer
		if err := json.Unmarshal(got.stdout, &answer); err != nil || got.exit != 0 || len(answer.Pending) != len(sessions) {
			t.Errorf("%s: %v: exit %d; stdout=%s stderr=%s", name, err, got.exit, got.stdout, got.stderr)
			continue
		}
		for _, row := range answer.Pending {
			sender := sessions[row.SessionID]
			refused := row.LastDecryptError != nil && *row.LastDecryptError == "decrypt_failed"
			if sender == c.refused {
				if row.LastMessage != "" || !refused {
					t.Errorf("%s: %s's preview shows %q (refused %v)", name, sender, row.LastMessage, refused)
				}
				continue
			}
			// The listing gives a teammate who signs no address the one it
			// can be reached at.
			from, stableID, address := sender, "", w.domain+"/"+sender
			if sender == c.named {
				from = c.as
			}
			if sender == "dana" {
				stableID = danaStable
			}
			if row.LastMessage != "from "+sender || refused || row.LastFrom != from || row.LastFromStableID != stableID || row.LastFromAddress != address {
				t.Errorf("%s: %s's preview shows %q (refused %v) from %q, %q, %q", name, sender, row.LastMessage, refused, row.LastFrom, row.LastFromStableID, row.LastFromAddress)
			}
		}
	}
}

// On the real service, an envelope confirms the sender fields that the row
// gives, and supplies none that the row leaves out.
func TestAnEnvelopeSuppliesNoSenderFieldTheRowLeavesOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	bin := buildAweb(t, ctx)
	var alias atomic.Pointer[string]
	var signed sync.Map // the envelope a session's row then carries
	w := newRewrittenWorld(t, ctx, "", func(answer any) bool {
		page, _ := answer.(map[string]any)
		listed, _ := page["pending"].([]any)
		named := alias.Load()
		if named == nil {
			return false
		}
		for _, value := range listed {
			row := value.(map[string]any)
			row["last_encrypted_envelope"], _ = signed.Load(row["session_id"])
			if *named != "" {
				row["last_from"] = *named
			}
		}
		return len(listed) > 0
	})
	home, bobKey, _ := keyedMember(t, ctx, w, "bob")
	_, carolKey, _ := registeredMember(t, ctx, w, "carol", "agent")
	carolStable, carolAddress := awid.ComputeStableID(carolKey.Public().(ed25519.PublicKey)), w.domain+"/carol"

	// Sam has a registered ID and no address, and Lena has no registered ID.
	samHome, samKey, _ := registeredMemberAt(t, ctx, w, "sam", "agent", nil, "")
	samStable := awid.ComputeStableID(samKey.Public().(ed25519.PublicKey))
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(samHome.Root, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	sam, err := awid.NewWithCertificate(w.stack.ServerURL, samKey, cert)
	if err != nil {
		t.Fatal(err)
	}
	publishAtRegistry(t, ctx, w, samHome, samKey)
	sam.SetStableID(samStable)
	active, err := standinghome.LoadActiveEncryptionKey(samHome.Root)
	if err != nil {
		t.Fatal(err)
	}
	sam.SetE2EEKey(active.Assertion, active.Private)
	_, lenaKey, lena := keyedMember(t, ctx, w, "lena")

	// The service takes no envelope that names another address or ID than its
	// sender's, so each chat's row is given one: Sam's names an address, and
	// Lena's an ID beside her own address.
	bobs, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]awid.E2EESenderKey{
		"sam":  {Address: carolAddress, DID: didOf(samKey), StableID: samStable, SigningKey: samKey},
		"lena": {Address: w.domain + "/lena", DID: didOf(lenaKey), StableID: carolStable, SigningKey: lenaKey},
	}
	senders := map[string]string{} // the sender's alias, by session ID
	for alias, sender := range map[string]*awid.Client{"sam": sam, "lena": lena} {
		session, err := sender.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"bob"}, Message: "from " + alias, EncryptE2EE: true})
		if err != nil {
			t.Fatalf("%s's chat: %v", alias, err)
		}
		senders[session.SessionID] = alias
		_, public, err := awid.GenerateX25519Keypair()
		if err != nil {
			t.Fatal(err)
		}
		from := named[alias]
		from.TeamID = w.teamID
		if from.EncryptionKey, err = awid.BuildEncryptionKeyAssertion(from.SigningKey, from.DID, from.StableID, public, "", time.Now()); err != nil {
			t.Fatal(err)
		}
		envelope, err := awid.EncryptE2EEChat(awid.E2EEEncryptMessageParams{
			Sender:     from,
			Recipients: []awid.E2EERecipientKey{{DID: didOf(bobKey), TeamID: w.teamID, EncryptionKey: bobs.Assertion}},
			Body:       "from " + alias, MessageID: session.MessageID, ConversationID: session.SessionID, CreatedAt: time.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
		signed.Store(session.SessionID, envelope)
	}
	for name, c := range map[string]struct {
		alias string // what the rows say in last_from
		sam   string // whom sam's row then names
		lena  string
	}{
		"as the service stores it": {sam: "sam", lena: "lena"},
		"an alias of neither":      {alias: "carol", sam: samStable, lena: w.domain + "/lena"},
	} {
		alias.Store(&c.alias)
		got := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, "--identity-home", home.Root, "--team", w.teamID, "chat", "pending", "--json")
		var answer chatPendingAnswer
		if err := json.Unmarshal(got.stdout, &answer); err != nil || got.exit != 0 || len(answer.Pending) != len(senders) {
			t.Fatalf("%s: %v: exit %d; stdout=%s stderr=%s", name, err, got.exit, got.stdout, got.stderr)
		}
		for _, row := range answer.Pending {
			from, did, stableID, address := c.sam, didOf(samKey), samStable, ""
			if senders[row.SessionID] == "lena" {
				from, did, stableID, address = c.lena, didOf(lenaKey), "", w.domain+"/lena"
			}
			if row.LastMessage != "from "+senders[row.SessionID] || row.LastFrom != from || row.LastFromDID != did || row.LastFromStableID != stableID || row.LastFromAddress != address {
				t.Errorf("%s: %s's preview shows %q from %q, %q, %q, %q", name, senders[row.SessionID], row.LastMessage, row.LastFrom, row.LastFromDID, row.LastFromStableID, row.LastFromAddress)
			}
		}
	}
}

// On the real service, a chat of three whose sender has left names the sender
// by what its row says, and never the participant who is still there.
func TestAPendingChatNamesItsSenderAfterTheyLeave(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, _, _ := keyedMember(t, ctx, w, "bob")
	keyedMember(t, ctx, w, "carol")
	yaraHome, yaraKey, yara := keyedMember(t, ctx, w, "yara")
	for _, encrypted := range []bool{true, false} {
		if _, err := yara.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAliases: []string{"bob", "carol"}, Message: "from yara", EncryptE2EE: encrypted}); err != nil {
			t.Fatal(err)
		}
	}
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(yaraHome.Root, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	service, err := aweb.NewWithCertificate(w.stack.ServerURL, yaraKey, cert)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := service.WorkspaceList(ctx, aweb.WorkspaceListParams{Alias: "yara"})
	if err != nil || len(listed.Workspaces) != 1 {
		t.Fatalf("yara's workspace: %+v, %v", listed, err)
	}
	if _, err := service.WorkspaceDelete(ctx, listed.Workspaces[0].WorkspaceID); err != nil {
		t.Fatalf("yara leaves: %v", err)
	}

	pending := func(args ...string) awebRun {
		t.Helper()
		got := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append([]string{"--identity-home", home.Root, "--team", w.teamID, "chat", "pending"}, args...)...)
		if got.exit != 0 {
			t.Fatalf("chat pending: exit %d; stdout=%s stderr=%s", got.exit, got.stdout, got.stderr)
		}
		return got
	}
	var answer chatPendingAnswer
	if err := json.Unmarshal(pending("--json").stdout, &answer); err != nil || len(answer.Pending) == 0 {
		t.Fatalf("chat pending --json: %v, %+v", err, answer)
	}
	plain := string(pending().stdout)
	for _, row := range answer.Pending {
		if row.LastMessage != "from yara" || row.LastFromDID != didOf(yaraKey) || strings.Contains(row.LastFrom, "carol") {
			t.Errorf("a row of yara's chat names its sender %+v", row)
		}
	}
	if strings.Contains(plain, "carol") || strings.Count(plain, "CHAT: ") != len(answer.Pending) {
		t.Errorf("yara's chats are listed as\n%s", plain)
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
