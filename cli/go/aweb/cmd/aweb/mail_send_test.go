package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// bodyFile writes body to a file for --body-file.
func bodyFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "body.md")
	if err := os.WriteFile(path, []byte(body+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// received is the one message with id in client's inbox.
func received(t *testing.T, ctx context.Context, client *awid.Client, id string) awid.InboxMessage {
	t.Helper()
	inbox, err := client.Inbox(ctx, awid.InboxParams{Limit: 1, MessageID: id})
	if err != nil {
		t.Fatalf("read %s: %v", id, err)
	}
	if len(inbox.Messages) != 1 {
		t.Fatalf("message %s not received: %+v", id, inbox)
	}
	return inbox.Messages[0]
}

// shownMessage is the one message `mail show --message-id` gives home.
func shownMessage(t *testing.T, ctx context.Context, bin string, home standinghome.Home, team, id string) struct {
	MessageID, Subject, Body, VerificationStatus string
} {
	t.Helper()
	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", team, "mail", "show", "--message-id", id, "--json")
	var answer mailShowAnswer
	if show.exit != 0 || json.Unmarshal(show.stdout, &answer) != nil || len(answer.Messages) != 1 {
		t.Fatalf("mail show %s: exit %d; stdout=%s stderr=%s", id, show.exit, show.stdout, show.stderr)
	}
	m := answer.Messages[0]
	return struct{ MessageID, Subject, Body, VerificationStatus string }{m.MessageID, m.Subject, m.Body, m.VerificationStatus}
}

// sendAnswer is aw's SendMessageResponse as the JSON answer.
type sendAnswer struct {
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
}

func decodeSend(t *testing.T, r awebRun) sendAnswer {
	t.Helper()
	if r.exit != 0 {
		t.Fatalf("exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	var answer sendAnswer
	if err := json.Unmarshal(r.stdout, &answer); err != nil || answer.MessageID == "" {
		t.Fatalf("stdout %q: %v", r.stdout, err)
	}
	return answer
}

// A reply from a home with no keyring continues a plaintext conversation: the
// sender receives it, verified, as "Re: <title>" in the same conversation,
// and the source is acknowledged.
func TestMailReplyContinuesAPlaintextConversation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := member(t, ctx, w, "alice")
	bobHome, _, bob := member(t, ctx, w, "bob")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "plans", Body: "what next?"})
	if err != nil {
		t.Fatal(err)
	}

	reply := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", source.MessageID, "--body-file", bodyFile(t, "the reply"), "--json"))
	if reply.ConversationID != source.ConversationID {
		t.Fatalf("reply went to conversation %s, not %s", reply.ConversationID, source.ConversationID)
	}
	// bob reads the reply as a standing home does, verifying its sender.
	got := shownMessage(t, ctx, bin, bobHome, w.teamID, reply.MessageID)
	if got.Subject != "Re: plans" || got.Body != "the reply" || got.VerificationStatus != "verified" {
		t.Fatalf("bob received %+v", got)
	}
	if src := received(t, ctx, aliceClient, source.MessageID); src.ReadAt == nil {
		t.Fatal("the replied message was not acknowledged")
	}
}

// A reply to encrypted mail, from a home whose keyring can send, is encrypted
// to the source's sender, who opens it.
func TestMailReplyEncryptsAnEncryptedConversation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "sealed", Body: "secret", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}

	reply := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", source.MessageID, "--body-file", bodyFile(t, "sealed reply"), "--json"))
	got := received(t, ctx, bob, reply.MessageID)
	if got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "sealed reply" || got.DecryptError != "" {
		t.Fatalf("bob received %+v", got)
	}
}

// --e2ee from a home whose keyring is damaged is refused before any
// request: the key is set up and published only from a sound keyring.
func TestMailReplyRefusesE2EEWithADamagedKeyringBeforeAnyRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, key, requests := unconfirmedHome(t, ctx, w)
	addKey(t, ctx, home, key)
	if err := os.Remove(activeKeyPath(t, home)); err != nil {
		t.Fatal(err)
	}
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "reply", "m-1", "--e2ee", "--body-file", bodyFile(t, "x"), "--json")
	if r.exit != 2 || !strings.Contains(string(r.stdout), "encryption keys") || requests() != 0 {
		t.Fatalf("--e2ee with a damaged keyring: exit %d, %d requests; stdout=%s", r.exit, requests(), r.stdout)
	}
}

// Live drafts exist only in a plaintext conversation, so the server has read
// their text: a reply that replaces them is never sent encrypted. Asking for
// both is refused before any request.
func TestMailReplyRefusesADraftMessageIDWithE2EEBeforeAnyRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, key, requests := unconfirmedHome(t, ctx, w)
	addKey(t, ctx, home, key)
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", home.Root, "--team", w.teamID, "mail", "reply", "m-1", "--e2ee",
		"--draft-message-id", "8f0c8c1e-6a4e-4d47-9a51-6c6f1b1d2a10", "--body-file", bodyFile(t, "x"), "--json")
	if r.exit != 2 || !strings.Contains(string(r.stdout), "plaintext") || requests() != 0 {
		t.Fatalf("--e2ee with --draft-message-id: exit %d, %d requests; stdout=%s", r.exit, requests(), r.stdout)
	}
}

// Replying to mail this identity sent is refused with aw's guidance to
// continue the conversation instead; a subject is refused before any request.
func TestMailReplyRefusesOwnMailAndASubject(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, aliceClient := member(t, ctx, w, "alice")
	member(t, ctx, w, "bob")
	sent, err := aliceClient.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "bob", Subject: "mine", Body: "from alice"})
	if err != nil {
		t.Fatal(err)
	}
	own := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "reply", sent.MessageID, "--body-file", bodyFile(t, "x"), "--json")
	if own.exit != 2 || !strings.Contains(string(own.stdout), "--conversation-id "+sent.ConversationID) {
		t.Fatalf("a reply to own mail: exit %d; stdout=%s", own.exit, own.stdout)
	}
	subject := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "mail", "reply", sent.MessageID, "--subject", "new", "--body-file", bodyFile(t, "x"), "--json")
	if subject.exit != 2 || !strings.Contains(string(subject.stdout), "title is fixed") {
		t.Fatalf("a reply with a subject: exit %d; stdout=%s", subject.exit, subject.stdout)
	}
}

// A new thread to a teammate's alias, to their address and to their did:key
// each reach them verified, each in a new conversation of its own.
func TestMailSendStartsANewThreadByAliasAddressAndDID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bobHome, bobKey, _ := member(t, ctx, w, "bob")

	seen := map[string]bool{}
	for _, to := range [][]string{
		{"--to", "bob"},
		{"--to-address", w.domain + "/bob"},
		{"--to-did", didOf(bobKey)},
	} {
		args := append([]string{"--identity-home", alice.Root, "--team", w.teamID, "mail", "send"}, to...)
		args = append(args, "--subject", "hello "+to[0], "--body-file", bodyFile(t, "to bob by "+to[0]), "--json")
		sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, args...))
		if sent.ConversationID == "" || seen[sent.ConversationID] {
			t.Fatalf("%s: conversation %q is not a new thread", to[0], sent.ConversationID)
		}
		seen[sent.ConversationID] = true
		got := shownMessage(t, ctx, bin, bobHome, w.teamID, sent.MessageID)
		if got.Subject != "hello "+to[0] || got.Body != "to bob by "+to[0] || got.VerificationStatus != "verified" {
			t.Fatalf("%s: bob received %+v", to[0], got)
		}
	}
}

// --conversation-id continues an existing conversation.
func TestMailSendContinuesAConversation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bobHome, _, bob := member(t, ctx, w, "bob")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "thread", Body: "start"})
	if err != nil {
		t.Fatal(err)
	}
	sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--conversation-id", source.ConversationID, "--body-file", bodyFile(t, "more"), "--json"))
	if sent.ConversationID != source.ConversationID {
		t.Fatalf("continued conversation %s, not %s", sent.ConversationID, source.ConversationID)
	}
	if got := shownMessage(t, ctx, bin, bobHome, w.teamID, sent.MessageID); got.Body != "more" || got.VerificationStatus != "verified" {
		t.Fatalf("bob received %+v", got)
	}
}

// So does one that somebody of another service began: whoever goes on in it
// names nobody, and their mail reaches the one who began it.
func TestMailSendContinuesAConversationThatAnotherServiceBegan(t *testing.T) {
	p := newPermanentMailWorld(t, true, admittedMailResident)
	sender := func(args ...string) awebRun {
		return p.runMailCLI(t, p.sender.Root, p.senderTeam.teamID, args...)
	}
	resident := func(args ...string) awebRun {
		return p.runMailCLI(t, p.resident.Root, p.w.teamID, args...)
	}
	for _, run := range []func(...string) awebRun{sender, resident} {
		if r := run("id", "encryption-key", "setup"); r.exit != 0 {
			t.Fatalf("an encryption key: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
		}
	}
	for _, mode := range []string{"--plaintext", "--e2ee"} {
		began := decodeSend(t, sender("mail", "send", mode, "--to-address", p.target.Address, "--subject", "Theirs"+mode, "--body", "start"))
		reads := func(who string, run func(...string) awebRun, id, body string) {
			t.Helper()
			waitFor(t, who+" reads "+body, func() bool {
				r := run("mail", "show", "--message-id", id)
				return r.exit == 0 && strings.Contains(string(r.stdout), body) && strings.Contains(string(r.stdout), `"verified"`)
			})
		}
		reads("the resident", resident, began.MessageID, "start")
		for _, body := range []string{"the first answer", "the second answer"} {
			sent := decodeSend(t, resident("mail", "send", "--conversation-id", began.ConversationID, "--body", body))
			if sent.ConversationID != began.ConversationID {
				t.Fatalf("%s: went on in %s, not %s", mode, sent.ConversationID, began.ConversationID)
			}
			reads("the sender", sender, sent.MessageID, body)
		}
	}
}

// An encrypted conversation between local teammates, continued with
// --conversation-id and no flag, stays encrypted to the teammate's published
// key, the key the team's agent list holds for that exact did:key, as the
// --to alias send and the reply find it
// (docs/e2e-messaging-contract.md: a continuation inherits encryption).
func TestMailSendContinuesAnEncryptedConversationWithALocalTeammate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bob, _, _ := member(t, ctx, w, "bob")
	run := func(home standinghome.Home, args ...string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", home.Root, "--team", w.teamID}, args...)...)
	}
	if r := run(alice, "id", "encryption-key", "setup", "--json"); r.exit != 0 {
		t.Fatalf("alice's key setup: exit %d; stdout=%s", r.exit, r.stdout)
	}
	source := decodeSend(t, run(bob, "mail", "send", "--e2ee", "--to", "alice", "--subject", "sealed", "--body-file", bodyFile(t, "start"), "--json"))
	r := run(bob, "mail", "send", "--conversation-id", source.ConversationID, "--body-file", bodyFile(t, "more"), "--json")
	if r.exit != 0 {
		t.Fatalf("continuing the encrypted conversation: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	sent := decodeSend(t, r)
	shown := run(alice, "mail", "show", "--message-id", sent.MessageID, "--json")
	var read struct {
		Messages []struct {
			Body               string `json:"body"`
			ContentMode        string `json:"content_mode"`
			VerificationStatus string `json:"verification_status"`
		} `json:"messages"`
	}
	if shown.exit != 0 || json.Unmarshal(shown.stdout, &read) != nil || len(read.Messages) != 1 {
		t.Fatalf("alice's read: exit %d; stdout=%s", shown.exit, shown.stdout)
	}
	if got := read.Messages[0]; got.Body != "more" || got.ContentMode != awid.ContentModeEncryptedV2 || got.VerificationStatus != "verified" {
		t.Fatalf("alice read %+v", got)
	}
}

// --plaintext into a conversation sends server-readable plaintext to the
// conversation's member, and says so when the conversation is encrypted. The
// reading that the notice needs and the send's own read of the conversation
// are made side by side, and both before the mail is sent: the notice, the
// recipient and the mail are what they were when one waited for the other.
func TestMailSendPlaintextIntoAConversationSaysWhenItIsEncrypted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	bob, _, _ := member(t, ctx, w, "bob")
	run := func(home standinghome.Home, args ...string) awebRun {
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", home.Root, "--team", w.teamID}, args...)...)
	}
	if r := run(alice, "id", "encryption-key", "setup", "--json"); r.exit != 0 {
		t.Fatalf("alice's key setup: exit %d; stdout=%s", r.exit, r.stdout)
	}
	for name, start := range map[string][]string{
		"plaintext": {"--to", "alice", "--subject", "open"},
		"encrypted": {"--e2ee", "--to", "alice", "--subject", "sealed"},
	} {
		t.Run(name, func(t *testing.T) {
			source := decodeSend(t, run(bob, append(append([]string{"mail", "send"}, start...), "--body-file", bodyFile(t, "start"), "--json")...))
			r := run(bob, "mail", "send", "--conversation-id", source.ConversationID, "--plaintext", "--body-file", bodyFile(t, "in the clear"), "--json")
			sent := decodeSend(t, r)
			if sent.ConversationID != source.ConversationID {
				t.Fatalf("continued conversation %s, not %s", sent.ConversationID, source.ConversationID)
			}
			if said := strings.Contains(string(r.stderr), awid.PlaintextIntoEncryptedNotice); said != (name == "encrypted") {
				t.Fatalf("notice of plaintext into an encrypted conversation: %v; stderr=%s", said, r.stderr)
			}
			shown := run(alice, "mail", "show", "--message-id", sent.MessageID, "--json")
			var read struct {
				Messages []struct {
					Body               string `json:"body"`
					ContentMode        string `json:"content_mode"`
					VerificationStatus string `json:"verification_status"`
				} `json:"messages"`
			}
			if shown.exit != 0 || json.Unmarshal(shown.stdout, &read) != nil || len(read.Messages) != 1 {
				t.Fatalf("alice's read: exit %d; stdout=%s", shown.exit, shown.stdout)
			}
			if got := read.Messages[0]; got.Body != "in the clear" || got.ContentMode == awid.ContentModeEncryptedV2 || got.VerificationStatus != "verified" {
				t.Fatalf("alice read %+v", got)
			}
		})
	}
}

// A name that is no member of the team is refused with aw's guidance.
func TestMailSendRefusesAnUnknownAlias(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--to", "nobody", "--subject", "s", "--body-file", bodyFile(t, "x"), "--json")
	if r.exit != 2 {
		t.Fatalf("an unknown alias: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	requireNamedRecipientRefusal(t, r, "nobody")
}

// requireNamedRecipientRefusal requires the --json refusal of a send the
// service could not deliver to name the recipient in its message, beside the
// service's own status and sentence.
func requireNamedRecipientRefusal(t *testing.T, r awebRun, recipient string) {
	t.Helper()
	var refusal struct {
		Error struct {
			Code       string `json:"code"`
			Message    string `json:"message"`
			HTTPStatus int    `json:"http_status"`
			Detail     string `json:"detail"`
		} `json:"error"`
	}
	if err := json.Unmarshal(r.stdout, &refusal); err != nil {
		t.Fatalf("refusal is not JSON: %v; stdout=%s stderr=%s", err, r.stdout, r.stderr)
	}
	got := refusal.Error
	if !strings.Contains(got.Message, recipient) || got.Code != "http_error" || got.HTTPStatus != http.StatusNotFound ||
		got.Detail == "" || strings.Contains(got.Detail, recipient) {
		t.Fatalf("the refusal must name %s beside the service's 404 and sentence: %+v", recipient, got)
	}
}

// Malformed sends are usage refusals, and --e2ee from a home with a damaged
// keyring is refused among the local checks: none sends a request.
func TestMailSendRefusesBeforeAnyRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, key, requests := unconfirmedHome(t, ctx, w)
	addKey(t, ctx, home, key)
	if err := os.Remove(activeKeyPath(t, home)); err != nil {
		t.Fatal(err)
	}
	body := bodyFile(t, "x")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--to", "bob", "--body-file", body}, "--subject"},
		{[]string{"--body-file", body}, "recipient"},
		{[]string{"--to", "bob", "--to-did", "did:key:z6Mk", "--subject", "s", "--body-file", body}, "mutually exclusive"},
		{[]string{"--conversation-id", "c-1", "--to", "bob", "--body-file", body}, "--conversation-id"},
		{[]string{"--conversation-id", "c-1", "--subject", "s", "--body-file", body}, "title is fixed"},
		{[]string{"--to", "bob", "--subject", "s", "--e2ee", "--plaintext", "--body-file", body}, "mutually exclusive"},
		{[]string{"--to", "bob", "--subject", "s", "--e2ee", "--body-file", body}, "encryption keys"},
	} {
		args := append([]string{"--identity-home", home.Root, "--team", w.teamID, "mail", "send"}, c.args...)
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append(args, "--json")...)
		if r.exit != 2 || !strings.Contains(string(r.stdout), c.want) {
			t.Fatalf("%v: exit %d; stdout=%s stderr=%s", c.args, r.exit, r.stdout, r.stderr)
		}
	}
	if got := requests(); got != 0 {
		t.Fatalf("%d requests were sent", got)
	}
}

// An alias the agent list lacks is confirmed by the team's live roster at the
// home's pinned registry, and the send is retargeted to the member's did:key,
// which only the roster supplies. The member here was admitted but never
// connected, so the service, which does not know it, refuses the delivery;
// the refusal names the roster's key.
func TestMailSendConfirmsAnAliasByTheLiveRoster(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, _, _ := member(t, ctx, w, "alice")
	carolKey := newKey(t)
	w.admit(t, ctx, "carol", carolKey)
	r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--to", "carol", "--subject", "s", "--body-file", bodyFile(t, "to carol"), "--json")
	if r.exit != 2 {
		t.Fatalf("an alias only the live roster names: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}
	requireNamedRecipientRefusal(t, r, didOf(carolKey))
}

// publishedKeyID is the encryption key ID the team's roster publishes for
// did, as client reads it, or "" when it publishes none.
func publishedKeyID(t *testing.T, ctx context.Context, client *awid.Client, did string) string {
	t.Helper()
	agents, err := client.ListAgents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, agent := range agents.Agents {
		if agent.DIDKey == did && agent.EncryptionKey != nil {
			return agent.EncryptionKey.EncryptionKeyID
		}
	}
	return ""
}

func activeKeyID(t *testing.T, home standinghome.Home) string {
	t.Helper()
	active, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	return active.Assertion.EncryptionKeyID
}

// An encrypted send sets up and publishes the key as aw's does: a home with
// no keyring, one with a valid key the service has never seen, and one that
// rotated locally after its last publication each send encrypted mail its
// recipient opens, and the team's roster then publishes each home's exact
// active key.
func TestEncryptedMailSetsUpAndPublishesTheKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	_, _, bob := keyedMember(t, ctx, w, "bob")
	keyless, keylessKey, _ := member(t, ctx, w, "alice")
	unpublished, unpublishedKey, _ := member(t, ctx, w, "carol")
	addKey(t, ctx, unpublished, unpublishedKey)

	for _, c := range []struct {
		home standinghome.Home
		key  ed25519.PrivateKey
	}{{keyless, keylessKey}, {unpublished, unpublishedKey}} {
		sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", c.home.Root, "--team", w.teamID, "mail", "send", "--to", "bob", "--subject", "s", "--e2ee", "--body-file", bodyFile(t, "sealed"), "--json"))
		if got := received(t, ctx, bob, sent.MessageID); got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "sealed" {
			t.Fatalf("bob received %+v", got)
		}
		if published := publishedKeyID(t, ctx, bob, didOf(c.key)); published == "" || published != activeKeyID(t, c.home) {
			t.Fatalf("the roster publishes %q, not the active key %q", published, activeKeyID(t, c.home))
		}
	}

	// dave's first key is published, so bob can encrypt to it; dave then
	// rotates locally, and the inherited encrypted reply publishes the new key.
	dave, daveKey, _ := keyedMember(t, ctx, w, "dave")
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "dave", Subject: "sealed", Body: "secret", EncryptE2EE: true})
	if err != nil {
		t.Fatal(err)
	}
	addKey(t, ctx, dave, daveKey)
	reply := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", dave.Root, "--team", w.teamID, "mail", "reply", source.MessageID, "--body-file", bodyFile(t, "sealed reply"), "--json"))
	if got := received(t, ctx, bob, reply.MessageID); got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "sealed reply" {
		t.Fatalf("bob received %+v", got)
	}
	if published := publishedKeyID(t, ctx, bob, didOf(daveKey)); published != activeKeyID(t, dave) {
		t.Fatalf("the roster publishes %q, not dave's rotated key %q", published, activeKeyID(t, dave))
	}
}

// A new plaintext thread reads no encryption keys, as aw's does: a damaged
// keyring does not stop it. A continuation, which may use the keys, still
// refuses the damaged keyring.
func TestPlaintextNewThreadDoesNotReadTheKeyring(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, key, _ := member(t, ctx, w, "alice")
	bobHome, _, _ := member(t, ctx, w, "bob")
	addKey(t, ctx, alice, key)
	if err := os.Remove(activeKeyPath(t, alice)); err != nil {
		t.Fatal(err)
	}
	sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--to", "bob", "--subject", "plain", "--body-file", bodyFile(t, "no keys needed"), "--json"))
	if got := shownMessage(t, ctx, bin, bobHome, w.teamID, sent.MessageID); got.Body != "no keys needed" {
		t.Fatalf("bob received %+v", got)
	}
	cont := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--conversation-id", sent.ConversationID, "--body-file", bodyFile(t, "x"), "--json")
	if cont.exit != 2 {
		t.Fatalf("a continuation with a damaged keyring: exit %d; stdout=%s", cont.exit, cont.stdout)
	}
}

// registeredMember is a member with a registered did:aw of kind (agent or
// human): its ID certificate issued by the namespace and registered, its
// address bound, a global team certificate claiming both, connected with its
// ID chain so the service observes the kind, and a bound home in aw's
// global-identity form. It has no keyring.
func registeredMember(t *testing.T, ctx context.Context, w *teamWorld, alias, kind string) (standinghome.Home, ed25519.PrivateKey, string) {
	t.Helper()
	return registeredMemberUnder(t, ctx, w, alias, kind, nil)
}

func registeredMemberUnder(t *testing.T, ctx context.Context, w *teamWorld, alias, kind string, owner *idHolder) (standinghome.Home, ed25519.PrivateKey, string) {
	t.Helper()
	return registeredMemberAt(t, ctx, w, alias, kind, owner, string(awid.AddressClaimCustodySelf))
}

// registeredMemberAt is registeredMemberUnder with the custody the member's
// address is registered with: self, or hosted_custodial for a member whose
// key a service holds. With none, the member has a registered did:aw and no
// address at the registry or in their certificate.
func registeredMemberAt(t *testing.T, ctx context.Context, w *teamWorld, alias, kind string, owner *idHolder, custody string) (standinghome.Home, ed25519.PrivateKey, string) {
	t.Helper()
	return registeredMemberNamed(t, ctx, w, alias, alias, kind, owner, custody)
}

// registeredMemberNamed is registeredMemberAt with an address of another name
// than the member's in the team.
func registeredMemberNamed(t *testing.T, ctx context.Context, w *teamWorld, alias, addressName, kind string, owner *idHolder, custody string) (standinghome.Home, ed25519.PrivateKey, string) {
	t.Helper()
	key := newKey(t)
	didKey := didOf(key)
	didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	url := w.stack.RegistryURL
	if _, err := w.registry.RegisterIdentity(ctx, url, didKey, didAW, key); err != nil {
		t.Fatalf("register %s: %v", alias, err)
	}
	status := idexchange.StatusAt(w.registry, w.stack.TXTResolver(), url)
	parent := map[string]any{"kind": "namespace", "id": w.domain}
	var parentBundle map[string]any
	signer := w.namespaceKey
	subject := awid.IDChainSubject{ID: didAW, DIDKey: didKey}
	if owner != nil {
		parent = map[string]any{"kind": "identity", "id": owner.id}
		parentBundle = owner.chain
		signer = owner.key
		subject = awid.IDChainSubject{ID: owner.id, DIDKey: owner.didKey}
	}
	chain, _ := parentBundle["certificates"].([]any)
	evidence := status.IDChainEvidence(ctx, parentBundle, subject, w.domain)
	bundle, err := awid.IssueIDChild(awconfig.IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "issuance")}, awid.IDChild{
		ID: didAW, Domain: w.domain, Parent: parent, Kind: kind,
	}, chain, evidence, awid.KeySigner(signer), time.Now())
	if err != nil {
		t.Fatalf("issue %s as %s: %v", alias, kind, err)
	}
	if _, err := w.registry.RegisterIDCertificateAt(ctx, url, bundle, awid.KeySigner(key), nil, nil); err != nil {
		t.Fatalf("register %s's ID certificate: %v", alias, err)
	}
	address := ""
	switch awid.AddressClaimCustody(custody) {
	case "":
	case awid.AddressClaimCustodySelf:
		address = w.domain + "/" + addressName
		if _, err := w.registry.RegisterAddressAt(ctx, url, w.domain, addressName, didAW, didKey, w.namespaceKey); err != nil {
			t.Fatalf("register %s's address: %v", alias, err)
		}
	default:
		address = w.domain + "/" + addressName
		registerAddressWithCustody(t, ctx, w, addressName, didAW, didKey, custody)
	}
	cert, err := awid.SignTeamCertificate(w.teamKey, awid.TeamCertificateFields{
		Team: w.teamID, MemberDIDKey: didKey, MemberDIDAW: didAW, MemberAddress: address, Alias: alias, IdentityScope: awid.IdentityModeGlobal,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registry.RegisterCertificate(ctx, url, w.domain, w.team, cert, w.teamKey); err != nil {
		t.Fatalf("register %s's team certificate: %v", alias, err)
	}
	client, err := awid.NewWithCertificate(w.stack.ServerURL, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetIDChain(bundle); err != nil {
		t.Fatal(err)
	}
	resp, err := client.DoRaw(ctx, http.MethodPost, "/v1/connect", "application/json",
		map[string]string{"hostname": "test-host", "workspace_path": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	connected, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.Fatalf("connect %s: %d %s", alias, resp.StatusCode, connected)
	}
	home := boundMember(t, w, alias, key, cert, w.stack.ServerURL)
	writeIdentity(t, home.Root, awconfig.WorktreeIdentity{DID: didKey, StableID: didAW, Address: address, RegistryURL: url})
	if err := awconfig.SaveInstalledIDChain(home.Root, bundle); err != nil {
		t.Fatal(err)
	}
	return home, key, string(connected)
}

// publishAtRegistry adds a key to the home's keyring for its did:aw and
// publishes it at the registry only.
func publishAtRegistry(t *testing.T, ctx context.Context, w *teamWorld, home standinghome.Home, key ed25519.PrivateKey) {
	t.Helper()
	publishAtRegistryAsOf(t, ctx, w, home, key, time.Now)
}

// publishAtRegistryAsOf is publishAtRegistry with a key made at clock's time.
func publishAtRegistryAsOf(t *testing.T, ctx context.Context, w *teamWorld, home standinghome.Home, key ed25519.PrivateKey, clock func() time.Time) {
	t.Helper()
	didAW := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	assertion, err := standinghome.AddEncryptionKey(ctx, home.Root, key, standinghome.Bound{DIDKey: didOf(key), DIDAW: didAW}, clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.registry.PublishEncryptionKey(ctx, w.stack.RegistryURL, didAW, assertion); err != nil {
		t.Fatalf("publish at the registry: %v", err)
	}
}

// A registered identity's key is published at its pinned registry as aw's
// is: a person whose key the registry already holds sends encrypted mail, and
// a registered agent with no keyring sets one up, publishes it at the
// registry, and sends.
func TestEncryptedMailFromARegisteredIdentityPublishesAtItsRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	_, _, bob := keyedMember(t, ctx, w, "bob")

	person, personKey, connected := registeredMember(t, ctx, w, "pat", "human")
	if !strings.Contains(connected, "human") {
		t.Fatalf("the service did not observe pat as a person: %s", connected)
	}
	publishAtRegistry(t, ctx, w, person, personKey)
	sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", person.Root, "--team", w.teamID, "mail", "send", "--to", "bob", "--subject", "s", "--e2ee", "--body-file", bodyFile(t, "sealed by a person"), "--json"))
	if got := received(t, ctx, bob, sent.MessageID); got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "sealed by a person" {
		t.Fatalf("bob received %+v", got)
	}

	agent, agentKey, _ := registeredMember(t, ctx, w, "rae", "agent")
	sent = decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", agent.Root, "--team", w.teamID, "mail", "send", "--to", "bob", "--subject", "s", "--e2ee", "--body-file", bodyFile(t, "sealed by rae"), "--json"))
	if got := received(t, ctx, bob, sent.MessageID); got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "sealed by rae" {
		t.Fatalf("bob received %+v", got)
	}
	resolved, err := w.registry.ResolveKeyAtOnce(ctx, w.stack.RegistryURL, awid.ComputeStableID(agentKey.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	if resolved.EncryptionKey == nil || resolved.EncryptionKey.EncryptionKeyID != activeKeyID(t, agent) {
		t.Fatalf("the registry publishes %+v, not rae's active key %q", resolved.EncryptionKey, activeKeyID(t, agent))
	}
}

// A keyring whose assertion names another identity binding is re-signed for
// this identity by an encrypted send, as aw rebinds it: the key itself is
// kept, published under this identity, and the send is opened.
func TestEncryptedMailRebindsAKeyForAnotherBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	_, _, bob := keyedMember(t, ctx, w, "bob")
	alice, aliceKey, _ := member(t, ctx, w, "alice")
	addKey(t, ctx, alice, newKey(t))
	kept := activeKeyID(t, alice)

	sent := decodeSend(t, runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "send", "--to", "bob", "--subject", "s", "--e2ee", "--body-file", bodyFile(t, "rebound"), "--json"))
	if got := received(t, ctx, bob, sent.MessageID); got.ContentMode != awid.ContentModeEncryptedV2 || got.Body != "rebound" {
		t.Fatalf("bob received %+v", got)
	}
	if activeKeyID(t, alice) != kept {
		t.Fatal("the send replaced the key instead of re-signing it")
	}
	if published := publishedKeyID(t, ctx, bob, didOf(aliceKey)); published != kept {
		t.Fatalf("the roster publishes %q, not the re-signed key %q", published, kept)
	}
}

// A messaging command renews an assertion that expires within the renewal
// window, as aw does before a command: after an ordinary mail show, the
// home's assertion and the one the roster publishes run for a new window, for
// the same key.
func TestMessagingRenewsAnExpiringKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	alice, aliceKey, aliceClient := member(t, ctx, w, "alice")
	_, _, bob := member(t, ctx, w, "bob")
	publishKey(t, ctx, alice, aliceKey, aliceClient, func() time.Time { return time.Now().Add(-80 * 24 * time.Hour) })
	key := activeKeyID(t, alice)
	source, err := bob.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "alice", Subject: "s", Body: "hello"})
	if err != nil {
		t.Fatal(err)
	}

	show := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
		"--identity-home", alice.Root, "--team", w.teamID, "mail", "show", "--message-id", source.MessageID, "--json")
	if show.exit != 0 || strings.Contains(string(show.stderr), "renewal failed") {
		t.Fatalf("mail show: exit %d; stderr=%s", show.exit, show.stderr)
	}
	renewedBy := time.Now().Add(80 * 24 * time.Hour)
	active, err := standinghome.LoadActiveEncryptionKey(alice.Root)
	if err != nil {
		t.Fatal(err)
	}
	if expiry, _ := time.Parse(time.RFC3339, active.Assertion.ExpiresAt); active.Assertion.EncryptionKeyID != key || expiry.Before(renewedBy) {
		t.Fatalf("the home's assertion was not renewed: %s expires %s", active.Assertion.EncryptionKeyID, active.Assertion.ExpiresAt)
	}
	agents, err := bob.ListAgents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, agent := range agents.Agents {
		if agent.DIDKey != didOf(aliceKey) {
			continue
		}
		if agent.EncryptionKey == nil || agent.EncryptionKey.Signature != active.Assertion.Signature {
			t.Fatalf("the roster publishes %+v, not the renewed assertion", agent.EncryptionKey)
		}
		return
	}
	t.Fatal("alice is not on the roster")
}

// A new thread's send tells a person how to read the answer. An agent, whose
// answer comes to it as mail, is not told to read its inbox.
func TestANewThreadTellsAnAgentOfNoInbox(t *testing.T) {
	t.Setenv("AWEB_STANDING_CLIENT", "")
	if got := newThreadText("bob", " Hello ", "c-1", "m-1", mailSelection{}); got != newThreadSent("bob", " Hello ", "c-1", "m-1", mailSelection{}) || !strings.Contains(got, "\n  aweb mail inbox\n") {
		t.Fatalf("a person is told %q", got)
	}
	t.Setenv("AWEB_STANDING_CLIENT", "/pinned/aweb")
	if got, want := newThreadText("bob", " Hello ", "c-1", "m-1", mailSelection{}), "Started a new thread with bob: \"Hello\" (conversation_id=c-1, message_id=m-1)\n"; got != want {
		t.Fatalf("an agent is told %q, want %q", got, want)
	}
}
