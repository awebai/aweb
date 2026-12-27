package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// keylessPerson is a person who is signed in on this machine, for whom no
// encryption key is published, and an agent of theirs that has one. requests is
// what the registry was asked.
type keylessPerson struct {
	syncAgentWorld
	requests registryRequests
}

func newKeylessPerson(t *testing.T, ctx context.Context) keylessPerson {
	t.Helper()
	requests := registryRequests{receipts: filepath.Join(t.TempDir(), "requests.jsonl")}
	w := keylessPerson{newSyncAgentWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+requests.receipts), requests}
	if setup := w.run("--identity-home", w.seat, "id", "encryption-key", "setup"); setup.exit != 0 {
		t.Fatalf("the agent's key: exit %d: %s %s", setup.exit, setup.stdout, setup.stderr)
	}
	// Connecting published the person's first key. Without it they are as a
	// person whom a client connected that published none.
	w.withoutKey(t, ctx)
	return w
}

// withoutKey takes the person's keys out of the registry and the service.
func (w keylessPerson) withoutKey(t *testing.T, ctx context.Context) {
	t.Helper()
	registry := w.world.stack
	registry.Database = registry.TeamDatabase
	stackSQL(t, ctx, registry, "DELETE FROM awid.identity_encryption_keys WHERE did_aw = :'id';", "id="+w.founderID)
	stackSQL(t, ctx, w.world.stack, "DELETE FROM aweb.agent_encryption_keys WHERE identity_stable_id = :'id';", "id="+w.founderID)
	w.hasNoKey(t, ctx, "at the start", w.keysSent(t))
}

// keysSent is how often the registry was sent a key.
func (w keylessPerson) keysSent(t *testing.T) int {
	t.Helper()
	sent := 0
	for _, request := range w.requests.since(t, 0) {
		if request == "POST /v1/did/{}/encryption-key" {
			sent++
		}
	}
	if sent == 0 {
		t.Fatal("no key was seen on its way to the registry, not the one of the person's connect either")
	}
	return sent
}

// publishedKey is the person's current key at their registry.
func (w keylessPerson) publishedKey(t *testing.T, ctx context.Context) *awid.EncryptionKeyAssertion {
	t.Helper()
	registry := awid.NewAWIDRegistryClient(w.world.stack.RegistryHTTPClient(t), w.world.stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(w.world.pin); err != nil {
		t.Fatal(err)
	}
	resolved, err := registry.ResolveKeyAtOnce(ctx, w.world.pin, w.founderID)
	if err != nil {
		t.Fatalf("read the person's published key: %v", err)
	}
	return resolved.EncryptionKey
}

// hasNoKey fails t when the registry or the service holds a key of the
// person's, or when the registry was sent more keys than sent.
func (w keylessPerson) hasNoKey(t *testing.T, ctx context.Context, when string, sent int) {
	t.Helper()
	if key := w.publishedKey(t, ctx); key != nil {
		t.Fatalf("%s the registry holds the person's key %s", when, key.EncryptionKeyID)
	}
	if held := stackSQL(t, ctx, w.world.stack, "SELECT count(*) FROM aweb.agent_encryption_keys WHERE identity_stable_id = :'id';", "id="+w.founderID); held != "0" {
		t.Fatalf("%s the service holds %s keys of the person's", when, held)
	}
	if now := w.keysSent(t); now != sent {
		t.Fatalf("%s the registry was sent %d more keys", when, now-sent)
	}
}

// stored counts the mails and chat messages that the service holds.
func (w keylessPerson) stored(t *testing.T, ctx context.Context) string {
	t.Helper()
	return stackSQL(t, ctx, w.world.stack, "SELECT (SELECT count(*) FROM aweb.messages) + (SELECT count(*) FROM aweb.chat_messages);")
}

// person runs a mail command as the person.
func (w keylessPerson) person(args ...string) commandRun {
	return w.run(append(append([]string{"mail"}, args...), w.asFounder...)...)
}

// syncAnswer is what `aweb mail sync` answers to a send as the app writes it.
func (w keylessPerson) syncAnswer(t *testing.T, sync *syncRun, op syncOp) map[string]any {
	t.Helper()
	op.Op = "send"
	line, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	sync.write(string(line))
	lines := sync.until("the answer to "+op.ID, func(line map[string]any) bool {
		return (line["type"] == "sent" || line["type"] == "error") && line["id"] == op.ID
	})
	return lines[len(lines)-1]
}

// syncSend is syncAnswer for a mail that is sent, and the ID of the mail.
func (w keylessPerson) syncSend(t *testing.T, sync *syncRun, op syncOp) string {
	t.Helper()
	op.MessageID = newMessageID(t)
	answer := w.syncAnswer(t, sync, op)
	if answer["type"] != "sent" || answer["message_id"] != op.MessageID || op.ConversationID != "" && answer["conversation_id"] != op.ConversationID {
		t.Fatalf("the send %s was answered %v", op.ID, answer)
	}
	return op.MessageID
}

// receivedPlain fails t unless the agent received the person's mail id as
// plaintext.
func (w keylessPerson) receivedPlain(t *testing.T, id, body string) {
	t.Helper()
	mail := message(t, w.agent("inbox", "--show-all").inbox(t), id)
	if mail.ContentMode == awid.ContentModeEncryptedV2 || mail.Body != body || mail.VerificationStatus != awid.Verified || mail.FromStableID != w.founderID {
		t.Fatalf("the agent received %+v, want the person's verified plaintext mail %q", mail, body)
	}
}

// What a person does in the app publishes no encryption key: a reply and a new
// thread through `aweb mail sync`, and a reply, the answer to a question and
// the resolve of a thread by a command. The mail with them is plaintext, so
// nothing needs a key.
func TestAPersonsReplyInPlaintextPublishesNoKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	w := newKeylessPerson(t, ctx)
	sent := w.keysSent(t)
	first := w.agent("send", "--to-did", w.founderID, "--subject", "Plan", "--body", "Shall I start?").thread(t)

	sync := startMailSync(t, w.asFounder...)
	start := sync.until("synced line", lineIs("synced"))
	if mail := mailOf(t, start, first.MessageID); mail["body"] != "Shall I start?" {
		t.Fatalf("the line of the agent's mail: %v", mail)
	}
	w.hasNoKey(t, ctx, "after the sync's start", sent)

	w.receivedPlain(t, w.syncSend(t, sync, syncOp{ID: "s-1", ConversationID: first.ConversationID, Body: "Yes, start"}), "Yes, start")
	w.hasNoKey(t, ctx, "after a reply", sent)
	w.receivedPlain(t, w.syncSend(t, sync, syncOp{ID: "s-2", To: "helper", Subject: "Message", Body: "A new matter"}), "A new matter")
	w.hasNoKey(t, ctx, "after a new thread", sent)

	w.receivedPlain(t, w.person("send", "--conversation-id", first.ConversationID, "--body", "One more").thread(t).MessageID, "One more")
	w.hasNoKey(t, ctx, "after a reply by a command", sent)
	asked := w.agent("ask", "--subject", "Colour", "--body", "Which?", "--choice", "Red", "--choice", "Blue").thread(t)
	if run := w.person("answer", asked.MessageID, "2", "--message-id", newMessageID(t)); run.exit != 0 {
		t.Fatalf("answer: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	w.hasNoKey(t, ctx, "after the answer to a question", sent)
	if run := w.person("resolve", first.ConversationID); run.exit != 0 {
		t.Fatalf("resolve: exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	w.hasNoKey(t, ctx, "after a resolve", sent)
}

// The client starts no encrypted thread with a person for whom no key is
// published, and makes no thread with them one: it refuses the send, and
// nothing is stored. The person's next reply is plaintext and publishes no key.
func TestOurClientSendsNothingEncryptedToAPersonWithoutAKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	w := newKeylessPerson(t, ctx)
	sent := w.keysSent(t)
	sync := startMailSync(t, w.asFounder...)
	sync.until("synced line", lineIs("synced"))
	firstID := w.syncSend(t, sync, syncOp{ID: "s-1", To: "helper", Subject: "Plan", Body: "Please look"})
	w.receivedPlain(t, firstID, "Please look")
	thread := message(t, w.agent("inbox", "--show-all").inbox(t), firstID).ConversationID
	before := w.stored(t, ctx)
	for _, args := range [][]string{
		{"mail", "send", "--to", "founder", "--subject", "Secret", "--body", "No", "--encrypt"},
		{"mail", "send", "--to", "founder", "--subject", "Secret", "--body", "No", "--e2ee"},
		{"mail", "send", "--to-address", w.world.domain + "/founder", "--subject", "Secret", "--body", "No", "--encrypt"},
		{"mail", "send", "--conversation-id", thread, "--body", "No", "--encrypt"},
		{"mail", "send", "--conversation-id", thread, "--body", "No", "--e2ee"},
		{"mail", "reply", firstID, "--body", "No", "--e2ee"},
		{"chat", "send-and-leave", "founder", "No", "--e2ee"},
	} {
		run := w.run(append([]string{"--identity-home", w.seat}, args...)...)
		if said := string(run.stdout) + string(run.stderr); run.exit == 0 || !strings.Contains(said, "published E2E encryption key; ask them to publish one") {
			t.Errorf("%v: exit %d: %s; want a refusal that names the missing key", args, run.exit, said)
		}
		if now := w.stored(t, ctx); now != before {
			t.Fatalf("%v stored a message: %s, want %s", args, now, before)
		}
	}
	w.hasNoKey(t, ctx, "after the refused sends", sent)

	w.receivedPlain(t, w.syncSend(t, sync, syncOp{ID: "s-2", ConversationID: thread, Body: "Any news?"}), "Any news?")
	w.hasNoKey(t, ctx, "after the reply", sent)
}

// A reply into an encrypted thread is refused while the person has no published
// key, by each way to answer there: a send of `aweb mail sync`, `mail reply`,
// `mail send --conversation-id` and `mail state`. Nothing is stored, and no key
// is published. The person's own --encrypt publishes their first key, and from
// then on their reply is encrypted as the thread is.
func TestAReplyIntoAnEncryptedThreadIsRefusedWithoutAPublishedKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	w := newKeylessPerson(t, ctx)
	started := w.person("send", "--to", "helper", "--subject", "Review", "--body", "Please review", "--encrypt").thread(t)
	thread := started.ConversationID
	answered := w.agent("reply", started.MessageID, "--body", "Reviewed").thread(t).MessageID
	w.withoutKey(t, ctx)
	sent, before := w.keysSent(t), w.stored(t, ctx)
	unchanged := func(what string) {
		t.Helper()
		if now := w.stored(t, ctx); now != before {
			t.Fatalf("%s stored a message: %s, want %s", what, now, before)
		}
		w.hasNoKey(t, ctx, "after "+what, sent)
	}

	sync := startMailSync(t, w.asFounder...)
	sync.until("synced line", lineIs("synced"))
	unchanged("the sync's start")
	refused := w.syncAnswer(t, sync, syncOp{ID: "s-1", ConversationID: thread, Body: "Thanks", MessageID: newMessageID(t)})
	if refused["type"] != "error" || refused["code"] != syncNotSent || refused["reason"] != encryptedNeedsKeyCode ||
		refused["message"] != errSyncNeedsKey.Error() {
		t.Fatalf("a send of mail sync was answered %v", refused)
	}
	unchanged("a send of mail sync")
	for _, args := range [][]string{
		{"reply", answered, "--body", "Thanks"},
		{"send", "--conversation-id", thread, "--body", "Thanks"},
		{"state", "working", "--conversation-id", thread},
	} {
		run := w.person(args...)
		run.refused(t, encryptedNeedsKeyCode)
		if !strings.Contains(string(run.stdout), "you have no published encryption key") {
			t.Errorf("%v: %s; want the reason", args, run.stdout)
		}
		unchanged("mail " + args[0])
	}

	sealed := func(id, body string) {
		t.Helper()
		mail := message(t, w.agent("inbox", "--show-all").inbox(t), id)
		if mail.ContentMode != awid.ContentModeEncryptedV2 || mail.Body != body || mail.VerificationStatus != awid.Verified {
			t.Fatalf("the agent received %+v, want the person's verified encrypted mail %q", mail, body)
		}
	}
	sealed(w.person("send", "--conversation-id", thread, "--body", "Thanks", "--encrypt").thread(t).MessageID, "Thanks")
	if w.publishedKey(t, ctx) == nil {
		t.Fatal("a mail with --encrypt published no key")
	}
	sealed(w.syncSend(t, sync, syncOp{ID: "s-2", ConversationID: thread, Body: "One more"}), "One more")
}
