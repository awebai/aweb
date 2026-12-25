package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// On the real service, an encrypted reply, continued mail and continued chat
// go only to a sender that aweb has confirmed. Otherwise nothing is sent, and
// the refusal's code says whether to try again.
func TestAnEncryptedReplyGoesOnlyToAConfirmedSender(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	var mu sync.Mutex
	sealed := map[string]*awid.E2EEMessageEnvelope{} // by the message whose row carries it
	membershipUnknown := false
	var rewrite func(value any) bool
	rewrite = func(value any) (changed bool) {
		switch node := value.(type) {
		case map[string]any:
			if id, _ := node["message_id"].(string); sealed[id] != nil && node["encrypted_envelope"] != nil {
				node["encrypted_envelope"], changed = sealed[id], true
			}
			if member, ok := node["sender_membership"].(map[string]any); ok && membershipUnknown {
				member["state"], member["member_did_key"], member["member_alias"], changed = "unknown", nil, nil, true
			}
			for _, child := range node {
				changed = rewrite(child) || changed
			}
		case []any:
			for _, child := range node {
				changed = rewrite(child) || changed
			}
		}
		return changed
	}
	w := newRewrittenWorld(t, ctx, "", func(answer any) bool {
		mu.Lock()
		defer mu.Unlock()
		return rewrite(answer)
	}, "AWID_RATE_LIMITS=did_log=1000,did_key=1000,did_head=1000,address_get=1000,namespace_get=1000") // The test asks more in a minute than one reader does.
	ops := *w
	ops.team, ops.teamID, ops.teamKey = "ops", awid.BuildTeamID(w.domain, "ops"), newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, w.stack.TXTResolver(), w.stack.RegistryURL, w.domain, ops.team, "Ops", didOf(ops.teamKey), w.namespaceKey); err != nil {
		t.Fatal(err)
	}

	// Bob answers Sam, who has a permanent ID and no address, and Ola of
	// another team, who has neither. Nora is a stranger to both threads.
	bob, bobKey, _ := registeredMember(t, ctx, w, "bob", "agent")
	publishAtRegistry(t, ctx, w, bob, bobKey)
	sam, samKey, _ := registeredMemberAt(t, ctx, w, "sam", "agent", nil, "")
	publishAtRegistry(t, ctx, w, sam, samKey)
	ola, olaKey, _ := keyedMember(t, ctx, &ops, "ola")
	nora, noraKey, _ := keyedMember(t, ctx, w, "nora")
	samID := awid.ComputeStableID(samKey.Public().(ed25519.PublicKey))

	type sent struct {
		MessageID      string `json:"message_id"`
		ConversationID string `json:"conversation_id"`
		SessionID      string `json:"session_id"`
	}
	run := func(home standinghome.Home, args ...string) commandRun {
		return runCommandLine(t, w.stack.TXTResolver(), home.Root, args...)
	}
	send := func(home standinghome.Home, args ...string) (out sent) {
		t.Helper()
		got := run(home, append(args, "--e2ee", "--body-file", bodyFile(t, "from the sender"))...)
		if err := json.Unmarshal(got.stdout, &out); err != nil || got.exit != 0 {
			t.Fatalf("%v: exit %d; stdout=%s stderr=%s", args, got.exit, got.stdout, got.stderr)
		}
		return out
	}
	mailTo := []string{"mail", "send", "--to-address", w.domain + "/bob", "--subject", "S"}
	chatTo := []string{"chat", "send-and-leave", w.domain + "/bob", "--start-conversation"}
	fromSam, fromOla, chatOla := send(sam, mailTo...), send(ola, mailTo...), send(ola, chatTo...)

	const answer = "the answer"
	const noKey = "no key" // a refusal as for a participant whose key nothing gives
	ways := []struct {
		name string
		to   standinghome.Home
		from sent
		kind string
		args []string
	}{
		{"a reply to a sender with a permanent ID", sam, fromSam, "mail", []string{"mail", "reply", fromSam.MessageID}},
		{"a reply to a sender without one", ola, fromOla, "mail", []string{"mail", "reply", fromOla.MessageID}},
		{"a continued mail", ola, fromOla, "mail", []string{"mail", "send", "--conversation-id", fromOla.ConversationID}},
		{"a continued mail to a sender with a permanent ID", sam, fromSam, "mail", []string{"mail", "send", "--conversation-id", fromSam.ConversationID}},
		{"a continued chat", ola, chatOla, "chat", []string{"chat", "send", "--session-id", chatOla.SessionID}},
	}
	// received is how many answers the addressee and the stranger can read.
	received := func(way int) (n int) {
		t.Helper()
		for _, home := range []standinghome.Home{ways[way].to, nora} {
			args := []string{"mail", "inbox", "--show-all"}
			if ways[way].kind == "chat" && home.Root == ways[way].to.Root {
				args = []string{"chat", "history", "--session-id", chatOla.SessionID}
			}
			got := run(home, args...)
			if got.exit != 0 {
				t.Fatalf("%v: exit %d; stdout=%s stderr=%s", args, got.exit, got.stdout, got.stderr)
			}
			n += strings.Count(string(got.stdout), `"body":"`+answer) + strings.Count(string(got.stdout), `"body": "`+answer)
		}
		return n
	}
	try := func(when string, way int, wantCode string) {
		t.Helper()
		before := received(way)
		got := run(bob, append(ways[way].args, "--e2ee", "--body-file", bodyFile(t, answer))...)
		var refused struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(got.stdout, &refused)
		after := received(way)
		sentIt, refusedIt := got.exit == 0 && after == before+1, got.exit != 0 && after == before
		if wantCode == "" && !sentIt || wantCode != "" && !refusedIt || wantCode != "" && wantCode != noKey && refused.Error.Code != wantCode {
			t.Errorf("%s, %s: exit %d, %d answers after %d; want code %q; stdout=%s stderr=%s", when, ways[way].name, got.exit, after, before, wantCode, got.stdout, got.stderr)
		}
	}

	for way := range ways {
		try("as the service stores it", way, "")
	}

	// The same rows with an envelope that Nora sealed for Bob.
	bobID := awid.ComputeStableID(bobKey.Public().(ed25519.PublicKey))
	active, err := standinghome.LoadActiveEncryptionKey(bob.Root)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(message sent, kind, conversationID, stableID string, home standinghome.Home, key ed25519.PrivateKey, to *awid.EncryptionKeyAssertion) {
		t.Helper()
		private, err := standinghome.LoadActiveEncryptionKey(home.Root)
		if err != nil {
			t.Fatal(err)
		}
		assertion, err := awid.BuildEncryptionKeyAssertion(key, didOf(key), stableID, private.Private.PublicKey().Bytes(), "", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := awid.EncryptE2EEMessage(awid.E2EEEncryptMessageParams{
			Kind: kind, MessageID: message.MessageID, ConversationID: conversationID, Subject: "S", Body: "from the sender",
			Sender:     awid.E2EESenderKey{SigningKey: key, DID: didOf(key), StableID: stableID, EncryptionKey: assertion},
			Recipients: []awid.E2EERecipientKey{{DID: didOf(bobKey), StableID: bobID, EncryptionKey: to}},
		})
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		sealed[message.MessageID] = envelope
		mu.Unlock()
	}
	seal(fromSam, "mail", fromSam.ConversationID, samID, nora, noraKey, active.Assertion)
	seal(fromOla, "mail", fromOla.ConversationID, "", nora, noraKey, active.Assertion)
	seal(chatOla, "chat", chatOla.SessionID, "", nora, noraKey, active.Assertion)
	for way, code := range []string{"sender_not_confirmed", "sender_not_confirmed", noKey, "sender_not_confirmed", noKey} {
		try("by a stranger's key", way, code)
	}
	// Their own messages, sealed to a key of Bob's that his home no longer has:
	// his to mend, and no word on who sent them.
	_, lost, err := awid.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	lostKey, err := awid.BuildEncryptionKeyAssertion(bobKey, didOf(bobKey), bobID, lost, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	seal(fromSam, "mail", fromSam.ConversationID, samID, sam, samKey, lostKey)
	seal(fromOla, "mail", fromOla.ConversationID, "", ola, olaKey, lostKey)
	seal(chatOla, "chat", chatOla.SessionID, "", ola, olaKey, lostKey)
	for way := range ways {
		try("that Bob cannot open", way, "encryption_key_missing")
	}

	mu.Lock()
	clear(sealed)
	membershipUnknown = true
	mu.Unlock()
	for way, code := range []string{"sender_check_unavailable", "", "", "sender_check_unavailable", ""} {
		try("with the sender's evidence away", way, code)
	}
	mu.Lock()
	membershipUnknown = false
	mu.Unlock()
	for way := range ways {
		try("with the evidence back", way, "")
	}

	// Ola wrote once, before fifty mails of Bob's.
	for i := range 50 {
		if got := run(bob, "mail", "send", "--conversation-id", fromOla.ConversationID, "--plaintext", "--body-file", bodyFile(t, "more")); got.exit != 0 {
			t.Fatalf("mail %d: exit %d; stdout=%s stderr=%s", i, got.exit, got.stdout, got.stderr)
		}
	}
	try("behind fifty of the reader's own", 2, "")

	// And once more, in a mail that Bob cannot open: the older one still gives her key.
	again := send(ola, "mail", "send", "--conversation-id", fromOla.ConversationID)
	seal(again, "mail", fromOla.ConversationID, "", ola, olaKey, lostKey)
	try("behind a newer one that Bob cannot open", 2, "")

	// Sam has a new key. The old mail is still Sam's, and nothing goes to the
	// key that signed it.
	thread := func() string {
		got := run(bob, "mail", "show", "--conversation-id", fromSam.ConversationID)
		if got.exit != 0 || !strings.Contains(string(got.stdout), `"verified"`) {
			t.Fatalf("the thread: exit %d; stdout=%s stderr=%s", got.exit, got.stdout, got.stderr)
		}
		return string(got.stdout)
	}
	rotateIdentityKey(t, ctx, w, sam, samKey, "sam")
	says := map[int]string{0: "the sender has a new key since this message", 3: "Ask them for a new message"}
	before := strings.Count(thread(), answer)
	for _, way := range []int{0, 3} {
		got := run(bob, append(ways[way].args, "--e2ee", "--body-file", bodyFile(t, answer))...)
		if after := strings.Count(thread(), answer); !strings.Contains(string(got.stdout), "sender_not_confirmed") || !strings.Contains(string(got.stdout), says[way]) || after != before {
			t.Errorf("to a replaced key, %s: exit %d, %d answers after %d; stdout=%s stderr=%s", ways[way].name, got.exit, after, before, got.stdout, got.stderr)
		}
	}
}
