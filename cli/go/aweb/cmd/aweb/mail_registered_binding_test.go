package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// An encrypted mail binds its recipient to an address only when the registry
// gave that address. A member whose identity is registered with no address is
// reached at "<team domain>/<name>" as a teammate, and nobody registered that
// string: a mail naming it is one the member can never open, because a wrap
// opens only for an identity that holds every field it names. The service
// refuses it before storing anything, and takes the mail that names no
// address, in a new thread and in a thread that exists. A member whose address
// is registered is still bound to it.
func TestAnEncryptedMailIsBoundOnlyToARegisteredAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newTeamWorld(t, ctx)
	bin := buildAweb(t, ctx)
	_, _, bob := keyedMember(t, ctx, w, "bob")

	// keyed gives a registered member a published key, and what a sender
	// seals for it under the address the sender chooses to name.
	keyed := func(home standinghome.Home, key ed25519.PrivateKey) func(named string) *awid.E2EERecipientKey {
		t.Helper()
		if out, r := runKeyCommand(t, ctx, bin, home, w.teamID, "setup"); r.exit != 0 {
			t.Fatalf("setup: exit %d %+v; stderr=%s", r.exit, out, r.stderr)
		}
		id := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
		resolved, err := w.registry.ResolveKeyAtOnce(ctx, w.stack.RegistryURL, id)
		if err != nil || resolved.EncryptionKey == nil {
			t.Fatalf("the registry's key for %s: %+v, %v", id, resolved, err)
		}
		return func(named string) *awid.E2EERecipientKey {
			return &awid.E2EERecipientKey{Address: named, DID: didOf(key), StableID: id, EncryptionKey: resolved.EncryptionKey}
		}
	}
	send := func(req awid.SendMessageRequest, body string, to *awid.E2EERecipientKey) (*awid.SendMessageResponse, error) {
		req.Subject, req.Body, req.EncryptE2EE, req.E2EERecipient = "s", body, true, to
		if req.ConversationID != "" {
			req.Subject = ""
		}
		return bob.SendMessage(ctx, &req)
	}
	refused := func(t *testing.T, err error, detail string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), detail) {
			t.Fatalf("the send answered %v, want a refusal saying %q", err, detail)
		}
	}
	held := func(t *testing.T, home standinghome.Home) int {
		t.Helper()
		inbox := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			"--identity-home", home.Root, "--team", w.teamID, "mail", "inbox", "--show-all", "--json")
		var page struct {
			Messages []json.RawMessage `json:"messages"`
		}
		if err := json.Unmarshal(inbox.stdout, &page); inbox.exit != 0 || err != nil {
			t.Fatalf("inbox: exit %d, %v; stdout=%s stderr=%s", inbox.exit, err, inbox.stdout, inbox.stderr)
		}
		return len(page.Messages)
	}

	t.Run("a member with no registered address", func(t *testing.T) {
		rae, raeKey, _ := registeredIdentityMember(t, ctx, w, "rae", "agent", nil, false)
		sealed := keyed(rae, raeKey)
		typed := w.domain + "/rae"

		_, err := send(awid.SendMessageRequest{ToAddress: typed}, "names the typed address", sealed(typed))
		refused(t, err, "encrypted envelope recipient address not registered")
		if n := held(t, rae); n != 0 {
			t.Fatalf("the refused mail left %d messages with its recipient", n)
		}

		atAddress, err := send(awid.SendMessageRequest{ToAddress: typed}, "sent to the typed address", sealed(""))
		if err != nil {
			t.Fatalf("a mail to the typed address that names no address: %v", err)
		}
		if body := showBody(t, ctx, bin, rae, w.teamID, atAddress.MessageID); body != "sent to the typed address" {
			t.Fatalf("it opened as %q", body)
		}
		byName, err := send(awid.SendMessageRequest{ToAlias: "rae"}, "sent to the bare name", sealed(""))
		if err != nil {
			t.Fatalf("a mail to the bare name: %v", err)
		}
		if body := showBody(t, ctx, bin, rae, w.teamID, byName.MessageID); body != "sent to the bare name" {
			t.Fatalf("it opened as %q", body)
		}

		// The thread records the label it was opened with; a later mail of
		// the thread is bound no more than its first.
		_, err = send(awid.SendMessageRequest{ConversationID: atAddress.ConversationID}, "names the thread's label", sealed(typed))
		refused(t, err, "encrypted envelope recipient address not registered")
		later, err := send(awid.SendMessageRequest{ConversationID: atAddress.ConversationID}, "later in the thread", sealed(""))
		if err != nil {
			t.Fatalf("a later mail of the thread that names no address: %v", err)
		}
		if body := showBody(t, ctx, bin, rae, w.teamID, later.MessageID); body != "later in the thread" {
			t.Fatalf("it opened as %q", body)
		}
		if n := held(t, rae); n != 3 {
			t.Fatalf("the recipient holds %d messages, want the three delivered", n)
		}
	})

	// The member row holds the address the team certificate named. An address
	// registered for the same identity afterwards is at the registry only, and
	// is the member's address all the same.
	t.Run("a member whose address was registered after it joined", func(t *testing.T) {
		uma, umaKey, _ := registeredIdentityMember(t, ctx, w, "uma", "agent", nil, false)
		id := awid.ComputeStableID(umaKey.Public().(ed25519.PublicKey))
		registered := w.domain + "/uma"
		if _, err := w.registry.RegisterAddressAt(ctx, w.stack.RegistryURL, w.domain, "uma", id, didOf(umaKey), w.namespaceKey); err != nil {
			t.Fatalf("register the address: %v", err)
		}
		writeIdentity(t, uma.Root, awconfig.WorktreeIdentity{DID: didOf(umaKey), StableID: id, Address: registered, RegistryURL: w.stack.RegistryURL})
		sealed := keyed(uma, umaKey)

		sent, err := send(awid.SendMessageRequest{ToAddress: registered}, "names the address the registry holds", sealed(registered))
		if err != nil {
			t.Fatalf("a mail naming the address the registry holds: %v", err)
		}
		if body := showBody(t, ctx, bin, uma, w.teamID, sent.MessageID); body != "names the address the registry holds" {
			t.Fatalf("it opened as %q", body)
		}
		later, err := send(awid.SendMessageRequest{ConversationID: sent.ConversationID}, "later, naming it", sealed(registered))
		if err != nil {
			t.Fatalf("a later mail of the thread naming it: %v", err)
		}
		if body := showBody(t, ctx, bin, uma, w.teamID, later.MessageID); body != "later, naming it" {
			t.Fatalf("it opened as %q", body)
		}
		_, err = send(awid.SendMessageRequest{ToAddress: registered}, "names another address", sealed(w.domain+"/eve"))
		refused(t, err, "encrypted envelope recipient address mismatch")
		_, err = send(awid.SendMessageRequest{ConversationID: sent.ConversationID}, "later, naming another", sealed(w.domain+"/eve"))
		refused(t, err, "encrypted envelope recipient address mismatch")
		if n := held(t, uma); n != 2 {
			t.Fatalf("the recipient holds %d messages, want the two delivered", n)
		}
	})

	t.Run("a member whose address is registered", func(t *testing.T) {
		ada, adaKey, _ := registeredMember(t, ctx, w, "ada", "agent")
		sealed := keyed(ada, adaKey)
		registered := w.domain + "/ada"

		sent, err := send(awid.SendMessageRequest{ToAddress: registered}, "names the registered address", sealed(registered))
		if err != nil {
			t.Fatalf("a mail naming the registered address: %v", err)
		}
		if body := showBody(t, ctx, bin, ada, w.teamID, sent.MessageID); body != "names the registered address" {
			t.Fatalf("it opened as %q", body)
		}
		_, err = send(awid.SendMessageRequest{ToAddress: registered}, "names another address", sealed(w.domain+"/eve"))
		refused(t, err, "encrypted envelope recipient address mismatch")
		_, err = send(awid.SendMessageRequest{ToAddress: registered}, "names no address", sealed(""))
		refused(t, err, "encrypted envelope recipient address mismatch")
		_, err = send(awid.SendMessageRequest{ConversationID: sent.ConversationID}, "later, naming another", sealed(w.domain+"/eve"))
		refused(t, err, "encrypted envelope recipient address mismatch")
		if n := held(t, ada); n != 1 {
			t.Fatalf("the recipient holds %d messages, want the one delivered", n)
		}
	})
}
