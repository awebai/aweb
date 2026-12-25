package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// claimant is a member who sends, with what they really are.
type claimant struct {
	key    ed25519.PrivateKey
	public []byte // their encryption key
	home   standinghome.Home
}

// claim is one stored message as its reader gets it: sealed and signed by the
// sender's own key, naming this stable ID and address.
type claim struct {
	sender            string
	stableID, address string
	want              awid.VerificationStatus
	// row, when set, is what the service's own fields say of the sender.
	row map[string]any
	// sealed is the envelope, the same at every read.
	sealed *awid.E2EEMessageEnvelope
}

// reseal gives each claimed message in a service's answer the envelope that
// its sender would have sealed for it with the claimed sender fields.
func reseal(t *testing.T, value any, claimed func(messageID string) (claimant, *claim), recipient awid.E2EERecipientKey) bool {
	changed := false
	switch node := value.(type) {
	case map[string]any:
		id, _ := node["message_id"].(string)
		sender, c := claimed(id)
		if raw := node["encrypted_envelope"]; c != nil && raw != nil {
			var stored awid.E2EEMessageEnvelope
			encoded, _ := json.Marshal(raw)
			if err := json.Unmarshal(encoded, &stored); err != nil {
				t.Errorf("stored envelope: %v", err)
				return false
			}
			assertion, err := awid.BuildEncryptionKeyAssertion(sender.key, didOf(sender.key), c.stableID, sender.public, "", time.Now())
			if err != nil {
				t.Errorf("assertion for %+v: %v", c, err)
				return false
			}
			sealed, err := awid.EncryptE2EEMessage(awid.E2EEEncryptMessageParams{
				Kind: stored.Kind, MessageID: stored.MessageID, ConversationID: stored.ConversationID, Subject: "Claim", Body: "claim",
				Sender: awid.E2EESenderKey{SigningKey: sender.key, DID: didOf(sender.key), StableID: c.stableID, Address: c.address,
					TeamID: stored.From.TeamID, EncryptionKey: assertion},
				Recipients: []awid.E2EERecipientKey{recipient},
			})
			if err != nil {
				t.Errorf("seal %+v: %v", c, err)
				return false
			}
			if c.sealed == nil {
				c.sealed = sealed
			}
			node["encrypted_envelope"] = c.sealed
			for name, value := range c.row {
				node[name] = value
			}
			return true
		}
		for _, child := range node {
			changed = reseal(t, child, claimed, recipient) || changed
		}
	case []any:
		for _, child := range node {
			changed = reseal(t, child, claimed, recipient) || changed
		}
	}
	return changed
}

// On the real service, a message is verified only when the service or the
// registry confirms every sender field its envelope claims, and each reader
// gives it the same status.
func TestAMessageIsVerifiedOnlyWithEverySenderFieldItClaims(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	var mu sync.Mutex
	senders, claims := map[string]claimant{}, map[string]*claim{}
	mails, chats, sessions := map[string]string{}, map[string]string{}, map[string]string{}
	var bob awid.E2EERecipientKey
	w := newRewrittenWorld(t, ctx, func(answer any) bool {
		mu.Lock()
		defer mu.Unlock()
		return reseal(t, answer, func(id string) (claimant, *claim) {
			c := claims[id]
			if c == nil {
				return claimant{}, nil
			}
			return senders[c.sender], c
		}, bob)
	}, "AWID_RATE_LIMITS=did_log=1000,did_key=1000,did_head=1000,address_get=1000,namespace_get=1000") // Two readers ask from one address, more in a minute than one does.
	home, bobKey, _ := registeredMember(t, ctx, w, "bob", "agent")
	bobAddress := w.domain + "/bob"
	publishAtRegistry(t, ctx, w, home, bobKey)
	active, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if err != nil {
		t.Fatal(err)
	}
	bob = awid.E2EERecipientKey{DID: didOf(bobKey), StableID: awid.ComputeStableID(bobKey.Public().(ed25519.PublicKey)), EncryptionKey: active.Assertion}

	// Lena has no registered ID, Sam has one and no address, Carol has both.
	// Ola has no registered ID and is of another team.
	ops := *w
	ops.team, ops.teamID, ops.teamKey = "ops", awid.BuildTeamID(w.domain, "ops"), newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, w.stack.TXTResolver(), w.stack.RegistryURL, w.domain, ops.team, "Ops", didOf(ops.teamKey), w.namespaceKey); err != nil {
		t.Fatal(err)
	}
	stable, address := map[string]string{}, map[string]string{"lena": w.domain + "/lena", "carol": w.domain + "/carol", "ola": w.domain + "/ola"}
	add := func(alias string, home standinghome.Home, key ed25519.PrivateKey) {
		active, err := standinghome.LoadActiveEncryptionKey(home.Root)
		if err != nil {
			t.Fatal(err)
		}
		senders[alias] = claimant{key: key, public: active.Private.PublicKey().Bytes(), home: home}
	}
	lenaHome, lenaKey, _ := keyedMember(t, ctx, w, "lena")
	add("lena", lenaHome, lenaKey)
	olaHome, olaKey, _ := keyedMember(t, ctx, &ops, "ola")
	add("ola", olaHome, olaKey)
	for alias, custody := range map[string]string{"sam": "", "carol": string(awid.AddressClaimCustodySelf)} {
		memberHome, key, _ := registeredMemberAt(t, ctx, w, alias, "agent", nil, custody)
		publishAtRegistry(t, ctx, w, memberHome, key)
		stable[alias] = awid.ComputeStableID(key.Public().(ed25519.PublicKey))
		add(alias, memberHome, key)
	}

	for name, c := range map[string]claim{
		"a local sender's own address":              {sender: "lena", address: address["lena"], want: awid.Verified},
		"a local sender, naming neither":            {sender: "lena", want: awid.Verified},
		"a registered sender's ID and address":      {sender: "carol", stableID: stable["carol"], address: address["carol"], want: awid.Verified},
		"a registered sender's ID, with no address": {sender: "sam", stableID: stable["sam"], want: awid.Verified},
		"another team's local sender":               {sender: "ola", address: address["ola"], want: awid.Verified},

		"another's address, from another team": {sender: "ola", address: address["carol"], want: awid.IdentityMismatch},
		"another's address, from another team, that the service repeats": {sender: "ola", address: address["carol"], want: awid.IdentityMismatch,
			row: map[string]any{"from_address": address["carol"]}},
		"their own address and another's ID, from another team": {sender: "ola", stableID: stable["carol"], address: address["ola"], want: awid.IdentityMismatch},
		// Not taken for a message of the reader's own, which would not be shown.
		"the reader's own ID":                  {sender: "lena", stableID: bob.StableID, want: awid.IdentityMismatch},
		"another's ID":                         {sender: "lena", stableID: stable["carol"], want: awid.IdentityMismatch},
		"their own address and another's ID":   {sender: "lena", stableID: stable["carol"], address: address["lena"], want: awid.IdentityMismatch},
		"another's ID and address":             {sender: "lena", stableID: stable["carol"], address: address["carol"], want: awid.IdentityMismatch},
		"another's address":                    {sender: "lena", address: address["carol"], want: awid.IdentityMismatch},
		"their registered ID, another address": {sender: "sam", stableID: stable["sam"], address: address["carol"], want: awid.IdentityMismatch},
		"another's ID, that the service repeats": {sender: "lena", stableID: stable["carol"], address: address["lena"], want: awid.IdentityMismatch,
			row: map[string]any{"from_stable_id": stable["carol"]}},
		"another address, that the service repeats": {sender: "sam", stableID: stable["sam"], address: address["carol"], want: awid.IdentityMismatch,
			row: map[string]any{"from_address": address["carol"]}},
	} {
		// What the service stores is an honest message of the sender's.
		var mail, chat struct {
			MessageID string `json:"message_id"`
			SessionID string `json:"session_id"`
		}
		for args, sent := range map[*[]string]any{
			{"mail", "send", "--to-address", bobAddress, "--subject", "Honest"}: &mail,
			{"chat", "send-and-leave", bobAddress, "--start-conversation"}:      &chat,
		} {
			home := senders[c.sender].home
			run := runCommandLine(t, w.stack.TXTResolver(), home.Root, append(*args, "--e2ee", "--body-file", bodyFile(t, "honest"))...)
			if err := json.Unmarshal(run.stdout, sent); err != nil || run.exit != 0 {
				t.Fatalf("%s: %v: exit %d; stdout=%s stderr=%s", name, err, run.exit, run.stdout, run.stderr)
			}
		}
		mu.Lock()
		mailed, chatted := c, c
		claims[mail.MessageID], claims[chat.MessageID] = &mailed, &chatted
		mu.Unlock()
		mails[mail.MessageID], chats[chat.MessageID], sessions[chat.SessionID] = name, name, c.sender
	}

	// What each reader says of each message, by its name.
	type answer struct {
		Messages []struct {
			MessageID          string                  `json:"message_id"`
			Body               string                  `json:"body"`
			VerificationStatus awid.VerificationStatus `json:"verification_status"`
		} `json:"messages"`
	}
	check := func(reader, messageID, body string, status awid.VerificationStatus) {
		t.Helper()
		name := mails[messageID] + chats[messageID]
		// The channel withholds the text of a sender who is another.
		want := claims[messageID].want
		if status != want || body != "claim" && (reader != "the channel" || want == awid.Verified || strings.Contains(body, "claim\n")) {
			t.Errorf("%s, %s: %q, %s; want %s", reader, name, body, status, want)
		}
	}
	read := func(args ...string) answer {
		t.Helper()
		run := runCommandLine(t, w.stack.TXTResolver(), home.Root, append([]string{"--team", w.teamID}, args...)...)
		var got answer
		if err := json.Unmarshal(run.stdout, &got); err != nil || run.exit != 0 {
			t.Fatalf("%v: %v: exit %d; stdout=%s stderr=%s", args, err, run.exit, run.stdout, run.stderr)
		}
		return got
	}

	// The channel first: the reads below mark what they show.
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	preload := filepath.Join(t.TempDir(), "dns.cjs")
	if err := os.WriteFile(preload, []byte(fmt.Sprintf("require('node:dns').setServers([%q]);\n", w.stack.zoneAddress())), 0o600); err != nil {
		t.Fatal(err)
	}
	channel := exec.CommandContext(ctx, executable, "--identity-home", home.Root, "channel", "stdio")
	channel.Env = append(os.Environ(), "HOME="+t.TempDir(), clientZoneEnv+"="+w.stack.zoneAddress(),
		"SSL_CERT_FILE="+w.stack.RegistryCAFile, "NODE_EXTRA_CA_CERTS="+w.stack.RegistryCAFile, "NODE_OPTIONS=--require="+preload)
	channel.Cancel = func() error { return channel.Process.Signal(os.Interrupt) }
	channel.WaitDelay = 5 * time.Second
	var diagnostics bytes.Buffer
	channel.Stderr = &diagnostics
	awakenings, err := channel.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	input, err := channel.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := channel.Start(); err != nil {
		t.Fatal(err)
	}
	delivered := map[string]bool{}
	for scan := bufio.NewScanner(awakenings); len(delivered) < len(claims) && scan.Scan(); {
		var line struct {
			Content string            `json:"content"`
			Meta    map[string]string `json:"meta"`
		}
		if err := json.Unmarshal(scan.Bytes(), &line); err != nil {
			t.Fatalf("channel line %s: %v", scan.Text(), err)
		}
		if id := line.Meta["message_id"]; claims[id] != nil && !delivered[id] {
			delivered[id] = true
			check("the channel", id, line.Content, awid.VerificationStatus(line.Meta["trust_status"]))
		}
	}
	if len(delivered) != len(claims) {
		t.Errorf("the channel delivered %d of %d messages: %s", len(delivered), len(claims), diagnostics.String())
	}
	_ = input.Close()
	_ = channel.Cancel()
	_ = channel.Wait()

	for id := range mails {
		for _, message := range read("mail", "show", "--message-id", id).Messages {
			check("mail show", message.MessageID, message.Body, message.VerificationStatus)
		}
	}
	for session, alias := range sessions {
		messages := read("chat", "history", "--session-id", session).Messages
		if len(messages) == 0 {
			t.Errorf("%s's chat has no history", alias)
		}
		for _, message := range messages {
			check("chat history", message.MessageID, message.Body, message.VerificationStatus)
		}
	}
}
