package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
)

type answeredMessage struct {
	MessageID          string                  `json:"message_id"`
	Body               string                  `json:"body"`
	VerificationStatus awid.VerificationStatus `json:"verification_status"`
	Responsibility     *awid.SenderAnswers     `json:"responsibility"`
}

// The person of an agent is ended. What the agent wrote before keeps its sender,
// and says that this is over; what came after does not. With an address and
// without, by every reader.
func TestWhatAnAgentWroteBeforeItsPersonEndedKeepsItsSender(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	previous := identityPinResolver
	identityPinResolver = w.stack.TXTResolver()
	t.Cleanup(func() { identityPinResolver = previous })
	bob, _, _ := keyedMember(t, ctx, w, "bob")
	patHome, patKey, _ := registeredMember(t, ctx, w, "pat", "human")
	chain, err := awconfig.LoadInstalledIDChain(patHome.Root)
	if err != nil {
		t.Fatal(err)
	}
	pat := idHolder{id: awid.ComputeStableID(patKey.Public().(ed25519.PublicKey)), didKey: didOf(patKey), key: patKey, chain: chain.Bundle}
	ada, _, _ := registeredMemberAt(t, ctx, w, "ada", "agent", &pat, "")
	eve, _, _ := registeredMemberAt(t, ctx, w, "eve", "agent", &pat, string(awid.AddressClaimCustodySelf))
	run := func(home string, args ...string) string {
		t.Helper()
		r := runCommandLine(t, w.stack.TXTResolver(), home, append([]string{"--team", w.teamID}, args...)...)
		if r.exit != 0 {
			t.Fatalf("%q: exit %d; %s %s", args, r.exit, r.stdout, r.stderr)
		}
		return string(r.stdout)
	}
	var chats []string
	write := func(when string) {
		t.Helper()
		for who, home := range map[string]string{"ada": ada.Root, "eve": eve.Root} {
			run(home, "mail", "send", "--to", "bob", "--subject", who+" "+when, "--body", who+" "+when)
			var chat struct {
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal([]byte(run(home, "chat", "send-and-leave", "bob", who+" "+when, "--start-conversation", "--json")), &chat); err != nil {
				t.Fatal(err)
			}
			chats = append(chats, chat.SessionID)
		}
	}
	read := func() map[string]answeredMessage {
		t.Helper()
		all := map[string]answeredMessage{}
		add := func(kind, answer string) {
			t.Helper()
			var page struct {
				Messages []answeredMessage `json:"messages"`
			}
			if err := json.Unmarshal([]byte(answer), &page); err != nil {
				t.Fatalf("%s: %v; %s", kind, err, answer)
			}
			for _, m := range page.Messages {
				all[kind+" "+m.Body] = m
			}
		}
		add("mail", run(bob.Root, "mail", "inbox", "--show-all", "--json"))
		for _, session := range chats {
			add("chat", run(bob.Root, "chat", "history", "--session-id", session, "--json"))
		}
		return all
	}
	check := func(all map[string]answeredMessage, when string, status awid.VerificationStatus, reason string, ended bool) {
		t.Helper()
		for _, what := range []string{"mail ada ", "mail eve ", "chat ada ", "chat eve "} {
			m, found := all[what+when]
			if !found || m.VerificationStatus != status || m.Responsibility == nil || m.Responsibility.Reason != reason || (m.Responsibility.EndedAt != "") != ended {
				t.Errorf("%s: %+v, %+v; want %s, %s, ended since %v", what+when, m, m.Responsibility, status, reason, ended)
			}
		}
	}

	write("before")
	all := read()
	check(all, "before", awid.Verified, "verified", false)
	if human := all["mail ada before"].Responsibility.HumanID; human == nil || *human != pat.id {
		t.Errorf("ada answers to %v, want %s", human, pat.id)
	}
	awaitSecondAfter(t, ctx, time.Now()) // The service gives a message's time in whole seconds.
	cutoff := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	write("after")
	head, err := idRevokeHead(ctx, idexchange.StatusAt(w.registry, w.stack.TXTResolver(), w.stack.RegistryURL), w.domain, pat.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.registry.RevokeIDCertificateAt(ctx, w.stack.RegistryURL, w.domain, pat.id, awid.KeySigner(w.namespaceKey), &head, &cutoff); err != nil {
		t.Fatal(err)
	}
	all = read()
	check(all, "before", awid.Verified, "verified", true)
	check(all, "after", awid.Failed, "revoked", false)

	for when, words := range map[string]string{"before": "[this identity has ended since]", "after": "[VERIFICATION FAILED: this identity has ended]"} {
		m := all["mail ada "+when]
		if tag := formatVerificationTag(m.VerificationStatus, m.Responsibility); tag != " "+words {
			t.Errorf("a person reads of the one %s: %q", when, tag)
		}
	}
}
