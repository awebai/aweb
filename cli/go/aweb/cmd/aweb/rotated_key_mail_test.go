package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// Encrypted mail names the signing key its reader had when it was sent. The
// reader's did:aw decides, so an identity that has replaced its signing key,
// here twice, still reads the mail it received and its own copy of the mail it
// sent, as well as what comes after (docs/e2e-messaging-contract.md,
// "Key-Wrap Binding").
func TestEncryptedMailIsReadAfterTheIdentityKeyRotates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	bob, _, _ := registeredMember(t, ctx, w, "bob", "agent")
	pat, patKey, _ := registeredMember(t, ctx, w, "pat", "agent")
	run := func(home string, args ...string) awebRun {
		t.Helper()
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil, append([]string{"--identity-home", home}, args...)...)
	}
	for _, home := range []string{bob.Root, pat.Root} {
		if r := run(home, "--team", w.teamID, "id", "encryption-key", "setup", "--json"); r.exit != 0 {
			t.Fatalf("setup: %s %s", r.stdout, r.stderr)
		}
	}
	send := func(from, to, body string) string {
		t.Helper()
		return decodeSend(t, run(from, "--team", w.teamID, "mail", "send", "--to-address", w.domain+"/"+to, "--subject", "s", "--body-file", bodyFile(t, body), "--e2ee", "--json")).MessageID
	}
	received, sent := send(bob.Root, "pat", "to pat"), send(pat.Root, "bob", "from pat")
	reads := func(when, id, body string) {
		t.Helper()
		r := run(pat.Root, "mail", "show", "--message-id", id, "--json")
		var shown struct {
			Messages []struct {
				Body               string `json:"body"`
				VerificationStatus string `json:"verification_status"`
				DecryptError       string `json:"decrypt_error"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(r.stdout, &shown); err != nil || r.exit != 0 || len(shown.Messages) != 1 ||
			shown.Messages[0].Body != body || shown.Messages[0].VerificationStatus != string(awid.Verified) {
			t.Errorf("%s, pat's read of %q: exit %d; stdout=%s stderr=%s", when, body, r.exit, r.stdout, r.stderr)
		}
	}
	reads("before", received, "to pat")
	reads("before", sent, "from pat")
	// The registry's log dates a key change to the second, and mail signed by
	// a replaced key verifies when it came before the change.
	time.Sleep(2 * time.Second)
	// The service keeps the status of pat's ID, read under the first key, for
	// 60 seconds (TestMailReplyContinuesAfterTheIdentityKeyRotates).
	key := rotateIdentityKey(t, ctx, w, pat, rotateIdentityKey(t, ctx, w, pat, patKey, "pat"), "pat")
	time.Sleep(61 * time.Second)
	reissueMembership(t, ctx, w, pat, key)
	reads("after two rotations", received, "to pat")
	reads("after two rotations", sent, "from pat")

	// Mail after the rotation, both ways: pat's encryption key is announced
	// again under the new signing key.
	if r := run(pat.Root, "--team", w.teamID, "id", "encryption-key", "setup", "--json"); r.exit != 0 {
		t.Fatalf("setup after the rotations: %s %s", r.stdout, r.stderr)
	}
	reads("new mail", send(bob.Root, "pat", "to pat's new key"), "to pat's new key")
	reads("new mail", send(pat.Root, "bob", "from pat's new key"), "from pat's new key")
}
