package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// The person an issuance invitation's request is signed as: a founder the
// retained selection names exactly signs through her selected custody, with
// no terminal, and the request carries her own chain (the founder's
// protected original on the real stack; the holder's acceptance of it needs
// a holder for her domain, which a self-hosted founding does not have).
func TestSelectedFounderSignsAnInvitationRequestThroughCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	record, err := awconfig.LoadHumanRecord(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	show := &bytes.Buffer{}

	request, err := openPersonRequest(ctx, noKeychain(t, selection.ID, selection.Domain, show), w.stack.TXTResolver(), "invite bob@example.com to an ID under "+selection.Domain)
	if err != nil {
		t.Fatalf("the selected founder's invitation request: %v", err)
	}
	defer request.close()
	payload := []byte("POST https://holder.example.test/v1/issuance/invitations")
	didKey, signature, err := request.sign(payload, "probe")
	if err != nil {
		t.Fatalf("sign through the selected custody: %v", err)
	}
	public, err := awid.ExtractPublicKey(didKey)
	if err != nil || didKey != record.DIDKey || !ed25519.Verify(public, payload, signature) {
		t.Fatalf("signed as %s (%v), want a valid signature by the founder's %s", didKey, err, record.DIDKey)
	}
	if leaf := request.chain.Leaf(); leaf.ID() != selection.ID || leaf.Domain() != selection.Domain {
		t.Fatalf("the request carries the chain of %s of %s, not the founder's", leaf.ID(), leaf.Domain())
	}
	if !strings.Contains(show.String(), "Sign as "+selection.ID+" to signature 1: invite bob@example.com to an ID under "+selection.Domain+"; probe.") {
		t.Fatalf("the founder was not told what she signs: %q", show.String())
	}
}

// The selection names the founder and --human names her, but her custody
// cannot open: the request is refused, and the keychain is never tried.
func TestSelectedCustodyRefusesAnInvitationRequestWithoutTheKeychain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	if err := os.Chmod(w.home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(w.home, 0o700) })
	if _, err := openPersonRequest(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), w.stack.TXTResolver(), "invite"); err == nil || strings.Contains(err.Error(), "no terminal here") {
		t.Fatalf("an unopenable selected custody: %v; want its refusal, not a keychain attempt", err)
	}
}

// With the founder selected, --human naming another person, a keychain
// person, takes that person's keychain and terminal, unchanged.
func TestInvitationRequestForAnotherPersonUsesTheirKeychain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selectedFounder(t, w)
	prompts := 0
	person := personTerminal(w.person)
	person.Prompt = func(string) ([]byte, error) { prompts++; return []byte(personPassphrase), nil }
	request, err := openPersonRequest(ctx, person, w.stack.TXTResolver(), "invite")
	if err != nil {
		t.Fatalf("the keychain person's request: %v", err)
	}
	defer request.close()
	if didKey, _, err := request.sign([]byte("payload"), "probe"); err != nil || didKey != w.person.Person.DIDKey || prompts != 1 {
		t.Fatalf("signed as %s (%v) after %d prompts, want the keychain person's key after one", didKey, err, prompts)
	}
}

// Approving an independent comparison needs the inviter at a terminal even
// when her selected custody could sign: without one it is refused before
// anything is signed or sent.
func TestApprovalUnderSelectedCustodyNeedsTheInvitersTerminal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	show := &bytes.Buffer{}
	_, err := executeIDInviteApprove(ctx, noKeychain(t, selection.ID, selection.Domain, show), "https://holder.example.test", "30000000-0000-4000-8000-000000000001", w.stack.TXTResolver())
	if err == nil || !strings.Contains(err.Error(), "approving needs you at this terminal") {
		t.Fatalf("approval without a terminal: %v", err)
	}
	if show.Len() != 0 {
		t.Fatalf("something was signed before the refusal: %q", show.String())
	}
}
