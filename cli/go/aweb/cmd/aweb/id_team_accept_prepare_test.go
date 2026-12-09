package main

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

func TestHostedAcceptPreparationKeepsOneOriginalExchange(t *testing.T) {
	home, e, _, original := hostedAcceptLocalOwner(t)
	chain, err := hostedAcceptRequestChain(original.private().Request)
	if err != nil {
		t.Fatal(err)
	}
	store := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(home.Root)}
	put := func(id string, requestStamp, importStamp *awid.IDEffectStamp) {
		t.Helper()
		request, err := awid.SignIDCertificateRequest(map[string]any{"v": 1, "type": "aweb.id-certificate-request", "operation": "issue", "request_id": id, "invitation_id": original.meta.InviteID, "old_certificate": nil, "id": e.seat.DIDKey, "subject_key": e.seat.DIDKey, "domain": e.binding.Issuer.Domain, "parent": map[string]any{"kind": "identity", "id": e.binding.Issuer.ID}, "kind": "agent"}, awid.KeySigner(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32))))
		if err != nil {
			t.Fatal(err)
		}
		response, err := awid.EncodeIDCertificateResponse(id, chain.Bundle())
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Put(&awconfig.IDOutgoingRequest{RequestID: id, InvitationID: original.meta.InviteID, Request: string(request), Response: string(response), State: awconfig.IDRequestImported, Effects: &awconfig.IDRequestEffects{Request: requestStamp, Import: importStamp}}); err != nil {
			t.Fatal(err)
		}
	}
	stamp := func() *awid.IDEffectStamp {
		return &awid.IDEffectStamp{BindingID: e.binding.BindingID, AttemptKey: e.attemptKey, IntentSHA256: e.intent}
	}
	first := "20000000-0000-4000-8000-000000000002"
	put(first, stamp(), stamp())
	selected, err := hostedAcceptPreparation(home.Root, e.binding, e.seat)
	if err != nil || selected.RequestID != first {
		t.Fatalf("original preparation: %v", err)
	}
	// A second unguarded imported exchange is not adopted as this binding's.
	second := "30000000-0000-4000-8000-000000000003"
	put(second, nil, nil)
	selected, err = hostedAcceptPreparation(home.Root, e.binding, e.seat)
	if err != nil || selected.RequestID != first {
		t.Fatalf("unguarded neighbour displaced the original: %v", err)
	}
	// Either half of another guarded exchange prevents a first-row decision.
	put(second, stamp(), nil)
	if _, err := hostedAcceptPreparation(home.Root, e.binding, e.seat); err == nil {
		t.Fatal("an incomplete competing original was ignored")
	}
	put(second, stamp(), stamp())
	if _, err := hostedAcceptPreparation(home.Root, e.binding, e.seat); err == nil {
		t.Fatal("two complete originals were reduced to one")
	}
}
