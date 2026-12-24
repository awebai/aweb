package founderauth

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"fmt"
	"sync"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

type PersonSigner = personlocal.PersonSigner

// OpenSelectedPerson exposes the retained public identity and a command-owned
// signing callback; it never returns private key bytes or synthesises a TTY.
// Membership installation uses RecordDir, the canonical HumanRecord directory.
// What it signs with is checked against this machine's records only: whoever
// accepts the signature checks that the person is current.
func OpenSelectedPerson(ctx context.Context, expectedID, expectedDomain string) (PersonSigner, error) {
	var none PersonSigner
	selection, err := personlocal.Selected()
	if err != nil {
		return none, err
	}
	if err := personlocal.CheckSelection(selection, expectedID, expectedDomain); err != nil {
		return none, err
	}
	return openSelectedPerson(ctx, selection)
}

// OpenRetainedPerson opens only the original custody retained by the caller.
// The complete selection is checked before opening either kind of custody.
func OpenRetainedPerson(ctx context.Context, expected personlocal.Selection) (PersonSigner, error) {
	current, err := personlocal.Selected()
	if err != nil || current != expected {
		return PersonSigner{}, refusal("selected_person_mismatch", "The retained person changed before custody could be opened.")
	}
	return openSelectedPerson(ctx, expected)
}

func openSelectedPerson(ctx context.Context, selection personlocal.Selection) (PersonSigner, error) {
	var none PersonSigner
	expectedID, expectedDomain := selection.ID, selection.Domain
	if selection.Kind == "founder" {
		person, err := orgcreate.OpenFounderPerson(ctx, selection.Home, selection.Domain)
		if err != nil {
			return none, err
		}
		if person.ID != expectedID || person.Domain != expectedDomain {
			person.Close()
			return none, refusal("selected_person_mismatch", "The original founder home names another person; select the requested person's original custody.")
		}
		return person, nil
	}
	if selection.Kind != "hosted" {
		return none, fmt.Errorf("unsupported selected-person custody")
	}
	p, err := OpenExisting(Options{Origin: selection.Origin, Address: selection.Address, Home: selection.Home, Registry: selection.Registry, IssuerDomain: selection.Domain, signing: true})
	if err != nil {
		return none, err
	}
	fail := func(err error) (PersonSigner, error) { p.Close(); return none, err }
	if held := p.Held(); held != nil && held.ID == expectedID {
		return fail(refusal("service_custody", "The service holds this person's key, so nothing on this machine can sign as them. aweb machine add asks the service for this machine's signature; anything else that signs as the person is done in the browser."))
	}
	if p.ID() != expectedID || p.state.IssuerDomain != expectedDomain {
		return fail(refusal("selected_person_mismatch", "The original sign-in home names another person; select the requested person's original custody."))
	}
	if len(p.state.Response) == 0 {
		return fail(errNoRetainedApproval)
	}
	if err := p.checkResponse(p.state.Response); err != nil {
		return fail(err)
	}
	dir, err := personlocal.MatchRecord(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, p.state.Chain)
	if err != nil {
		return fail(err)
	}
	chain, err := awid.IDChainFromBundle(p.state.Chain)
	if err != nil {
		return fail(err)
	}
	var keyMu sync.Mutex
	closed := false
	close := func() {
		keyMu.Lock()
		defer keyMu.Unlock()
		if !closed {
			closed = true
			p.Close()
		}
	}
	signer := PersonSigner{ID: p.ID(), DIDKey: p.Key(), Domain: p.state.IssuerDomain, Registry: p.state.Registry, Chain: chain.Bundle(), RecordDir: dir, Close: close}
	// withKey runs use with the person's key, while the command goes on and
	// the person's record still matches the original sign-in.
	withKey := func(use func(ed25519.PrivateKey) error) error {
		keyMu.Lock()
		ended := closed || ctx.Err() != nil
		keyMu.Unlock()
		if ended {
			return fmt.Errorf("the selected-person command has ended")
		}
		if _, err := personlocal.MatchRecord(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, p.state.Chain); err != nil {
			return err
		}
		keyMu.Lock()
		defer keyMu.Unlock()
		if closed || ctx.Err() != nil {
			return fmt.Errorf("the selected-person command has ended")
		}
		return use(p.key)
	}
	signer.Sign = func(raw []byte, description string) (did string, signature []byte, err error) {
		err = withKey(func(key ed25519.PrivateKey) error {
			did, signature, err = awid.KeySigner(key)(raw)
			return err
		})
		return did, signature, err
	}
	signer.EncryptionKey = func(counter uint32) (derived *ecdh.PrivateKey, err error) {
		err = withKey(func(key ed25519.PrivateKey) error {
			derived, err = awid.DerivePersonEncryptionKey(key, counter)
			return err
		})
		return derived, err
	}
	return signer, nil
}
