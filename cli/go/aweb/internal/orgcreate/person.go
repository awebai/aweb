package orgcreate

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"sync"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// OpenFounderPerson opens the existing subject only, never the controller or
// team key. Selecting custody does not rerun founding or recreate anything.
// What it signs with is checked against this machine's records only: whoever
// accepts the signature checks that the person is current.
//
// The founder home is held, shared, only while it is opened: the founding's
// state and the key are read under the lock, and then the lock is released.
// The signer signs from what it read, and checks the person's record again at
// each signature. So a command that signs for hours (aweb mail sync) does not
// keep a command that needs the home alone (a seat's admission, a member's
// removal) from it. Nothing changes a completed founding's subject key.
func OpenFounderPerson(ctx context.Context, home, domain string) (personlocal.PersonSigner, error) {
	person, _, err := openFounderPerson(ctx, home, domain, false)
	return person, err
}

// FounderStatus checks the selected local subject and its current registered
// identity. An own-domain founder has no hosted session to check.
func FounderStatus(ctx context.Context, selection personlocal.Selection, resolver awid.TXTResolver) (string, error) {
	person, op, err := openFounderPerson(ctx, selection.Home, selection.Domain, true)
	if err != nil {
		return "", err
	}
	defer person.Close()
	if selection.ID != person.ID || selection.Domain != person.Domain || selection.Registry != person.Registry {
		return "", &personlocal.SelectionError{Code: "selected_person_mismatch", Message: "The selected founder does not match the retained original. Select the original founder explicitly."}
	}
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.TrustRegistryOrigin(person.Registry); err != nil {
		return "", err
	}
	op.options.Resolver = resolver
	if err := op.currentFounder(ctx, registry); err != nil {
		return "", err
	}
	return person.DIDKey, nil
}

// openFounderPerson opens the founder home shared and returns its subject's
// signer. With hold the home stays held until the signer is closed, for a
// caller that goes on to use the operation; without it the home is released
// before the signer is returned.
func openFounderPerson(ctx context.Context, home, domain string, hold bool) (personlocal.PersonSigner, *operation, error) {
	var none personlocal.PersonSigner
	if err := protected(home, true); err != nil {
		return none, nil, err
	}
	if err := protected(filepath.Join(home, "founder.json"), false); err != nil {
		return none, nil, err
	}
	op, done, err := beginUnder(Options{Home: home, Domain: domain}, false, true)
	if err != nil {
		return none, nil, err
	}
	key, err := loadKey(op.state.FounderKey)
	if err != nil {
		done()
		return none, nil, err
	}
	var keyMu sync.Mutex
	var release sync.Once
	closed := false
	close := func() {
		keyMu.Lock()
		defer keyMu.Unlock()
		if !closed {
			closed = true
			clear(key)
			release.Do(done)
		}
	}
	fail := func(err error) (personlocal.PersonSigner, *operation, error) {
		close()
		return none, nil, err
	}
	s := op.state
	if !s.Completed || s.Chain == nil || did(key) != s.FounderDID || awid.ComputeStableID(key.Public().(ed25519.PublicKey)) != s.FounderID {
		return fail(fmt.Errorf("the original founder identity is incomplete or its key changed; resume the original founding"))
	}
	match := func() (string, error) {
		return personlocal.MatchRecord(s.FounderID, s.Domain, s.FounderDID, s.Registry, s.Chain)
	}
	dir, err := match()
	if err != nil {
		return fail(err)
	}
	chain, err := awid.IDChainFromBundle(s.Chain)
	if err != nil {
		return fail(err)
	}
	out := personlocal.PersonSigner{ID: s.FounderID, DIDKey: s.FounderDID, Domain: s.Domain, Registry: s.Registry, Chain: chain.Bundle(), RecordDir: dir, Close: close}
	if !hold {
		release.Do(done)
	}
	// withKey runs use with the founder's key, while the command goes on and
	// the person's record still matches the original founding.
	withKey := func(use func(ed25519.PrivateKey) error) error {
		keyMu.Lock()
		ended := closed || ctx.Err() != nil
		keyMu.Unlock()
		if ended {
			return fmt.Errorf("the selected-person command has ended")
		}
		if _, err := match(); err != nil {
			return err
		}
		keyMu.Lock()
		defer keyMu.Unlock()
		if closed || ctx.Err() != nil {
			return fmt.Errorf("the selected-person command has ended")
		}
		return use(key)
	}
	out.Sign = func(raw []byte, description string) (signer string, signature []byte, err error) {
		err = withKey(func(key ed25519.PrivateKey) error {
			signer, signature, err = awid.KeySigner(key)(raw)
			return err
		})
		return signer, signature, err
	}
	out.EncryptionKey = func(counter uint32) (derived *ecdh.PrivateKey, err error) {
		err = withKey(func(key ed25519.PrivateKey) error {
			derived, err = awid.DerivePersonEncryptionKey(key, counter)
			return err
		})
		return derived, err
	}
	return out, op, nil
}
