package orgcreate

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"sync"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/registryselection"
)

// OpenFounderPerson opens the existing subject only, never the controller or
// team key. Selecting custody does not rerun founding or recreate anything.
// resolver supplies DNS evidence through the existing pin/status owners; nil
// keeps their OS-resolver default. It never chooses a different registry pin.
func OpenFounderPerson(ctx context.Context, home, domain string, resolver awid.TXTResolver) (personlocal.PersonSigner, error) {
	var none personlocal.PersonSigner
	if err := protected(home, true); err != nil {
		return none, err
	}
	if err := protected(filepath.Join(home, "founder.json"), false); err != nil {
		return none, err
	}
	op, done, err := beginUnder(Options{Home: home, Domain: domain}, false, true)
	if err != nil {
		return none, err
	}
	key, err := loadKey(op.state.FounderKey)
	if err != nil {
		done()
		return none, err
	}
	var keyMu sync.Mutex
	closed := false
	close := func() {
		keyMu.Lock()
		defer keyMu.Unlock()
		if !closed {
			closed = true
			clear(key)
			done()
		}
	}
	fail := func(err error) (personlocal.PersonSigner, error) { close(); return none, err }
	s := op.state
	if !s.Completed || s.Chain == nil || did(key) != s.FounderDID || awid.ComputeStableID(key.Public().(ed25519.PublicKey)) != s.FounderID {
		return fail(fmt.Errorf("the original founder identity is incomplete or its key changed; resume the original founding"))
	}
	// The command's one reader of the registry, so its checks share a status
	// answer while that is fresh.
	c := awid.NewAWIDRegistryClient(nil, resolver)
	if s.RegistryTrusted {
		if err := c.TrustRegistryOrigin(s.Registry); err != nil {
			return fail(err)
		}
	}
	status := awid.NewIDStatusClient(c, resolver)
	status.Authority = func(ctx context.Context, domain string) (awid.DomainAuthority, error) {
		if domain != s.Domain {
			return awid.DomainAuthority{}, fmt.Errorf("unexpected selected-person namespace")
		}
		return registryselection.CheckPin(ctx, resolver, domain, s.Registry)
	}
	status.Route = func(ctx context.Context, domain string) (string, error) {
		if _, err := status.Authority(ctx, domain); err != nil {
			return "", err
		}
		return s.Registry, nil
	}
	current := func() error {
		// The namespace's _awid record is checked against the pinned registry
		// every time. A person's current validity survives ordinary namespace
		// key history; founding's stronger original-admin/controller checks are
		// not imposed on later personal actions. The identity verifier checks
		// those epochs.
		if _, err := status.Authority(ctx, s.Domain); err != nil {
			return err
		}
		if err := personlocal.CheckCurrent(ctx, status, s.FounderID, s.FounderDID, s.Domain, s.Chain); err != nil {
			return err
		}
		_, err := personlocal.MatchRecord(s.FounderID, s.Domain, s.FounderDID, s.Registry, s.Chain)
		return err
	}
	if err := current(); err != nil {
		return fail(err)
	}
	dir, err := personlocal.MatchRecord(s.FounderID, s.Domain, s.FounderDID, s.Registry, s.Chain)
	if err != nil {
		return fail(err)
	}
	chain, err := awid.IDChainFromBundle(s.Chain)
	if err != nil {
		return fail(err)
	}
	out := personlocal.PersonSigner{Status: status, ID: s.FounderID, DIDKey: s.FounderDID, Domain: s.Domain, Registry: s.Registry, Chain: chain.Bundle(), RecordDir: dir, Close: close}
	out.Sign = func(raw []byte, description string) (string, []byte, error) {
		keyMu.Lock()
		ended := closed || ctx.Err() != nil
		keyMu.Unlock()
		if ended {
			return "", nil, fmt.Errorf("the selected-person command has ended")
		}
		if err := current(); err != nil {
			return "", nil, err
		}
		// Public waits never hold the key lock, so Close can finish promptly.
		// Rejoin lifetime after them and keep the key owned through signing.
		keyMu.Lock()
		defer keyMu.Unlock()
		if closed || ctx.Err() != nil {
			return "", nil, fmt.Errorf("the selected-person command has ended")
		}
		return awid.KeySigner(key)(raw)
	}
	return out, nil
}
