package founderauth

import (
	"context"
	"fmt"
	"sync"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

type PersonSigner = personlocal.PersonSigner

// OpenSelectedPerson exposes current public identity and a command-owned
// signing callback; it never returns private key bytes or synthesises a TTY.
// Membership installation uses RecordDir, the canonical HumanRecord directory.
// resolver is the command's DNS source for each current check; nil keeps the
// existing OS-resolver default and never overrides the retained registry pin.
func OpenSelectedPerson(ctx context.Context, expectedID, expectedDomain string, resolver awid.TXTResolver) (PersonSigner, error) {
	var none PersonSigner
	selection, err := personlocal.Selected()
	if err != nil {
		return none, err
	}
	if err := personlocal.CheckSelection(selection, expectedID, expectedDomain); err != nil {
		return none, err
	}
	if selection.Kind == "founder" {
		person, err := orgcreate.OpenFounderPerson(ctx, selection.Home, selection.Domain, resolver)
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
	p, err := OpenExisting(Options{Origin: selection.Origin, Address: selection.Address, Home: selection.Home, Registry: selection.Registry, IssuerDomain: selection.Domain, Resolver: resolver, signing: true})
	if err != nil {
		return none, err
	}
	fail := func(err error) (PersonSigner, error) { p.Close(); return none, err }
	if p.ID() != expectedID || p.state.IssuerDomain != expectedDomain {
		return fail(refusal("selected_person_mismatch", "The original sign-in home names another person; select the requested person's original custody."))
	}
	if err := p.CurrentIdentity(ctx); err != nil {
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
	_, status, err := p.reader()
	if err != nil {
		return fail(err)
	}
	signer := PersonSigner{Status: status, ID: p.ID(), DIDKey: p.Key(), Domain: p.state.IssuerDomain, Registry: p.state.Registry, Chain: chain.Bundle(), RecordDir: dir, Close: close}
	signer.Sign = func(raw []byte, description string) (string, []byte, error) {
		keyMu.Lock()
		ended := closed || ctx.Err() != nil
		keyMu.Unlock()
		if ended {
			return "", nil, fmt.Errorf("the selected-person command has ended")
		}
		// Open validated and retained this immutable original. Recheck its
		// public current evidence, the command's while it is fresh, without
		// rewriting profile state: Close may release its home while a read
		// is waiting.
		_, status, err := p.registry(ctx)
		if err != nil {
			return "", nil, err
		}
		if err := p.current(ctx, status); err != nil {
			return "", nil, err
		}
		if _, err := personlocal.MatchRecord(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, p.state.Chain); err != nil {
			return "", nil, err
		}
		keyMu.Lock()
		defer keyMu.Unlock()
		if closed || ctx.Err() != nil {
			return "", nil, fmt.Errorf("the selected-person command has ended")
		}
		return awid.KeySigner(p.key)(raw)
	}
	return signer, nil
}
