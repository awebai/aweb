package founderauth

import (
	"context"
	"fmt"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/internal/orgcreate"
	"github.com/awebai/aw/internal/personlocal"
)

type PersonSigner = personlocal.PersonSigner

// OpenSelectedPerson exposes current public identity and a command-owned
// signing callback; it never returns private key bytes or synthesises a TTY.
// Membership installation uses RecordDir, the canonical HumanRecord directory.
func OpenSelectedPerson(ctx context.Context) (PersonSigner, error) {
	var none PersonSigner
	selection, err := personlocal.Selected()
	if err != nil {
		return none, err
	}
	if selection.Kind == "founder" {
		return orgcreate.OpenFounderPerson(ctx, selection.Home, selection.Domain)
	}
	if selection.Kind != "hosted" {
		return none, fmt.Errorf("unsupported selected-person custody")
	}
	p, err := OpenExisting(Options{Origin: selection.Origin, Address: selection.Address, Home: selection.Home, Registry: selection.Registry, IssuerDomain: selection.Domain})
	if err != nil {
		return none, err
	}
	fail := func(err error) (PersonSigner, error) { p.Close(); return none, err }
	if err := p.CurrentIdentity(ctx); err != nil {
		return fail(err)
	}
	dir, err := personlocal.MatchRecord(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, p.state.Chain)
	if err != nil {
		return fail(err)
	}
	signer := PersonSigner{ID: p.ID(), DIDKey: p.Key(), Domain: p.state.IssuerDomain, Registry: p.state.Registry, Chain: p.state.Chain, RecordDir: dir, Close: p.Close}
	signer.Sign = func(raw []byte, description string) (string, []byte, error) {
		if p.unlock == nil {
			return "", nil, fmt.Errorf("the selected-person command has ended")
		}
		if err := p.CurrentIdentity(ctx); err != nil {
			return "", nil, err
		}
		if _, err := personlocal.MatchRecord(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, p.state.Chain); err != nil {
			return "", nil, err
		}
		return awid.KeySigner(p.key)(raw)
	}
	return signer, nil
}
