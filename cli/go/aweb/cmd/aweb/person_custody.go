package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// personCustody is where the key of the person --human and --human-domain
// name is held for one command. The retained selected-person reference
// decides it, never a fallback:
//   - a selection naming exactly this person and domain is that custody, the
//     protected founder original or the hosted sign-in, opened through
//     founderauth.OpenSelectedPerson. It needs no terminal, and a failure to
//     open or sign refuses; the keychain is never tried instead;
//   - no selection, or a valid selection of another person, is the person's
//     keychain, unlocked at a terminal as before (humanSigningSession);
//   - an invalid, unreadable or unprotected selection refuses.
//
// Only sign-in and founding create a selection, so a keychain person is never
// named by one.
type personCustody struct {
	selected *founderauth.PersonSigner
}

// selectionNames reports whether the retained selection names exactly the
// person id of domain; a missing selection names no one.
func selectionNames(id, domain string) (bool, error) {
	selection, err := personlocal.Selected()
	if errors.Is(err, personlocal.ErrNoSelection) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return selection.ID == id && selection.Domain == domain, nil
}

// keychainAtTerminal is the terminal requirement of p's keychain custody.
// When the retained selection is the same ID at another domain, the refusal
// names that domain: --human-domain is the domain of the person's ID, and
// the selected custody signs for exactly that one.
func keychainAtTerminal(p *personSelection, id string) error {
	err := p.Terminal()
	if err == nil {
		return nil
	}
	if selection, e := personlocal.Selected(); e == nil && selection.ID == id {
		return fmt.Errorf("--human signs as %s: %w; the selected sign-in signs as %s with --human-domain %s, the domain of that ID", id, err, id, selection.Domain)
	}
	return fmt.Errorf("--human signs as %s: %w", id, err)
}

// personAtTerminal is the terminal requirement of p's custody: the keychain
// needs a person at a terminal; a selected custody needs none.
func personAtTerminal(p *personSelection) error {
	id := strings.TrimSpace(p.ID)
	named, err := selectionNames(id, awconfig.NormalizeDomain(p.Domain))
	if err != nil {
		return err
	}
	if named {
		return nil
	}
	return keychainAtTerminal(p, id)
}

// openPersonCustody opens p's custody for the command, reading DNS through
// resolver, the command's. The caller closes it.
func openPersonCustody(ctx context.Context, p *personSelection, resolver awid.TXTResolver) (*personCustody, error) {
	id, domain := strings.TrimSpace(p.ID), awconfig.NormalizeDomain(p.Domain)
	named, err := selectionNames(id, domain)
	if err != nil {
		return nil, err
	}
	if !named {
		if err := keychainAtTerminal(p, id); err != nil {
			return nil, err
		}
		return &personCustody{}, nil
	}
	signer, err := founderauth.OpenSelectedPerson(ctx, id, domain, resolver)
	if err != nil {
		return nil, fmt.Errorf("--human signs as %s through the selected custody: %w", id, err)
	}
	return &personCustody{selected: &signer}, nil
}

// checkCurrent is checkPersonCurrent for this custody's person. A selected
// custody pinned to the same registry has read the person's status for this
// command already, and that answer is used while it is fresh.
func (c *personCustody) checkCurrent(ctx context.Context, resolver awid.TXTResolver, personDomain, pin string, selected *humanParent) error {
	if c.selected != nil && c.selected.Domain == personDomain && c.selected.Registry == pin {
		return checkPersonStatus(ctx, c.selected.Status, personDomain, pin, selected)
	}
	return checkPersonCurrent(ctx, resolver, personDomain, pin, selected)
}

// session is the command's signing session for the person as selected: the
// keychain session, or the selected custody's signer, which must hold the
// selected record's key and canonical record directory.
func (c *personCustody) session(p *personSelection, selected *humanParent) (*humanSigningSession, error) {
	record := selected.record
	if c.selected == nil {
		return newHumanSigningSession(record, p.Keychain, p.Prompt, personOutput(p)), nil
	}
	if c.selected.DIDKey != record.DIDKey || filepath.Clean(c.selected.RecordDir) != filepath.Clean(selected.dir) {
		return nil, refuse("selected_person_mismatch", "the selected custody of %s holds key %s, not the record's %s", record.StableID, c.selected.DIDKey, record.DIDKey)
	}
	return newSelectedSigningSession(record, *c.selected, personOutput(p)), nil
}

// close releases a selected custody; it is safe to call more than once.
func (c *personCustody) close() {
	if c != nil && c.selected != nil {
		c.selected.Close()
	}
}
