package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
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
// person id of domain; a missing selection names no one, and neither does a
// sign-in that has no ID yet.
func selectionNames(id, domain string) (bool, error) {
	selection, err := personlocal.Selected()
	var noID *personlocal.NoIDError
	if errors.Is(err, personlocal.ErrNoSelection) || errors.As(err, &noID) {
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

// personCustodyHeld reports whether err is a selected custody that another
// call holds: an own-domain founder home's lock (orgcreate's
// founding_in_progress) or a hosted sign-in's (awconfig.ErrLockUnavailable).
// A person's signer takes it shared, so only a call that holds it alone (a
// founding, a sign-in, a founder team's authority) keeps a person's command
// out.
func personCustodyHeld(err error) bool {
	return foundingInProgress(err) || errors.Is(err, awconfig.ErrLockUnavailable)
}

// openPersonCustody opens p's custody for the command. The caller closes it.
// A selected custody that another call holds is waited for, as a founder
// home is (whileHeld: every founderHomePoll, for founderHomeWait, or until
// ctx ends); one still held then is the custody's own refusal, with its code
// and exit status, and says how long the command waited. Every person's
// command opens its custody here: its reads, its sends, and each stream of
// its events, the first one too.
func openPersonCustody(ctx context.Context, p *personSelection) (*personCustody, error) {
	id, domain := strings.TrimSpace(p.ID), awconfig.NormalizeDomain(p.Domain)
	var signer founderauth.PersonSigner
	var err error
	if p.retained != nil {
		if err := personlocal.CheckSelection(*p.retained, id, domain); err != nil {
			return nil, err
		}
		signer, err = whileHeld(ctx, personCustodyHeld, func() (founderauth.PersonSigner, error) {
			return founderauth.OpenRetainedPerson(ctx, *p.retained)
		})
	} else {
		named, selectionErr := selectionNames(id, domain)
		if selectionErr != nil {
			return nil, selectionErr
		}
		if !named {
			if err := keychainAtTerminal(p, id); err != nil {
				return nil, err
			}
			return &personCustody{}, nil
		}
		signer, err = whileHeld(ctx, personCustodyHeld, func() (founderauth.PersonSigner, error) {
			return founderauth.OpenSelectedPerson(ctx, id, domain)
		})
	}
	if err != nil && personCustodyHeld(err) && ctx.Err() == nil {
		return nil, fmt.Errorf("--human signs as %s through the selected custody: %w (it stayed held by another call for the %s this command waits for it; retry the same command when that call ends)", id, err, founderHomeWait)
	}
	if err != nil {
		return nil, fmt.Errorf("--human signs as %s through the selected custody: %w", id, err)
	}
	if p.retained != nil {
		selected := *p.retained
		sign := signer.Sign
		signer.Sign = func(payload []byte, description string) (string, []byte, error) {
			if err := requireRetainedSelection(selected); err != nil {
				return "", nil, err
			}
			key, signature, err := sign(payload, description)
			if err != nil {
				return "", nil, err
			}
			if err := requireRetainedSelection(selected); err != nil {
				return "", nil, err
			}
			return key, signature, nil
		}
	}
	return &personCustody{selected: &signer}, nil
}

func requireRetainedSelection(selected personlocal.Selection) error {
	current, err := personlocal.Selected()
	if err != nil || current != selected {
		return refuse("selected_person_mismatch", "the selected person changed during the retained custody read")
	}
	return nil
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
	session := newSelectedSigningSession(record, *c.selected, personOutput(p))
	// They know themselves by the address they signed in with.
	if selection, err := personlocal.Selected(); err == nil && selection.ID == record.StableID && selection.Address != "" {
		session.name = selection.Address
	}
	return session, nil
}

// close releases a selected custody; it is safe to call more than once.
func (c *personCustody) close() {
	if c != nil && c.selected != nil {
		c.selected.Close()
	}
}
