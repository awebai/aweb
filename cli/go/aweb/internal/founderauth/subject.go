package founderauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// Subject is an existing registered person who signs in to a hosted service
// through their own custody: a keychain session at a terminal, or an exact
// selected custody. Its ID, key, domain and chain come from the person's
// verified record; its ID is not derived from its current key, which may
// have rotated. Sign is borrowed for the command and never yields the key.
type Subject struct {
	ID, Key, Domain string
	Chain           map[string]any
	Sign            awid.InteractiveSigner
}

// subjectRef is what a subject profile retains of its person.
type subjectRef struct {
	ID     string `json:"did_aw"`
	Key    string `json:"did_key"`
	Domain string `json:"domain"`
}

// SubjectProfileHome is the protected home of origin's session for address
// signed in as the existing person id. It is never an owned-key profile's
// home, so an existing person and a fresh one for the same address do not
// share a ledger.
func SubjectProfileHome(origin, address, id string) (string, error) {
	sum := sha256.Sum256([]byte("subject\n" + origin + "\n" + strings.ToLower(strings.TrimSpace(address)) + "\n" + id))
	return awconfig.PathInUserState("founder-auth", hex.EncodeToString(sum[:]))
}

// OpenSubject opens the hosted session ledger of subject for o: the session,
// its account and the person bound to it. It generates and stores no key.
// Its requests are signed by subject.Sign. A retained ledger for another
// key or person refuses as join_subject_changed; an owned-key sign-in in the
// same home refuses.
func OpenSubject(o Options, subject Subject) (*Profile, error) {
	if subject.Sign == nil || !strings.HasPrefix(subject.ID, "did:aw:") || strings.TrimSpace(subject.Domain) == "" {
		return nil, fmt.Errorf("an existing-subject sign-in needs the selected person's ID, domain and signer")
	}
	if _, err := awid.ExtractPublicKey(subject.Key); err != nil {
		return nil, err
	}
	o.IssuerDomain = subject.Domain
	p, _, err := openProfile(o, func(o Options) (string, error) { return SubjectProfileHome(o.Origin, o.Address, subject.ID) })
	if err != nil {
		return nil, err
	}
	o = p.options
	fail := func(err error) (*Profile, error) { p.Close(); return nil, err }
	want := &subjectRef{ID: subject.ID, Key: subject.Key, Domain: subject.Domain}
	raw, err := p.store.ReadBounded(131072)
	if errors.Is(err, os.ErrNotExist) {
		p.state = &state{Version: 1, Origin: o.Origin, Address: o.Address, Key: subject.Key, ID: subject.ID, Scopes: o.Scopes, Registry: o.Registry, IssuerDomain: o.IssuerDomain, Chain: subject.Chain, Subject: want}
		if err := p.save(); err != nil {
			return fail(err)
		}
	} else if err != nil {
		return fail(err)
	} else {
		if err := p.loadState(raw); err != nil {
			return fail(err)
		}
		s := p.state
		if s.Subject == nil || s.KeyPath != "" || s.Version != 1 || s.Origin != o.Origin || !strings.EqualFold(s.Address, o.Address) {
			return fail(fmt.Errorf("this protected home retains another sign-in; resume its original origin, address and person"))
		}
		if *s.Subject != *want || s.ID != subject.ID || s.Key != subject.Key {
			return fail(refusal("join_subject_changed", "The retained sign-in belongs to "+s.ID+" with key "+s.Key+"; the selected person or key changed. Nothing was replaced; select the original person."))
		}
		if !sameScopes(s.Scopes, o.Scopes) {
			return fail(fmt.Errorf("this pending sign-in retains another scope selection; resume its original scopes"))
		}
		// The chain is the current one the caller verified.
		s.Chain = subject.Chain
		if err := p.save(); err != nil {
			return fail(err)
		}
	}
	p.sign = subject.Sign
	return p, nil
}

// requireOwnedKey refuses work that needs the profile's own key: an
// existing subject is never re-enrolled, re-registered or selected as a
// hosted custody.
func (p *Profile) requireOwnedKey() error {
	if p.key == nil || p.state.Subject != nil {
		return refusal("subject_profile", "This sign-in belongs to an existing person signing through their own custody; it holds no key to enroll, register or select.")
	}
	return nil
}

// BindSubject binds the session's account to the existing subject, as
// signed by the subject. The service binds only the registered person who
// signed, read current at their own issuer.
func (p *Profile) BindSubject(ctx context.Context) error {
	if p.state.Subject == nil {
		return fmt.Errorf("bind an owned-key person through enrollment")
	}
	path, err := p.sessionPath("/person/bind")
	if err != nil {
		return err
	}
	var bound struct {
		Person Person `json:"person"`
	}
	if err := p.do(ctx, http.MethodPost, path, map[string]any{}, true, &bound); err != nil {
		return err
	}
	if bound.Person.ID != p.state.ID || bound.Person.Key != p.state.Key {
		return refusal("person_binding_conflict", "The account bind named another person; nothing was reported bound. Sign in to this person's own account.")
	}
	p.state.Person = &bound.Person
	return p.save()
}
