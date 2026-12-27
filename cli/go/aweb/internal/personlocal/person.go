// Package personlocal owns the public person/membership directory shared by
// keychain persons and new protected founder custody. It stores no private key.
package personlocal

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/localcustody"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/personmembership"
)

type PersonSigner struct {
	ID, Domain, DIDKey, Registry, RecordDir string
	Chain                                   map[string]any
	Sign                                    awid.InteractiveSigner
	// EncryptionKey derives the person's encryption key of a custody and counter from
	// the signing key, under the same checks as Sign
	// (awid.DerivePersonEncryptionKey).
	EncryptionKey func(custody string, counter uint32) (*ecdh.PrivateKey, error)
	Close         func()
}

// HoldKey makes s sign, and derive the person's encryption keys, with the key
// that its holder keeps. Each use runs only while the command goes on (ctx,
// and ended, which the holder sets under mu when it closes), after match has
// accepted the person's record again; key is read under mu, at the use.
func (s *PersonSigner) HoldKey(ctx context.Context, mu *sync.Mutex, ended *bool, match func() error, key func() ed25519.PrivateKey) {
	over := func() bool { return *ended || ctx.Err() != nil }
	withKey := func(use func(ed25519.PrivateKey) error) error {
		mu.Lock()
		done := over()
		mu.Unlock()
		if done {
			return fmt.Errorf("the selected-person command has ended")
		}
		if err := match(); err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		if over() {
			return fmt.Errorf("the selected-person command has ended")
		}
		return use(key())
	}
	s.Sign = func(raw []byte, description string) (did string, signature []byte, err error) {
		err = withKey(func(key ed25519.PrivateKey) error {
			did, signature, err = awid.KeySigner(key)(raw)
			return err
		})
		return did, signature, err
	}
	s.EncryptionKey = func(custody string, counter uint32) (derived *ecdh.PrivateKey, err error) {
		err = withKey(func(key ed25519.PrivateKey) error {
			derived, err = awid.DerivePersonEncryptionKey(key, custody, counter)
			return err
		})
		return derived, err
	}
}

// ErrNoSelection identifies a missing selected-person directory or reference.
// Malformed references, custody and I/O failures never carry this sentinel.
// Its text is the one every command shows a person who has not signed in
// (the first-run analysis, J1): what is true, then the command to type.
var ErrNoSelection = errors.New("You are not signed in on this machine. Run this, with your email address in place of EMAIL:\n\n  aweb auth login EMAIL")

// NoIDError is Selected's answer for a person signed in by email who has no
// ID yet: a sign-in makes an account only, and the ID comes with the
// person's first organization. Its text says so, and the command that makes
// one.
type NoIDError struct{ Address string }

func (e *NoIDError) Error() string {
	return "You are signed in as " + e.Address + ", and you have no ID yet: it comes with your first organization. " + MakeFirstOrganization
}

// MakeFirstOrganization is how a person with no ID gets one, in every
// message that tells them: the command that makes their first organization.
const MakeFirstOrganization = "To make one, in a new, empty directory, run this with a short name such as acme in place of NAME:\n\n  aweb org create NAME"

// Selection is who is signed in on this machine. A person signed in by email
// who has no ID yet has neither ID nor Domain (account).
type Selection struct {
	Version  int    `json:"v"`
	Kind     string `json:"kind"`
	Home     string `json:"home"`
	Domain   string `json:"domain"`
	Origin   string `json:"origin,omitempty"`
	Address  string `json:"address,omitempty"`
	Registry string `json:"registry"`
	ID       string `json:"did_aw"`
}

// SelectionAdvisory reports a retained default; it carries no custody path.
type SelectionAdvisory struct {
	Status  string `json:"status"`
	ID      string `json:"did_aw"`
	Domain  string `json:"domain"`
	Message string `json:"message"`
}

// SelectForCompletion preserves a different valid selection without changing
// an independently completed registration or founding into a failed outcome.
// Invalid references and custody/I/O failures remain errors.
func SelectForCompletion(s Selection) (*SelectionAdvisory, error) {
	return selectForCompletion(context.Background(), s, nil)
}

// SelectFounderForCompletion can replace the exact login that was selected
// when this founding began. The comparison and write share the selection lock.
func SelectFounderForCompletion(ctx context.Context, s Selection, priorLogin *Selection) (*SelectionAdvisory, error) {
	return selectForCompletion(ctx, s, priorLogin)
}

func selectForCompletion(ctx context.Context, s Selection, priorLogin *Selection) (*SelectionAdvisory, error) {
	err := selectPerson(ctx, s, false, priorLogin)
	var conflict *SelectionError
	if errors.As(err, &conflict) && conflict.Code == "selected_person_conflict" && conflict.Retained != nil {
		return conflict.Retained, nil
	}
	return nil, err
}

type SelectionError struct {
	Code, Message string
	Cause         error
	Retained      *SelectionAdvisory
}

func (e *SelectionError) Error() string {
	if e.Cause != nil {
		return e.Code + ": " + e.Message + ": " + e.Cause.Error()
	}
	return e.Code + ": " + e.Message
}
func (e *SelectionError) Unwrap() error { return e.Cause }
func invalidSelection(cause error) error {
	return &SelectionError{Code: "selected_person_invalid", Message: "The retained person reference is invalid. Run auth select with the original ADDRESS or founder home to verify and select that person again.", Cause: cause}
}

// CheckSelection joins custody to the explicitly named person before opening
// any private key or making a registry request.
func CheckSelection(s Selection, id, domain string) error {
	if id == "" || domain == "" || s.ID != id || s.Domain != domain {
		return &SelectionError{Code: "selected_person_mismatch", Message: "The retained selection does not name the explicit --human and --human-domain; select that person's original custody before signing."}
	}
	return nil
}

func selectionStore() (awconfig.RecoveryFile, error) {
	dir, err := awconfig.PathInUserState("selected-person")
	if err != nil {
		return awconfig.RecoveryFile{}, err
	}
	return awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: dir, Source: awconfig.IdentityHomeFlag}, Name: "selected.json"}, nil
}
func (s Selection) valid() bool {
	return s.Version == 1 && (s.Kind == "hosted" || s.Kind == "founder") && filepath.IsAbs(s.Home) && s.Registry != "" &&
		((s.ID != "" && s.Domain != "") || s.account())
}

// account reports an email sign-in whose person has no ID yet.
func (s Selection) account() bool {
	return s.Kind == "hosted" && s.ID == "" && s.Domain == "" && s.Address != "" && s.Origin != ""
}
func Select(s Selection) error {
	return selectPerson(context.Background(), s, false, nil)
}

// Choose replaces a selection only for an explicit command whose caller has
// independently verified the named original person.
func Choose(s Selection) error { return selectPerson(context.Background(), s, true, nil) }

// WithRetainedSelection holds the existing selection lock across a local
// effect for the expected selection. The caller finishes network work first.
func WithRetainedSelection(expected Selection, effect func() error) error {
	store, err := selectionStore()
	if err != nil {
		return err
	}
	if err := localcustody.Check(store.Home.Root, true); err != nil {
		return err
	}
	lock, err := awconfig.LockExclusive(filepath.Join(store.Home.Root, "selection.lock"))
	if err != nil {
		return err
	}
	defer lock.Close()
	current, err := Selected()
	if err != nil || current != expected {
		return &SelectionError{Code: "selected_person_mismatch", Message: "The retained person changed before the export could be written."}
	}
	return effect()
}

func selectPerson(ctx context.Context, s Selection, replace bool, priorLogin *Selection) error {
	if !s.valid() {
		return fmt.Errorf("invalid selected-person reference")
	}
	store, err := selectionStore()
	if err != nil {
		return err
	}
	if err := pathpreflight.PreflightDir(store.Home.Root, "selected person", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return err
	}
	if err := os.MkdirAll(store.Home.Root, 0700); err != nil {
		return err
	}
	if err := localcustody.Check(store.Home.Root, true); err != nil {
		return err
	}
	lock, err := awconfig.LockExclusive(filepath.Join(store.Home.Root, "selection.lock"))
	if err != nil {
		return err
	}
	defer lock.Close()
	current, err := SignedIn()
	switch {
	case errors.Is(err, ErrNoSelection):
		if priorLogin != nil {
			// The founding began with a selected login. Its removal is a
			// change of selection, so leave the slot empty.
			return nil
		}
	case err != nil:
		var invalid *SelectionError
		if !replace || !errors.As(err, &invalid) || invalid.Code != "selected_person_invalid" {
			return err
		}
		// Explicit Choose may replace a protected malformed reference after
		// verifying the named original. Custody and I/O errors still refuse.
	case current == s:
		return nil
	default:
		sameLogin := priorLogin != nil && current == *priorLogin && current.Kind == "hosted"
		// A sign-in with no ID is replaced by the same sign-in once it has one.
		gotID := current.account() && s.Kind == "hosted" && s.Home == current.Home
		if !replace && !gotID && !(s.Kind == "founder" && sameLogin) {
			message := retainedMessage(current, s)
			return &SelectionError{Code: "selected_person_conflict", Message: message, Retained: &SelectionAdvisory{Status: "retained_other", ID: current.ID, Domain: current.Domain, Message: message}}
		}
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return store.Write(raw)
}

// retainedMessage tells a person whose new sign-in left current in use who
// this machine is still set up for, in words they know, and the exact
// command that switches to s (aweb-adyx.11.20, W7). Two sign-ins with one
// email are not asserted to be one person: they are told apart by service,
// or by registry, where those differ (D1).
func retainedMessage(current, s Selection) string {
	if current.who() != s.who() {
		return fmt.Sprintf("This machine is still set up for %s, so your commands and agents here belong to %s.\nTo switch to %s, run:\n\n  %s",
			current.who(), current.who(), s.who(), s.selectCommand())
	}
	where := func(x, other Selection) string {
		switch {
		case x.Origin != "" && other.Origin != "" && !awid.SameRegistryOrigin(x.Origin, other.Origin):
			return " at " + x.Origin
		case x.Registry != "" && other.Registry != "" && !awid.SameRegistryOrigin(x.Registry, other.Registry):
			return " with the registry " + x.Registry
		}
		return ""
	}
	return fmt.Sprintf("This machine is still set up for an earlier sign-in of %s%s, so your commands and agents here belong to that sign-in.\nTo use the one you just made%s, run:\n\n  %s",
		current.who(), where(current, s), where(s, current), s.selectCommand())
}

// who names s as its person recognises it: their email, or the founder of
// the organization's domain; never a did.
func (s Selection) who() string {
	switch {
	case s.Kind == "founder":
		return "the founder of " + s.Domain
	case s.Address != "":
		return s.Address
	}
	return "another person signed in at " + s.Domain
}

// Name is how s's person recognises themselves: their email, or the founder
// of the organization's domain; never a did.
func (s Selection) Name() string { return s.who() }

// SelectCommand is the exact aweb auth select command that selects s, safe
// to paste as printed.
func (s Selection) SelectCommand() string { return s.selectCommand() }

// HostedDefaults are what aweb auth select assumes when it reopens a hosted
// sign-in named only by its email: the service, the registry and the
// protected home for a service and email. founderauth, which owns them,
// sets them; selectCommand names a selector only where s differs, and every
// selector when they are unset.
var HostedDefaults struct {
	Origin, Registry string
	Home             func(origin, address string) (string, error)
}

// selectCommand is the exact aweb auth select command that selects s, each
// value shell-quoted, so it can be pasted as it is printed.
func (s Selection) selectCommand() string {
	switch {
	case s.Kind == "founder":
		args := []string{"aweb", "auth", "select", "--founder-home", s.Home, "--root-domain", s.Domain}
		for i, arg := range args {
			args[i] = shellQuoteIfNeeded(arg)
		}
		return strings.Join(args, " ")
	case s.Address != "":
		return s.Command("select")
	default:
		return "aweb auth select ADDRESS"
	}
}

// Command is the exact "aweb auth VERB" command for the hosted sign-in s:
// its email, and each selector (--service, --auth-home, --registry) where s
// differs from what the command assumes for that email (HostedDefaults), so
// that, pasted as printed, it opens s and no other sign-in.
func (s Selection) Command(verb string) string {
	var selectors []string
	origin := HostedDefaults.Origin
	if s.Origin != "" && !awid.SameRegistryOrigin(s.Origin, origin) {
		selectors, origin = append(selectors, "--service", s.Origin), s.Origin
	}
	home := ""
	if HostedDefaults.Home != nil && origin != "" && s.Address != "" {
		home, _ = HostedDefaults.Home(origin, s.Address)
	}
	if s.Home != "" && (home == "" || home != s.Home) {
		selectors = append(selectors, "--auth-home", s.Home)
	}
	if s.Registry != "" && (HostedDefaults.Registry == "" || !awid.SameRegistryOrigin(s.Registry, HostedDefaults.Registry)) {
		selectors = append(selectors, "--registry", s.Registry)
	}
	return AuthCommand(verb, s.Address, selectors...)
}

// AuthCommand is the exact "aweb auth VERB" command for an email, with the
// selectors given as flag and value pairs, so it can be pasted as printed:
// each value shell-quoted, the email last, after "--" when it would read as
// a flag, and EMAIL, for the person to replace, when it is not known.
func AuthCommand(verb, address string, selectors ...string) string {
	args := []string{"aweb", "auth", verb}
	for _, selector := range selectors {
		args = append(args, shellQuoteIfNeeded(selector))
	}
	switch {
	case address == "":
		args = append(args, "EMAIL")
	case strings.HasPrefix(address, "-"):
		args = append(args, "--", shellQuoteIfNeeded(address))
	default:
		args = append(args, shellQuoteIfNeeded(address))
	}
	return strings.Join(args, " ")
}

// shellQuoteIfNeeded is cmd/aweb's (format.go:166, from aw's
// teamUpShellQuoteIfNeeded): a value left as it is when every rune is
// shell-safe, single-quoted otherwise.
func shellQuoteIfNeeded(s string) string {
	if s == "" {
		return "''"
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("_@%+=:,./-", r) {
			continue
		}
		return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
	}
	return s
}

// Selected is the person signed in on this machine, who has an ID. A
// sign-in with no ID yet is a *NoIDError; SignedIn answers it.
func Selected() (Selection, error) {
	s, err := SignedIn()
	if err == nil && s.account() {
		return Selection{}, &NoIDError{Address: s.Address}
	}
	return s, err
}

// SignedIn is who is signed in on this machine, with an ID or, for an email
// sign-in before its first organization, without one.
func SignedIn() (Selection, error) {
	var s Selection
	store, err := selectionStore()
	if err != nil {
		return s, err
	}
	if err := localcustody.Check(store.Home.Root, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, ErrNoSelection
		}
		return s, err
	}
	file, err := store.Path()
	if err != nil {
		return s, err
	}
	if err := localcustody.Check(file, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, ErrNoSelection
		}
		return s, err
	}
	raw, err := store.ReadBounded(8192)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, ErrNoSelection
		}
		return s, err
	}
	if _, err := awid.DecodeJSONObject(raw); err != nil {
		return s, invalidSelection(err)
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return s, invalidSelection(err)
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF || !s.valid() {
		return s, invalidSelection(nil)
	}
	return s, nil
}

// Publish is called after current registration has been verified by the
// producer. Existing public identity/chain/receipt and all memberships are
// preserved; another original is never overwritten.
func Publish(id, domain, key, pin, path string, chain map[string]any, receipt map[string]any) (string, error) {
	checked, err := awid.IDChainFromBundle(chain)
	if err != nil {
		return "", err
	}
	leaf := checked.Leaf()
	if leaf.ID() != id || leaf.Domain() != domain || leaf.Kind() != awid.IDCertificateKindHuman {
		return "", fmt.Errorf("public person chain differs from selected identity")
	}
	dir, err := awconfig.HumanRecordDir(domain, id)
	if err != nil {
		return "", err
	}
	if err := pathpreflight.PreflightDir(dir, "public person record", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	lock, err := awconfig.LockExclusive(awconfig.IdentityInvitationsDir(dir) + ".lock")
	if err != nil {
		return "", err
	}
	defer lock.Close()
	rec, err := awconfig.LoadHumanRecord(domain, id)
	if err != nil {
		return "", err
	}
	certificate, err := leaf.CertificateID()
	if err != nil {
		return "", err
	}
	if rec != nil {
		if rec.DIDKey != key || rec.RegistryURL != pin || rec.CertificateID != certificate || rec.State != awconfig.HumanRegistered {
			return "", fmt.Errorf("the canonical person record names another original; it was not overwritten")
		}
	} else {
		registeredAt, _ := receipt["registered_at"].(string)
		rec = &awconfig.HumanRecord{StableID: id, DIDKey: key, Domain: domain, RegistryURL: pin, State: awconfig.HumanRegistered, Path: path, CertificateID: certificate, RegisteredAt: registeredAt}
	}
	existing, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil {
		return "", err
	}
	expectedHeader, err := awid.EncodeIDChainHeader(chain)
	if err != nil {
		return "", err
	}
	if existing != nil && existing.Header != expectedHeader {
		return "", fmt.Errorf("the canonical person chain differs; it was not overwritten")
	}
	if err := awconfig.SaveInstalledIDChain(dir, chain); err != nil {
		return "", err
	}
	if err := awconfig.SaveHumanRecord(rec); err != nil {
		return "", err
	}
	return dir, nil
}

// CheckCurrent is the original human/head/key requirement used by selected
// founder signers. All trust is independently acquired from the pinned owner:
// the one status answer gives the ID's current key, certificate and validity.
func CheckCurrent(ctx context.Context, status *awid.IDStatusClient, id, key, domain string, chain map[string]any) error {
	subject := awid.IDChainSubject{ID: id, DIDKey: key}
	evidence := status.IDChainEvidence(ctx, chain, subject, domain)
	verdict := awid.CheckIDChain(chain, subject, evidence, domain)
	if verdict.Refusal == awid.IDRefusalUnregisteredIdentity {
		return ErrUnregistered
	}
	if verdict.IdentityValid == nil || !*verdict.IdentityValid || verdict.Kind == nil || *verdict.Kind != awid.IDCertificateKindHuman {
		return fmt.Errorf("the original human identity is not currently verified (%s); retain its key and retry when current authority is available", verdict.Refusal)
	}
	decoded, err := awid.IDChainFromBundle(chain)
	if err != nil {
		return err
	}
	want, err := decoded.Leaf().CertificateID()
	if err != nil {
		return err
	}
	head, err := awid.RegisteredIDHead(evidence, domain, id)
	if err != nil {
		return err
	}
	if head != want {
		return fmt.Errorf("the identity has a different current certificate; no original was replaced")
	}
	return nil
}

var ErrUnregistered = errors.New("the original human certificate is not registered")

// MatchRecord checks the exact public original again after selecting custody.
func MatchRecord(id, domain, key, pin string, chain map[string]any) (string, error) {
	rec, err := awconfig.LoadHumanRecord(domain, id)
	if err != nil {
		return "", err
	}
	checked, err := awid.IDChainFromBundle(chain)
	if err != nil {
		return "", err
	}
	certificate, err := checked.Leaf().CertificateID()
	if err != nil {
		return "", err
	}
	if rec == nil || rec.State != awconfig.HumanRegistered || rec.DIDKey != key || rec.RegistryURL != pin || rec.CertificateID != certificate {
		return "", fmt.Errorf("the selected person's public record changed; select its original custody again")
	}
	dir, err := awconfig.HumanRecordDir(domain, id)
	if err != nil {
		return "", err
	}
	saved, err := awconfig.LoadInstalledIDChain(dir)
	if err != nil {
		return "", err
	}
	expectedHeader, err := awid.EncodeIDChainHeader(chain)
	if err != nil {
		return "", err
	}
	if saved == nil || saved.Header != expectedHeader {
		return "", fmt.Errorf("the selected person's installed chain changed; no signature was used")
	}
	return dir, nil
}

// InstallMembership commits a certificate the founder caller has already
// independently verified as current. The shared installer rechecks the exact
// local original under its canonical record lock and makes no network call.
// active makes it the team the person acts in when they name none.
func InstallMembership(id, domain, key, identityPin, teamPin, expectedTeam string, chain map[string]any, certificate *awid.TeamCertificate, active bool) error {
	dir, err := MatchRecord(id, domain, key, identityPin, chain)
	if err != nil {
		return err
	}
	if certificate == nil {
		return fmt.Errorf("the verified certificate of %s is absent", expectedTeam)
	}
	_, _, err = personmembership.Install(personmembership.Request{RecordDir: dir, PersonID: id, PersonDIDKey: key, TeamID: expectedTeam, RegistryURL: teamPin, Certificate: certificate, Active: active, Unchanged: func() error {
		_, err := MatchRecord(id, domain, key, identityPin, chain)
		return err
	}})
	var conflict *personmembership.Refusal
	if errors.As(err, &conflict) && conflict.Code == "certificate_conflict" {
		return &personmembership.Refusal{Code: conflict.Code, Message: "The canonical person record holds another certificate of " + expectedTeam + ". Keep both originals and inspect that membership; founding never replaces it automatically."}
	}
	return err
}

// CheckInstalledMembership reads the exact canonical original and installed
// certificate after the caller's final network waits. It never reinstalls or
// repairs changed state. All network evidence must be acquired before this call.
func CheckInstalledMembership(id, domain, key, identityPin, teamPin, expectedTeam string, chain map[string]any, certificate *awid.TeamCertificate) error {
	dir, err := awconfig.HumanRecordDir(domain, id)
	if err != nil {
		return err
	}
	return personmembership.Lock(dir, func() error {
		if _, err := MatchRecord(id, domain, key, identityPin, chain); err != nil {
			return err
		}
		if err := personmembership.CheckCertificate(certificate, expectedTeam, id, key); err != nil {
			return err
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
		if err != nil {
			return err
		}
		membership := state.Membership(expectedTeam)
		if membership == nil || membership.RegistryURL != teamPin || membership.Alias != certificate.Alias {
			return &personmembership.Refusal{Code: "installed_membership_changed", Message: "The canonical membership of " + expectedTeam + " changed during completion. Keep both originals and inspect the person's membership; no replacement was attempted."}
		}
		installed, err := personmembership.Certificate(dir, membership)
		if err != nil {
			return err
		}
		same, err := personmembership.SameCertificate(installed, certificate)
		if err != nil {
			return err
		}
		if !same {
			return &personmembership.Refusal{Code: "installed_membership_changed", Message: "The installed admin certificate changed during completion. Keep both originals and inspect the person's membership; no replacement was attempted."}
		}
		return nil
	})
}
