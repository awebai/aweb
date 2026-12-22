package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// idStatementSource is the holder's ID statement for cross-issuer standing
// (docs/team-auth-envelope-v2.md, "Ordinary member standing"; docs/awid-sot.md,
// "Acquiring the statement"). When the member's nearest registered identity
// selects another registry than its team, the ordinary source carries this
// statement second and connect carries it alone, through the one attach path
// (awid.IDStatementSource).
//
// The holder reads it from the existing holder-authenticated
// GET /v1/did/{did_aw}/full at the identity's registry, once that identity's
// domain's _awid record allows the pin (registrysel.CheckPin), and checks it against
// its own signed ID certificate, as installed, and its own key: the statement
// must bind exactly that certificate's digest, that key and that registry.
// Only the server's applied feed decides current standing, and connect
// re-verifies the chain live, so the holder reads no status for this.
type idStatementSource struct {
	mu       sync.Mutex
	identity *awconfig.WorktreeIdentity
	chain    map[string]any
	// memberDID is the holder's key, which signs the read through sign: the
	// home's own key, or a person's signing session.
	memberDID string
	sign      awid.InteractiveSigner
	// registry is the identity's registry, selected by the caller, never by
	// a response.
	registry string
	client   *awid.RegistryClient
	resolver awid.TXTResolver
	// cached is the last verified statement and cachedKey the registry key
	// read from the registry's authenticated signing-key read to verify it.
	cached    json.RawMessage
	cachedKey string
	// machineRegistryKey is the registry key a seat last verified its
	// machine's kept statement with (machineStatement).
	machineRegistryKey string
	// selection, when set, is the bound home's reading the statement is kept
	// for: it seeds cached and receives each newly acquired statement.
	home      standinghome.Home
	selection *standinghome.SignedService
}

func newIDStatementSource(identity *awconfig.WorktreeIdentity, chain map[string]any, key ed25519.PrivateKey, registry string, client *awid.RegistryClient, resolver awid.TXTResolver) *idStatementSource {
	sign := func(payload []byte, _ string) (string, []byte, error) { return awid.KeySigner(key)(payload) }
	return &idStatementSource{identity: identity, chain: chain, memberDID: awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)), sign: sign, registry: registry, client: client, resolver: resolver}
}

// newPersonIDStatementSource is the source of a self-held person, whose key
// memberDID signs through their command-scoped signing session.
func newPersonIDStatementSource(identity *awconfig.WorktreeIdentity, chain map[string]any, memberDID string, sign awid.InteractiveSigner, registry string, resolver awid.TXTResolver) *idStatementSource {
	return &idStatementSource{identity: identity, chain: chain, memberDID: memberDID, sign: sign, registry: registry, resolver: resolver}
}

// newKeptIDStatementSource is the source of a bound home's ordinary client:
// it starts from the statement the selected membership keeps, which is reused
// only after the same checks as a fresh one, and keeps each statement it
// acquires (standinghome.StoreIdentityStanding).
func newKeptIDStatementSource(home standinghome.Home, selection standinghome.SignedService, resolver awid.TXTResolver) *idStatementSource {
	source := newIDStatementSource(selection.Identity, selection.Chain, selection.SigningKey, selection.Service.IdentityRegistry, nil, resolver)
	source.home, source.selection = home, &selection
	if kept := selection.Membership.IdentityStanding; kept != nil {
		source.cached, source.cachedKey = json.RawMessage(kept.Statement), kept.RegistryKey
	}
	return source
}

// Statement supplies the ID statement when teamRegistry is not the
// identity's registry. It reports false, with no request, when the team
// statement covers admission: the same registry, or no registered identity
// in the installed chain.
func (s *idStatementSource) Statement(ctx context.Context, teamRegistry string) (json.RawMessage, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.identity == nil || strings.TrimSpace(s.registry) == "" || awid.SameRegistryOrigin(s.registry, teamRegistry) {
		return nil, false, nil
	}
	registered, ok, err := s.registeredCertificate()
	if errors.Is(err, standinghome.ErrRegisteredByAnother) {
		// A seat whose nearest registered identity is its machine holds no key
		// that can read the machine's statement: it carries the one its
		// machine keeps, or none (aweb-adyx.43.3).
		return s.machineStatement(ctx)
	}
	if err != nil || !ok {
		return nil, false, err
	}
	return s.acquire(ctx, registered)
}

// acquire is the statement of registered, the holder's own registered
// certificate: the cached one while it is usable, or a fresh read of
// /v1/did/{did_aw}/full at the identity's registry, signed with the holder's
// own key and verified for that certificate, key and registry.
func (s *idStatementSource) acquire(ctx context.Context, registered awid.IDCertificateView) (json.RawMessage, bool, error) {
	digest, err := awid.IDCertificateSHA256(registered.Signed())
	if err != nil {
		return nil, true, err
	}
	memberDID := s.memberDID
	if s.usable(s.cached, digest, memberDID) {
		return s.cached, true, nil
	}
	s.cached = nil
	if _, err := registrysel.CheckPin(ctx, s.resolver, registered.Domain(), s.registry); err != nil {
		return nil, true, fmt.Errorf("the identity's pinned registry: %w", err)
	}
	client := s.client
	if client == nil {
		client = awid.NewAWIDRegistryClient(nil, nil)
	}
	if err := client.Resolver.TrustRegistryOrigin(s.registry); err != nil {
		return nil, true, err
	}
	mapping, err := client.GetDIDFullWithSigner(ctx, s.registry, registered.ID(), memberDID, s.sign)
	if err != nil {
		return nil, true, fmt.Errorf("read the identity's ID statement: %w", err)
	}
	if len(mapping.Standing) == 0 {
		return nil, true, fmt.Errorf("the identity registry supplied no ID statement for %s's current ID certificate", registered.ID())
	}
	registryKey, err := client.RegistrySigningKey(ctx, s.registry)
	if err != nil {
		return nil, true, err
	}
	if _, err := awid.VerifyMemberStanding(mapping.Standing, s.registry, registryKey, digest, memberDID, time.Now()); err != nil {
		return nil, true, fmt.Errorf("the identity registry's ID statement does not bind the installed ID certificate and key: %w", err)
	}
	s.cached = mapping.Standing
	s.cachedKey = registryKey
	if !s.usable(s.cached, digest, memberDID) {
		s.cached = nil
		return nil, true, fmt.Errorf("the identity registry's ID statement expires within a minute")
	}
	if s.selection != nil {
		// Publishing lets later processes reuse the statement. Another
		// process holding the home (reading it, or publishing its own) only
		// skips that: the statement is verified for this process's installed
		// certificate and key and serves it all the same (aweb-adyx.25.6).
		if err := standinghome.StoreIdentityStanding(s.home, *s.selection, &awid.CachedMemberStanding{Statement: string(s.cached), RegistryKey: s.cachedKey}); err != nil && !errors.Is(err, awconfig.ErrLockUnavailable) {
			s.cached = nil
			return nil, true, err
		}
	}
	return s.cached, true, nil
}

// registeredCertificate is the installed chain's nearest registered
// identity, the last did:aw certificate, when it is the holder itself. A
// seat whose nearest registered identity is another, such as its machine,
// holds no key that can read that identity's statement.
func (s *idStatementSource) registeredCertificate() (awid.IDCertificateView, bool, error) {
	return standinghome.RegisteredCertificate(s.identity, s.chain)
}

// usable reports whether raw still verifies for exactly this certificate,
// key and registry, and is more than a minute from expiry, as the team
// statement's reuse rule (teamStandingSource).
func (s *idStatementSource) usable(raw json.RawMessage, digest, memberDID string) bool {
	if len(raw) == 0 {
		return false
	}
	expiry, err := awid.VerifyMemberStanding(raw, s.registry, s.cachedKey, digest, memberDID, time.Now())
	return err == nil && time.Now().Add(time.Minute).Before(expiry)
}

func (s *idStatementSource) Renew() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cached = nil
}

// The seat's read of its machine's kept statement lives here, beside the
// source that carries it, because the private custody companion compiles this
// file without the rest of the machine commands
// (scripts/e2e/installed/aegi17-custody/build.py).

// machineStatementHome is the home of this user's machine, whose kept
// statement a seat carries: the one machine identity aweb machine add makes.
var machineStatementHome = machineHomePath

// machineHomePath is the one home of this machine's identity, for this user.
func machineHomePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if home, err = filepath.EvalSymlinks(home); err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "aw", "machine"), nil
}

// machineStatement is the statement a seat carries for its machine: the one
// this user's machine keeps, when the machine is the nearest registered
// identity of the seat's own chain, the statement binds the certificate that
// chain holds and the key the machine's record names, at the registry the
// seat is pinned at, verified against that registry's key and more than a
// minute from expiry. It is read without writing, and the seat signs nothing
// for it. Otherwise the seat supplies none, as before: a service that checks
// member standing refuses it, and one that does not admits it.
func (s *idStatementSource) machineStatement(ctx context.Context) (json.RawMessage, bool, error) {
	chain, err := awid.IDChainFromBundle(s.chain)
	if err != nil {
		return nil, false, nil
	}
	nearest, ok := chain.NearestRegistered()
	if !ok {
		return nil, false, nil
	}
	root, err := machineStatementHome()
	if err != nil {
		return nil, false, nil
	}
	kept, err := standinghome.ReadMachineStatement(root)
	if err != nil || kept == nil {
		return nil, false, nil
	}
	machine, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, standinghome.IdentityFile))
	if err != nil || machine.StableID != nearest.ID() || kept.ID != nearest.ID() || kept.DIDKey != machine.DID ||
		!awid.SameRegistryOrigin(kept.Registry, s.registry) {
		return nil, false, nil
	}
	digest, err := awid.IDCertificateSHA256(nearest.Signed())
	if err != nil || digest != kept.CertificateSHA256 {
		return nil, false, nil
	}
	for fresh := false; ; fresh = true {
		if s.machineRegistryKey == "" || fresh {
			key, err := s.registrySigningKey(ctx, nearest.Domain())
			if err != nil {
				return nil, false, nil
			}
			s.machineRegistryKey = key
		}
		expiry, err := awid.VerifyMemberStanding(kept.Statement, s.registry, s.machineRegistryKey, digest, machine.DID, time.Now())
		if err == nil && time.Now().Add(time.Minute).Before(expiry) {
			return kept.Statement, true, nil
		}
		if err == nil || fresh {
			return nil, false, nil
		}
	}
}

// registrySigningKey is the key of the seat's registry, read after the
// domain's _awid record allows that registry as its pin.
func (s *idStatementSource) registrySigningKey(ctx context.Context, domain string) (string, error) {
	if _, err := registrysel.CheckPin(ctx, s.resolver, domain, s.registry); err != nil {
		return "", err
	}
	client := s.client
	if client == nil {
		client = awid.NewAWIDRegistryClient(nil, nil)
	}
	if err := client.Resolver.TrustRegistryOrigin(s.registry); err != nil {
		return "", err
	}
	return client.RegistrySigningKey(ctx, s.registry)
}
