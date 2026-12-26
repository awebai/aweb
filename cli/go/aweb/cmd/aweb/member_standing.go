package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// teamStandingSource keeps the original issuer evidence across requests and
// CLI processes. The home's one locked reading supplies all credential inputs.
// The source never discovers a replacement service, registry or credential.
//
// For a person (sign set), the certificate's member key signs the fetch
// through the person's command-scoped signing session. The evidence is kept
// with the person's membership (keep), so that the person's next command
// within the statement's life asks the registry nothing: three requests less
// in every command of a person. Keeping it is best effort: a statement that
// could not be kept is still this process's, and a process that opens a
// client for each act (mail sync) shares it between them (shared).
type teamStandingSource struct {
	mu       sync.Mutex
	home     standinghome.Home
	signed   standinghome.SignedService
	cached   *awid.CachedMemberStanding
	identity awid.IDStatementSource
	registry *awid.RegistryClient
	sign     awid.InteractiveSigner
	keep     func(*awid.CachedMemberStanding) error
	shared   *sharedStanding
}

// sharedStanding is the one team statement of the clients of a process. Those
// that need it at the same time fetch it once: one fetches, and the others
// wait and take what it verified.
type sharedStanding struct {
	mu     sync.Mutex
	cached *awid.CachedMemberStanding
}

func (s *teamStandingSource) Statements(ctx context.Context) ([]json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fingerprint, err := awid.TeamCertificateFingerprint(s.signed.Certificate)
	if err != nil {
		return nil, err
	}
	usable := func(cached *awid.CachedMemberStanding) bool {
		if cached == nil {
			return false
		}
		expiry, err := awid.VerifyMemberStanding([]byte(cached.Statement), s.signed.Registry, cached.RegistryKey, fingerprint, s.signed.Certificate.MemberDIDKey, time.Now())
		return err == nil && time.Now().Add(time.Minute).Before(expiry)
	}
	fetched := func() {}
	if s.shared != nil {
		s.shared.mu.Lock()
		fetched = sync.OnceFunc(s.shared.mu.Unlock)
		defer fetched()
		// Before this source's own, which can be an older one from disk.
		if usable(s.shared.cached) {
			s.cached = s.shared.cached
		}
	}
	if !usable(s.cached) {
		registry := s.registry
		if registry == nil {
			registry = awid.NewAWIDRegistryClient(nil, nil)
		}
		if err := registry.Resolver.TrustRegistryOrigin(s.signed.Registry); err != nil {
			return nil, err
		}
		domain, team, err := awid.ParseTeamID(s.signed.Team)
		if err != nil {
			return nil, err
		}
		var cert *awid.TeamCertificate
		var statement json.RawMessage
		if s.sign != nil {
			cert, statement, err = registry.FetchTeamCertificateStandingWithSigner(ctx, s.signed.Registry, domain, team, s.signed.Certificate.CertificateID, s.signed.Certificate.MemberDIDKey, s.sign)
		} else {
			cert, statement, err = registry.FetchTeamCertificateStanding(ctx, s.signed.Registry, domain, team, s.signed.Certificate.CertificateID, s.signed.SigningKey)
		}
		if err != nil {
			return nil, fmt.Errorf("fetch exact member statement: %w", err)
		}
		fetchedFingerprint, err := awid.TeamCertificateFingerprint(cert)
		if err != nil {
			return nil, err
		}
		if fetchedFingerprint != fingerprint {
			return nil, fmt.Errorf("registry returned another certificate; install the current credential and reconnect")
		}
		key, err := registry.RegistrySigningKey(ctx, s.signed.Registry)
		if err != nil {
			return nil, err
		}
		evidence := &awid.CachedMemberStanding{Statement: string(statement), RegistryKey: key}
		if !usable(evidence) {
			return nil, fmt.Errorf("the selected registry did not supply a usable statement for this exact credential")
		}
		if s.sign == nil {
			// Publishing lets later processes reuse the statement. Another
			// process holding the home (reading it, or publishing its own)
			// only skips that: the statement is verified for this process's
			// exact credential and serves it all the same (aweb-adyx.25.5).
			if err := standinghome.StoreMemberStanding(s.home, s.signed, evidence); err != nil && !errors.Is(err, awconfig.ErrLockUnavailable) {
				return nil, err
			}
		} else if s.keep != nil {
			_ = s.keep(evidence)
		}
		s.cached = evidence
		if s.shared != nil {
			s.shared.cached = evidence
		}
	}
	fetched()
	statements := []json.RawMessage{json.RawMessage(s.cached.Statement)}
	if s.identity != nil {
		raw, required, err := s.identity.Statement(ctx, s.signed.Registry)
		if err != nil {
			return nil, err
		}
		if required {
			if len(raw) == 0 {
				return nil, fmt.Errorf("the identity issuer supplied no usable statement")
			}
			statements = append(statements, raw)
		}
	}
	return statements, nil
}

func (s *teamStandingSource) Renew() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shared != nil {
		s.shared.mu.Lock()
		// The refused one, which this source may have from disk; not a new one
		// that another client fetched since.
		if s.cached != nil && s.shared.cached != nil && s.shared.cached.Statement == s.cached.Statement {
			s.shared.cached = nil
		}
		s.shared.mu.Unlock()
	}
	s.cached = nil
	if s.identity != nil {
		s.identity.Renew()
	}
}

// connectIDStanding is the separately configured cross-issuer connect source
// (awid.Client.SetConnectIDStandingSource): the holder's ID statement alone,
// from the same IDStatementSource the ordinary source carries second.
type connectIDStanding struct {
	identity     awid.IDStatementSource
	teamRegistry string
}

func (c connectIDStanding) Statements(ctx context.Context) ([]json.RawMessage, error) {
	raw, required, err := c.identity.Statement(ctx, c.teamRegistry)
	if err != nil {
		return nil, err
	}
	if !required || len(raw) == 0 {
		return nil, fmt.Errorf("the identity issuer supplied no ID statement for this cross-issuer connect")
	}
	return []json.RawMessage{raw}, nil
}

func (c connectIDStanding) Renew() { c.identity.Renew() }
