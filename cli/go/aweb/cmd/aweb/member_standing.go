package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// teamStandingSource keeps the original issuer evidence across requests and
// CLI processes. The home's one locked reading supplies all credential inputs.
// The source never discovers a replacement service, registry or credential.
type teamStandingSource struct {
	mu       sync.Mutex
	home     standinghome.Home
	signed   standinghome.SignedService
	cached   *awid.CachedMemberStanding
	identity awid.IDStatementSource
	registry *awid.RegistryClient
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
		cert, statement, err := registry.FetchTeamCertificateStanding(ctx, s.signed.Registry, domain, team, s.signed.Certificate.CertificateID, s.signed.SigningKey)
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
		if err := standinghome.StoreMemberStanding(s.home, s.signed, evidence); err != nil {
			return nil, err
		}
		s.cached = evidence
	}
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
