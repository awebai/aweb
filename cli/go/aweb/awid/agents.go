package awid

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// HeartbeatResponse is returned by POST /v1/agents/heartbeat.
type HeartbeatResponse struct {
	AgentID         string `json:"agent_id"`
	Alias           string `json:"alias"`
	LastSeenAt      string `json:"last_seen_at"`
	RepoStatus      string `json:"repo_status,omitempty"`
	CanonicalOrigin string `json:"canonical_origin,omitempty"`
	RepoID          string `json:"repo_id,omitempty"`
	RepoError       string `json:"repo_error,omitempty"`
}

type AgentView struct {
	encryptionKeyRejected  bool                    // Local verification result; distinguishes an invalid published key from no publication.
	sameServiceParticipant bool                    // Set only by authenticated messaging participant discovery; never a wire claim.
	AgentID                string                  `json:"agent_id"`
	Alias                  string                  `json:"alias"`
	DIDKey                 string                  `json:"did_key"`
	DIDAW                  string                  `json:"did_aw,omitempty"`
	Address                string                  `json:"address,omitempty"`
	HumanName              string                  `json:"human_name,omitempty"`
	AgentType              string                  `json:"agent_type,omitempty"`
	WorkspaceType          string                  `json:"workspace_type,omitempty"`
	Role                   string                  `json:"role,omitempty"`
	Hostname               string                  `json:"hostname,omitempty"`
	WorkspacePath          string                  `json:"workspace_path,omitempty"`
	Repo                   string                  `json:"repo,omitempty"`
	Status                 string                  `json:"status,omitempty"`
	LastSeen               string                  `json:"last_seen,omitempty"`
	Online                 bool                    `json:"online,omitempty"`
	IdentityScope          string                  `json:"identity_scope,omitempty"`
	InboundMode            string                  `json:"inbound_mode,omitempty"`
	EncryptionKey          *EncryptionKeyAssertion `json:"encryption_key,omitempty"`
}

func (a AgentView) VerifyEncryptionKey(now time.Time) error {
	if a.EncryptionKey == nil {
		return nil
	}
	return VerifyEncryptionKeyAssertion(
		a.EncryptionKey,
		strings.TrimSpace(a.DIDKey),
		strings.TrimSpace(a.DIDAW),
		now,
	)
}

func (a AgentView) RequireEncryptionKey(now time.Time) (*EncryptionKeyAssertion, error) {
	if a.EncryptionKey == nil {
		return nil, fmt.Errorf("agent %s has no E2E encryption key; ask them to upgrade aw/Pi/channel and publish one, or explicitly send a server-readable upgrade note with --plaintext", a.Alias)
	}
	if err := a.VerifyEncryptionKey(now); err != nil {
		return nil, err
	}
	return a.EncryptionKey, nil
}

func (c *Client) e2eeRecipientFromAgent(ctx context.Context, agent AgentView) (E2EERecipientKey, error) {
	if agent.sameServiceParticipant {
		assertion, err := agent.RequireEncryptionKey(time.Now().UTC())
		if err != nil {
			return E2EERecipientKey{}, err
		}
		if stableID := strings.TrimSpace(agent.DIDAW); stableID != "" {
			chain, ok := c.resolver.(*ChainResolver)
			if !ok || chain.DeliveryTeamRegistry == nil || chain.Team == nil {
				return E2EERecipientKey{}, errors.New("recipient current key requires a configured team registry")
			}
			registryURL, registry, err := chain.DeliveryTeamRegistry.receivedRegistry(ctx, chain.Team.TeamID)
			if err != nil {
				return E2EERecipientKey{}, fmt.Errorf("recipient registry discovery failed: %w", err)
			}
			// Registry authority comes from the selected membership, never the participant response.
			binding, err := registry.resolveKeyFresh(ctx, registryURL, stableID, true)
			if err != nil {
				return E2EERecipientKey{}, fmt.Errorf("recipient current key lookup failed: %w", err)
			}
			if binding.DIDAW != stableID || binding.CurrentDIDKey != strings.TrimSpace(agent.DIDKey) {
				return E2EERecipientKey{}, errors.New("recipient current registry key does not match participant")
			}
		}
		return E2EERecipientKey{DID: strings.TrimSpace(agent.DIDKey), StableID: strings.TrimSpace(agent.DIDAW),
			Address: strings.TrimSpace(agent.Address), EncryptionKey: assertion,
			InboundMode: strings.TrimSpace(agent.InboundMode)}, nil
	}
	if strings.TrimSpace(agent.DIDAW) != "" {
		return c.e2eeGlobalRecipientFromAgent(ctx, agent)
	}
	if assertion, err := agent.RequireEncryptionKey(time.Now().UTC()); err == nil {
		return E2EERecipientKey{
			Address:       strings.TrimSpace(agent.Address),
			DID:           strings.TrimSpace(agent.DIDKey),
			EncryptionKey: assertion,
			InboundMode:   strings.TrimSpace(agent.InboundMode),
		}, nil
	} else if agent.EncryptionKey != nil {
		return E2EERecipientKey{}, err
	}

	return E2EERecipientKey{}, fmt.Errorf("agent %s has no E2E encryption key; local-only recipients cannot be resolved through AWID, ask them to upgrade aw/Pi/channel and publish one, or explicitly send a server-readable upgrade note with --plaintext", agent.Alias)
}

func (c *Client) e2eeGlobalRecipientFromAgent(ctx context.Context, agent AgentView) (E2EERecipientKey, error) {
	address := strings.TrimSpace(agent.Address)
	if address == "" {
		return E2EERecipientKey{}, fmt.Errorf("agent %s is global but has no address for AWID E2E key discovery; send by address or repair the roster entry", agent.Alias)
	}
	identity, err := c.ResolveIdentity(ctx, address)
	if err != nil {
		return E2EERecipientKey{}, fmt.Errorf("agent %s AWID E2E key discovery for %s failed: %w", agent.Alias, address, err)
	}
	if strings.TrimSpace(identity.StableID) != strings.TrimSpace(agent.DIDAW) {
		return E2EERecipientKey{}, fmt.Errorf("agent %s AWID key discovery stable id mismatch: roster has %s, address %s resolved to %s", agent.Alias, strings.TrimSpace(agent.DIDAW), address, strings.TrimSpace(identity.StableID))
	}
	if identity.EncryptionKey == nil {
		return E2EERecipientKey{}, fmt.Errorf("agent %s has no AWID-published E2E encryption key; ask them to upgrade aw/Pi/channel and publish one, or explicitly send a server-readable upgrade note with --plaintext", agent.Alias)
	}
	return E2EERecipientKey{
		Address:        strings.TrimSpace(identity.Address),
		DID:            strings.TrimSpace(identity.DID),
		StableID:       strings.TrimSpace(identity.StableID),
		EncryptionKey:  identity.EncryptionKey,
		DeliveryOrigin: strings.TrimSpace(identity.DeliveryOrigin),
		InboundMode:    strings.TrimSpace(agent.InboundMode),
	}, nil
}

func (c *Client) learnedE2EERecipientFromEnvelope(envelope *E2EEMessageEnvelope) (E2EERecipientKey, bool, error) {
	if envelope == nil {
		return E2EERecipientKey{}, false, nil
	}
	from := envelope.From
	if strings.TrimSpace(from.DID) == "" {
		return E2EERecipientKey{}, false, nil
	}
	for _, self := range []string{c.did, c.stableID, c.address} {
		self = strings.TrimSpace(self)
		if self == "" {
			continue
		}
		for _, candidate := range []string{from.DID, from.StableID, from.Address} {
			if strings.EqualFold(strings.TrimSpace(candidate), self) {
				return E2EERecipientKey{}, false, nil
			}
		}
	}
	if strings.TrimSpace(from.Address) != "" {
		return E2EERecipientKey{}, false, nil
	}
	if !strings.HasPrefix(strings.TrimSpace(from.DID), "did:key:") {
		return E2EERecipientKey{}, false, nil
	}
	recipient, err := E2EERecipientFromEnvelopeSender(envelope, time.Now().UTC())
	if err != nil {
		return E2EERecipientKey{}, true, fmt.Errorf("local-only E2E reply target %s cannot be used: %w", strings.TrimSpace(from.DID), err)
	}
	return recipient, true, nil
}

type ListAgentsResponse struct {
	TeamID string      `json:"team_id"`
	Agents []AgentView `json:"agents"`
}

// TeamRosterResolver resolves team-local identities only through the
// certificate-authenticated current roster on the connected aweb service.
//
// A fresh resolve (ResolveFresh, the identity check of each mail from a team
// member) reads the live roster, and keeps that read for teamRosterLife, per
// team and per identity that reads it, in memory: one read serves the checks
// of one run. Parallel fresh resolves share one read.
type TeamRosterResolver struct {
	Client *Client
	TeamID string

	// now is the clock of the kept read; nil is time.Now.
	now     func() time.Time
	mu      sync.Mutex
	rosters map[string]*teamRosterRead
}

// teamRosterLife is how long one fresh read of the team roster serves the
// identity checks that follow it. Each mail from a team member is checked
// against the live roster, and before this copy each check read the whole
// roster again: `mail threads` over 100 unread threads read it 1074 times,
// which was nearly all of its 57 s (Task task-hermione-86). Within the life,
// a member removed from the roster still reads as a member; after it, the
// next check reads the roster again. A sender that the kept read does not
// list is never taken from it: the roster is read again at once
// (ResolveFresh). Only a successful read is kept, and a failed read never
// falls back to an older one. It is one constant on purpose: no flag and no
// setting widens the window.
const teamRosterLife = 10 * time.Second

// teamRosterRead is one fresh read of the roster: under way until done is
// closed, then its answer. A failed read is never kept.
type teamRosterRead struct {
	done   chan struct{}
	at     time.Time
	roster ListAgentsResponse
	err    error
}

func (r *TeamRosterResolver) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *TeamRosterResolver) Resolve(ctx context.Context, identifier string) (*ResolvedIdentity, error) {
	return r.resolve(ctx, identifier, false)
}

func (r *TeamRosterResolver) ResolveFresh(ctx context.Context, identifier string) (*ResolvedIdentity, error) {
	return r.resolve(ctx, identifier, true)
}

func (r *TeamRosterResolver) reference(identifier string) (teamID, alias string, ok bool) {
	configuredTeamID := strings.TrimSpace(r.TeamID)
	if teamID, alias, ok = splitTeamMemberReference(identifier); ok {
		return teamID, alias, teamID == configuredTeamID
	}
	domain, alias, ok := splitRegistryAddress(identifier)
	teamDomain, _, err := ParseTeamID(configuredTeamID)
	if !ok || err != nil || domain != teamDomain {
		return "", "", false
	}
	return configuredTeamID, alias, true
}

func (r *TeamRosterResolver) resolve(ctx context.Context, identifier string, forceRefresh bool) (*ResolvedIdentity, error) {
	teamID, alias, ok := r.reference(identifier)
	if !ok || r.Client == nil {
		return nil, fmt.Errorf("TeamRosterResolver: unsupported team member reference %q", identifier)
	}
	if strings.TrimSpace(r.Client.teamID) != teamID || (len(r.Client.signingKey) == 0 && r.Client.interactiveSigner == nil) {
		return nil, errors.New("TeamRosterResolver: authenticated team access is required")
	}
	if strings.TrimSpace(r.Client.teamCertificateHeader()) == "" && strings.TrimSpace(r.Client.grantID) == "" {
		return nil, errors.New("TeamRosterResolver: authenticated team access is required")
	}
	if !forceRefresh {
		out, err := r.readRoster(ctx, teamID, false)
		if err != nil {
			return nil, err
		}
		return r.member(out, identifier, alias)
	}
	out, kept, err := r.freshRoster(ctx, teamID, false)
	if err != nil {
		return nil, err
	}
	identity, err := r.member(out, identifier, alias)
	if kept && isNotFound(err) {
		// The kept read does not list the sender: a member may have joined
		// since. Ask the live roster.
		if out, _, err = r.freshRoster(ctx, teamID, true); err != nil {
			return nil, err
		}
		identity, err = r.member(out, identifier, alias)
	}
	return identity, err
}

// readRoster reads the roster of teamID from the service; fresh asks every
// cache on the way to read it again.
func (r *TeamRosterResolver) readRoster(ctx context.Context, teamID string, fresh bool) (ListAgentsResponse, error) {
	var out ListAgentsResponse
	headers := map[string]string(nil)
	if fresh {
		headers = map[string]string{"Cache-Control": "no-cache"}
	}
	if err := r.Client.DoWithHeaders(ctx, "GET", "/v1/agents", nil, &out, headers); err != nil {
		return ListAgentsResponse{}, err
	}
	if strings.TrimSpace(out.TeamID) != teamID {
		return ListAgentsResponse{}, errors.New("TeamRosterResolver: roster response does not match the authenticated team")
	}
	return out, nil
}

// freshRoster is a fresh read of the roster of teamID, kept for
// teamRosterLife per team and per identity that reads it. kept says that the
// answer is a read that ended before this call; again asks for a new read
// even then. A read under way is shared, also with again: it started after
// the kept one. A failed read is given to the calls that shared it and then
// dropped, so the next call reads again.
func (r *TeamRosterResolver) freshRoster(ctx context.Context, teamID string, again bool) (roster ListAgentsResponse, kept bool, err error) {
	key := strings.Join([]string{teamID, r.Client.DID(), r.Client.GrantID(), r.Client.teamCertificateHeader()}, "\n")
	r.mu.Lock()
	if r.rosters == nil {
		r.rosters = map[string]*teamRosterRead{}
	}
	read := r.rosters[key]
	if read != nil {
		select {
		case <-read.done:
			if again || r.clock().Sub(read.at) >= teamRosterLife {
				read = nil
			} else {
				kept = true
			}
		default:
		}
	}
	if read == nil {
		read = &teamRosterRead{done: make(chan struct{}), at: r.clock()}
		r.rosters[key] = read
		r.mu.Unlock()
		read.roster, read.err = r.readRoster(ctx, teamID, true)
		r.mu.Lock()
		if read.err != nil && r.rosters[key] == read {
			delete(r.rosters, key)
		}
		close(read.done)
		r.mu.Unlock()
		return read.roster, false, read.err
	}
	r.mu.Unlock()
	select {
	case <-read.done:
	case <-ctx.Done():
		return ListAgentsResponse{}, false, ctx.Err()
	}
	return read.roster, kept, read.err
}

// member is the identity that roster gives alias, or a 404 when it lists no
// such member.
func (r *TeamRosterResolver) member(out ListAgentsResponse, identifier, alias string) (*ResolvedIdentity, error) {
	for _, agent := range out.Agents {
		if strings.TrimSpace(agent.Alias) != alias {
			continue
		}
		did := strings.TrimSpace(agent.DIDKey)
		var publicKey ed25519.PublicKey
		if did != "" {
			raw, err := ExtractPublicKey(did)
			if err != nil {
				return nil, fmt.Errorf("TeamRosterResolver: invalid roster did:key: %w", err)
			}
			publicKey = ed25519.PublicKey(raw)
		}
		return &ResolvedIdentity{
			DID:           did,
			StableID:      strings.TrimSpace(agent.DIDAW),
			Address:       firstNonEmpty(strings.TrimSpace(agent.Address), identifier),
			Handle:        alias,
			PublicKey:     publicKey,
			Custody:       CustodySelf,
			IdentityScope: NormalizeIdentityScope(agent.IdentityScope),
			ResolvedAt:    time.Now().UTC(),
			ResolvedVia:   "team_roster",
		}, nil
	}
	return nil, &APIError{StatusCode: 404, Body: "local alias not found in authenticated team roster"}
}

// isNotFound reports whether err is the service's 404.
func isNotFound(err error) bool {
	code, ok := HTTPStatusCode(err)
	return ok && code == 404
}

type AgentInboundModeResponse struct {
	AgentID       string `json:"agent_id"`
	TeamID        string `json:"team_id"`
	Alias         string `json:"alias"`
	IdentityScope string `json:"identity_scope"`
	InboundMode   string `json:"inbound_mode"`
	Configurable  bool   `json:"configurable"`
}

type UpdateAgentInboundModeRequest struct {
	InboundMode string `json:"inbound_mode"`
}

type PublishAgentEncryptionKeyResponse struct {
	AgentID       string                  `json:"agent_id"`
	TeamID        string                  `json:"team_id"`
	Alias         string                  `json:"alias"`
	EncryptionKey *EncryptionKeyAssertion `json:"encryption_key,omitempty"`
}

// Heartbeat reports agent liveness to the aweb server.
func (c *Client) Heartbeat(ctx context.Context) (*HeartbeatResponse, error) {
	var out HeartbeatResponse
	if err := c.Post(ctx, "/v1/agents/heartbeat", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAgents lists agents visible in the authenticated team.
func (c *Client) ListAgents(ctx context.Context) (*ListAgentsResponse, error) {
	var out ListAgentsResponse
	if err := c.Get(ctx, "/v1/agents", &out); err != nil {
		return nil, err
	}
	for i := range out.Agents {
		agent := &out.Agents[i]
		if agent.EncryptionKey == nil {
			continue
		}
		if err := agent.VerifyEncryptionKey(time.Now().UTC()); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: agent %s: invalid_encryption_key_assertion: %v; encryption key unavailable\n", agent.Alias, err)
			agent.encryptionKeyRejected = true
			agent.EncryptionKey = nil
		}
	}
	return &out, nil
}

func (c *Client) GetMyInboundMode(ctx context.Context) (*AgentInboundModeResponse, error) {
	var out AgentInboundModeResponse
	if err := c.Get(ctx, "/v1/agents/me/inbound-mode", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) UpdateMyInboundMode(ctx context.Context, mode string) (*AgentInboundModeResponse, error) {
	var out AgentInboundModeResponse
	req := UpdateAgentInboundModeRequest{InboundMode: strings.TrimSpace(mode)}
	if err := c.Patch(ctx, "/v1/agents/me/inbound-mode", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) PublishMyEncryptionKey(ctx context.Context, assertion *EncryptionKeyAssertion) (*PublishAgentEncryptionKeyResponse, error) {
	var out PublishAgentEncryptionKeyResponse
	if err := c.Put(ctx, "/v1/agents/me/encryption-key", assertion, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
