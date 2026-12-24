package awid

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/url"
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

// IsPerson reports whether the team's service lists this member as a verified
// human: it gives the type "human" only to a member whose current key its
// verified ID chain names as a person's (server: aweb.human_kind).
func (a AgentView) IsPerson() bool { return strings.TrimSpace(a.AgentType) == "human" }

func (a AgentView) RequireEncryptionKey(now time.Time) (*EncryptionKeyAssertion, error) {
	if a.EncryptionKey == nil {
		return nil, fmt.Errorf("agent %s has no E2E encryption key; ask them to publish one (`aweb id encryption-key setup`, or their own client's equivalent), or explicitly send a server-readable upgrade note with --plaintext", a.Alias)
	}
	if err := a.VerifyEncryptionKey(now); err != nil {
		return nil, err
	}
	return a.EncryptionKey, nil
}

// e2eeRecipientFromAgent is the key that mail to the team member agent is
// encrypted to, and whether the member is a person.
func (c *Client) e2eeRecipientFromAgent(ctx context.Context, agent AgentView) (E2EERecipientKey, error) {
	recipient, err := c.e2eeRecipientKeyOfAgent(ctx, agent)
	// Also beside an error: a person who has published no key is still a
	// person to the sender.
	recipient.Person = agent.IsPerson()
	return recipient, err
}

func (c *Client) e2eeRecipientKeyOfAgent(ctx context.Context, agent AgentView) (E2EERecipientKey, error) {
	// A person has no address to discover a key by: theirs is checked, as a
	// participant's is, against the registry of the selected membership.
	if agent.sameServiceParticipant || agent.IsPerson() {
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
			// Which of the identity's keys is current is the registry's to say
			// too: the service could answer an earlier one, still signed, that
			// another party holds.
			agent.EncryptionKey = binding.EncryptionKey
		}
		assertion, err := agent.RequireEncryptionKey(time.Now().UTC())
		if err != nil {
			return E2EERecipientKey{}, err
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

	return E2EERecipientKey{}, fmt.Errorf("agent %s has no E2E encryption key; local-only recipients cannot be resolved through AWID, ask them to publish one (`aweb id encryption-key setup`, or their own client's equivalent), or explicitly send a server-readable upgrade note with --plaintext", agent.Alias)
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
		return E2EERecipientKey{}, fmt.Errorf("agent %s has no AWID-published E2E encryption key; ask them to publish one (`aweb id encryption-key setup`, or their own client's equivalent), or explicitly send a server-readable upgrade note with --plaintext", agent.Alias)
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
	TeamID     string      `json:"team_id"`
	Agents     []AgentView `json:"agents"`
	Truncated  bool        `json:"truncated,omitempty"`
	HasMore    bool        `json:"has_more,omitempty"`
	NextCursor string      `json:"next_cursor,omitempty"`
}

type senderRosterScopeKey struct{}

// WithSenderRosterRead shares one authenticated roster snapshot across a
// received-message read, including any pages the command reads. Callers start
// a new scope for each command; a direct SDK read creates one for its rows.
func WithSenderRosterRead(ctx context.Context) context.Context {
	if ctx.Value(senderRosterScopeKey{}) != nil {
		return ctx
	}
	return context.WithValue(ctx, senderRosterScopeKey{}, &sync.Map{})
}

type teamRosterSnapshot struct {
	agents     map[string]AgentView
	incomplete bool
}

// TeamRosterResolver resolves team-local identities only through the
// certificate-authenticated current roster on the connected aweb service.
type TeamRosterResolver struct {
	Client *Client
	TeamID string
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
	// One member by key (aweb-aegq.4.9). Only a server without the lookup
	// routes is read through the roster, and its scope, as before.
	if r.authenticatedFor(teamID) && !r.Client.memberLookupUnsupported.Load() {
		agent, found, err := r.Client.lookupMember(ctx, "/v1/agents/by-alias/"+url.PathEscape(alias))
		if !errors.Is(err, errMemberLookupUnsupported) {
			if err != nil {
				return nil, err
			}
			if !found {
				return nil, &APIError{StatusCode: 404, Body: "local alias is not a current member of the authenticated team"}
			}
			return rosterIdentity(agent, alias, identifier)
		}
		r.Client.memberLookupUnsupported.Store(true)
	}
	roster, err := r.readRoster(ctx, teamID, alias, forceRefresh)
	if err != nil {
		return nil, err
	}
	if agent, found := roster.agents[alias]; found {
		return rosterIdentity(agent, alias, identifier)
	}
	if roster.incomplete {
		return nil, errors.New("local alias is absent from an incomplete authenticated team roster")
	}
	return nil, &APIError{StatusCode: 404, Body: "local alias not found in authenticated team roster"}
}

// rosterIdentity is a team member's identity, from its roster entry or its
// lookup: the same member row on the same authenticated server.
func rosterIdentity(agent AgentView, alias, identifier string) (*ResolvedIdentity, error) {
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

// scopedRoster is one resolver's roster in a sender-roster scope: the
// snapshot the scope reads once, replaced by a sender's re-read, and the
// senders already re-read, with a re-read's failure.
type scopedRoster struct {
	mu       sync.Mutex
	read     bool
	snapshot teamRosterSnapshot
	err      error
	reread   map[string]error
}

// readRoster reads the team roster. A forced read in a sender-roster scope
// shares one snapshot across the scope. A scope can outlive its snapshot (a
// long-running watch), so a sender the shared snapshot lacks gets one more
// read of its own, whose answer the scope keeps; a sender is re-read at most
// once in the scope, and a failed re-read is that sender's answer
// (aweb-aegq.4.8).
func (r *TeamRosterResolver) readRoster(ctx context.Context, teamID, alias string, forceRefresh bool) (teamRosterSnapshot, error) {
	if !forceRefresh {
		return r.fetchRoster(ctx, teamID, false)
	}
	scope, ok := ctx.Value(senderRosterScopeKey{}).(*sync.Map)
	if !ok {
		return r.fetchRoster(ctx, teamID, true)
	}
	value, _ := scope.LoadOrStore(r, &scopedRoster{reread: map[string]error{}})
	shared := value.(*scopedRoster)
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if !shared.read {
		shared.read = true
		shared.snapshot, shared.err = r.fetchRoster(ctx, teamID, true)
		return shared.snapshot, shared.err
	}
	if shared.err != nil {
		return shared.snapshot, shared.err
	}
	if _, found := shared.snapshot.agents[alias]; found {
		return shared.snapshot, nil
	}
	if err, reread := shared.reread[alias]; reread {
		return shared.snapshot, err
	}
	fresh, err := r.fetchRoster(ctx, teamID, true)
	shared.reread[alias] = err
	if err != nil {
		return teamRosterSnapshot{}, err
	}
	shared.snapshot = fresh
	return fresh, nil
}

// authenticatedFor is whether the resolver's client speaks for teamID with a
// team certificate or grant.
func (r *TeamRosterResolver) authenticatedFor(teamID string) bool {
	return strings.TrimSpace(r.Client.teamID) == teamID && (len(r.Client.signingKey) != 0 || r.Client.interactiveSigner != nil) &&
		(strings.TrimSpace(r.Client.teamCertHeader) != "" || strings.TrimSpace(r.Client.grantID) != "")
}

func (r *TeamRosterResolver) fetchRoster(ctx context.Context, teamID string, forceRefresh bool) (teamRosterSnapshot, error) {
	if !r.authenticatedFor(teamID) {
		return teamRosterSnapshot{}, errors.New("TeamRosterResolver: authenticated team access is required")
	}
	var out ListAgentsResponse
	headers := map[string]string(nil)
	if forceRefresh {
		headers = map[string]string{"Cache-Control": "no-cache"}
	}
	if err := r.Client.DoWithHeaders(ctx, "GET", "/v1/agents", nil, &out, headers); err != nil {
		return teamRosterSnapshot{}, err
	}
	if strings.TrimSpace(out.TeamID) != teamID {
		return teamRosterSnapshot{}, errors.New("TeamRosterResolver: roster response does not match the authenticated team")
	}
	byAlias := make(map[string]AgentView, len(out.Agents))
	for _, agent := range out.Agents {
		alias := strings.TrimSpace(agent.Alias)
		if _, found := byAlias[alias]; !found {
			byAlias[alias] = agent
		}
	}
	return teamRosterSnapshot{agents: byAlias, incomplete: out.Truncated || out.HasMore || strings.TrimSpace(out.NextCursor) != ""}, nil
}
