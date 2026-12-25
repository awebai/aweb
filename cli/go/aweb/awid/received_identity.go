package awid

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// SenderMembership is delivery-server attestation, not a signed-envelope claim.
// Only participant-authorized reads supply it, using the stored sender and team.
type SenderMembership struct {
	TeamID      string `json:"team_id"`
	MemberDIDAW string `json:"member_did_aw"`
	State       string `json:"state"`
	// MemberDIDKey is the member row's current did:key, sent only while the
	// membership is active. A server that predates it sends none.
	MemberDIDKey string `json:"member_did_key,omitempty"`
	MemberAlias  string `json:"member_alias,omitempty"`
}

// receivedRegistry isolates key/log caches by the delivery team's registry.
// The caller's authenticated team selects authority; no message hint or alias
// is an input to registry discovery.
func (r *RegistryResolver) receivedRegistry(ctx context.Context, teamID string) (string, *RegistryResolver, error) {
	domain, _, err := ParseTeamID(teamID)
	if err != nil {
		return "", nil, err
	}
	authority, err := r.discoverAuthority(ctx, domain)
	if err != nil {
		return "", nil, err
	}
	registryURL := strings.TrimRight(authority.RegistryURL, "/")
	if registryURL == "" {
		return "", nil, fmt.Errorf("delivery team registry unavailable")
	}
	return registryURL, r.scopedReceivedRegistry(registryURL), nil
}

// ReceivedSender is what a received message says about its sender, as trust
// normalisation reads it.
type ReceivedSender struct {
	// Address is the sender's address; Alias names it when there is none.
	Address     string
	Alias       string
	DID         string
	StableID    string
	Membership  *SenderMembership
	Rotation    *RotationAnnouncement
	Replacement *ReplacementAnnouncement
	IsContact   *bool
	// Binding is the delivery server's projection of the sender for a
	// received read; nil when the read carries none.
	Binding *ReceivedSenderBinding
	// IDChain is the ID chain the message presents for its sender, unverified;
	// nil when it carries none. Its domain is only a lookup hint.
	IDChain map[string]any
	// ReceivedAt is a mail row's own created_at: the time this reader's
	// service received it, which the signer does not control. It decides mail
	// signed by a key its owner has since rotated; empty for anything else.
	ReceivedAt string
	// marks takes what the check found beside the status; nil for a caller that
	// asks for the status alone.
	marks *senderMarks
}

// senderMarks is what a check of a sender found that its status does not say.
type senderMarks struct {
	// keyRefused: nothing may be encrypted to the key that the message carries,
	// now or later, whatever the status. It is signed by a key that the owner
	// has since replaced, or this reader cannot confirm it.
	keyRefused bool
	// nothingUnread: the sender is VerificationStale though nothing failed to
	// be read. The status stays until something about the sender changes.
	nothingUnread bool
	// forked: the sender is an IdentityMismatch because their registry told
	// this reader two histories of them.
	forked bool
}

func (s ReceivedSender) mark(set func(*senderMarks)) {
	if s.marks != nil {
		set(s.marks)
	}
}

func (s ReceivedSender) refuseKey() { s.mark(func(m *senderMarks) { m.keyRefused = true }) }

// mismatchByFork is IdentityMismatch for a sender whose registry told two
// histories, and marks it so.
func (s ReceivedSender) mismatchByFork() VerificationStatus {
	s.mark(func(m *senderMarks) { m.forked = true })
	return IdentityMismatch
}

// NormalizeReceivedSenderTrust is the released form of
// NormalizeReceivedSender (aw-v1.36.58), kept for Go callers of this public
// package: binding, when given, is the receiver-side sender binding.
func (c *Client) NormalizeReceivedSenderTrust(ctx context.Context, status VerificationStatus, address, alias, did, stableID string, membership *SenderMembership, ra *RotationAnnouncement, repl *ReplacementAnnouncement, contact *bool, binding ...ReceivedSenderBinding) (VerificationStatus, *bool) {
	sender := ReceivedSender{Address: address, Alias: alias, DID: did, StableID: stableID, Membership: membership,
		Rotation: ra, Replacement: repl, IsContact: contact}
	if len(binding) > 0 {
		sender.Binding = &binding[0]
	}
	return c.NormalizeReceivedSender(ctx, status, sender)
}

// NormalizeReceivedSender keeps display labels out of cross-team local
// and no-address global verification. It cannot promote a failed signature or recipient mismatch.
func (c *Client) NormalizeReceivedSender(ctx context.Context, status VerificationStatus, sender ReceivedSender) (VerificationStatus, *bool) {
	return checkedAsVerified(status, func(status VerificationStatus) (VerificationStatus, *bool) {
		return c.normalizeReceivedSender(ctx, status, sender)
	})
}

// checkedAsVerified runs a sender's trust checks for a legacy-format
// signature exactly as for a current one. VerifiedLegacy names the signed
// envelope's format (it has no conversation claim), not a trust result, so
// the message keeps it only when the checks pass; a failed check gives the
// same outcome as for a current-format message.
func checkedAsVerified(status VerificationStatus, check func(VerificationStatus) (VerificationStatus, *bool)) (VerificationStatus, *bool) {
	if status != VerifiedLegacy {
		return check(status)
	}
	checked, contact := check(Verified)
	if checked == Verified {
		checked = VerifiedLegacy
	}
	return checked, contact
}

func (c *Client) normalizeReceivedSender(ctx context.Context, status VerificationStatus, sender ReceivedSender) (VerificationStatus, *bool) {
	address, did, stableID := sender.Address, sender.DID, sender.StableID
	membership := sender.Membership
	if strings.TrimSpace(stableID) == "" {
		return c.memberSenderStatus(ctx, status, sender), nil
	}
	if !hasPermanentID(stableID) {
		if status.Trusted() {
			// It claims an ID that no registry can confirm.
			status = IdentityMismatch
		}
		return status, nil
	}
	if strings.TrimSpace(address) != "" {
		return c.normalizeSenderTrust(ctx, status, sender)
	}
	if !status.Trusted() {
		return status, nil
	}
	if membership.missing() {
		return sender.staleForGood(), nil
	}
	if membership == nil || membership.State == "unknown" {
		return VerificationStale, nil
	}
	chain, ok := c.resolver.(*ChainResolver)
	if !ok || chain.DeliveryTeamRegistry == nil || chain.Team == nil {
		return VerificationStale, nil
	}
	// Team is configured from the selected authenticated membership, while
	// identity-only HTTP clients intentionally leave c.teamID empty.
	teamID := strings.TrimSpace(chain.Team.TeamID)
	if membership.State != "active" || membership.MemberDIDAW != stableID {
		return IdentityMismatch, nil
	}
	if teamID == "" || membership.TeamID != teamID {
		// This team confirms no member of another. Reading again does not help:
		// the sender needs an address, or a membership in this team.
		return sender.staleForGood(), nil
	}
	teamURL, teamRegistry, err := chain.DeliveryTeamRegistry.receivedRegistry(ctx, teamID)
	if err != nil {
		return VerificationStale, nil
	}
	// The registry the sender's presented ID chain selects, when it verifies
	// there; otherwise the delivery team's (aweb-adyx.43.2).
	registryURL, registry, decided := c.senderChainRegistry(ctx, chain, teamURL, teamRegistry, sender)
	if !decided {
		return VerificationStale, nil
	}
	if c.pinStore.identityForkedAt(registryURL, stableID) {
		return sender.mismatchByFork(), nil
	}
	// Continuity: an ID this team's registry already verified keeps its
	// continuity there; a presented chain does not move it to another.
	if registryURL != teamURL {
		if held, err := c.identityCheckpoint(teamURL, stableID); err != nil || held != nil {
			return VerificationStale, nil
		}
	}
	checkpoint, err := c.identityCheckpoint(registryURL, stableID)
	if err != nil {
		return VerificationStale, nil
	}
	registry.SeedVerifiedHeadAt(registryURL, stableID, checkpoint)
	result := registry.verifyStableIdentityAtRegistry(ctx, registryURL, stableID, did, true)
	if result == nil {
		return VerificationStale, nil
	}
	switch result.Outcome {
	case StableIdentityHardError:
		return IdentityMismatch, nil
	case StableIdentityVerified:
		if result.CurrentDIDKey != did {
			sender.refuseKey()
		}
		answer := c.judgeKnownKeys(ctx, registry, registryURL, teamURL, stableID, result.CurrentDIDKey, did, sender.ReceivedAt)
		if answer.refused {
			sender.refuseKey()
			return answer.status, nil
		}
		// A key the owner has rotated away keeps the mail the service
		// received while it was theirs (aweb-aeif).
		if result.CurrentDIDKey != did {
			if kept := registry.retiredKeyStatus(ctx, registryURL, stableID, result.CurrentDIDKey, did, sender.ReceivedAt); kept != Verified {
				return kept, nil
			}
		}
		if result.VerifiedHead == nil {
			return VerificationStale, nil
		}
		if err := c.saveIdentityCheckpoint(identityCheckpointWrite{RegistryURL: registryURL, StableID: stableID, Head: result.VerifiedHead, History: answer.history, TeamURL: teamURL}); err != nil {
			return VerificationStale, nil
		}
		return Verified, nil
	default:
		return VerificationStale, nil
	}
}

// ReceivedSenderBinding keeps the participant-authorized projection separate
// from the sender's signed claims during read normalization.
type ReceivedSenderBinding struct {
	ProjectedDID string
	TeamID       string
}

// memberSenderStatus is the status of a sender who claims no permanent ID. Only
// the service's member row can verify them: an active one that names the key
// that signed. What the message signs of its sender, a name or a label
// domain/name or team:domain/name, and a team, is compared with the row and
// never looked up (test-vectors/trust/sender-label-v1.json).
func (c *Client) memberSenderStatus(ctx context.Context, status VerificationStatus, sender ReceivedSender) VerificationStatus {
	if !status.Trusted() {
		return status
	}
	member, binding := sender.Membership, ReceivedSenderBinding{}
	if sender.Binding != nil {
		binding = *sender.Binding
	}
	if member == nil {
		member = &SenderMembership{}
	}
	qualifier, name, qualified := strings.Cut(strings.TrimSpace(sender.Address), "/")
	if !qualified {
		qualifier, name = "", qualifier
	}
	// labels reports whether a label's qualifier names team, or its namespace.
	labels := func(team string) bool {
		domain, _, err := ParseTeamID(team)
		return qualifier == "" || qualifier == team || err == nil && qualifier == domain
	}
	switch {
	case member.MemberDIDAW != "", member.State == "inactive",
		binding.ProjectedDID != "" && binding.ProjectedDID != sender.DID,
		member.MemberDIDKey != "" && member.MemberDIDKey != sender.DID,
		strings.HasPrefix(name, "did:") && name != sender.DID,
		member.MemberAlias != "" && name != "" && name != sender.DID && member.MemberAlias != name,
		member.TeamID != "" && !labels(member.TeamID),
		binding.TeamID != "" && !labels(binding.TeamID),
		binding.TeamID != "" && member.TeamID != "" && binding.TeamID != member.TeamID:
		return IdentityMismatch
	case member.State == "active" && member.TeamID != "" && member.MemberDIDKey != "" && member.MemberAlias != "" &&
		(sender.Binding == nil || binding.ProjectedDID != ""):
		return status
	}
	// The service holds no row for the sender of a message for the reader's own
	// team: a member of the row's name with another key, or none, contradicts it.
	team := c.readerTeam()
	if member.TeamID == "" && team != "" && labels(team) && (binding.TeamID == "" || binding.TeamID == team) && strings.TrimSpace(sender.Alias) != "" {
		return rosterSenderStatus(c.resolveAgentMetaFresh(ctx, team+"/"+strings.TrimSpace(sender.Alias), true), sender.DID, "")
	}
	if sender.Membership.missing() {
		return sender.staleForGood()
	}
	return VerificationStale
}

// missing reports the service's answer that it holds no row for the sender: it
// names a team for every one that it holds (docs/identity-messaging-contract.md).
func (m *SenderMembership) missing() bool {
	return m != nil && m.State == "unknown" && m.TeamID == ""
}

// staleForGood is VerificationStale for a sender of whom every question was
// answered, and marks it so (nothingUnread). The key of one with a permanent ID
// is refused with it; the key of one without is who they are.
func (s ReceivedSender) staleForGood() VerificationStatus {
	s.mark(func(m *senderMarks) { m.nothingUnread = true })
	if hasPermanentID(s.StableID) {
		s.refuseKey()
	}
	return VerificationStale
}

// ReceivedIDTreeEnrollment reuses the selected delivery registry's coherent
// key snapshot after ordinary sender verification, without inventing an address.
func (c *Client) ReceivedIDTreeEnrollment(ctx context.Context, stableID, didKey string) IDTreeEnrollmentResult {
	unknown := IDTreeEnrollmentResult{State: "unknown"}
	chain, ok := c.resolver.(*ChainResolver)
	if !ok || chain.Team == nil || chain.DeliveryTeamRegistry == nil {
		return unknown
	}
	registryURL, registry, err := chain.DeliveryTeamRegistry.receivedRegistry(ctx, chain.Team.TeamID)
	if err != nil {
		return unknown
	}
	key, ok := registry.loadKeyCache(registryURL, stableID)
	if !ok {
		return unknown
	}
	return key.IDTreeEnrollmentOf(stableID, didKey, registry.now())
}

// ReceivedAddressIDTreeEnrollment reads enrollment at the addressed sender's
// registry after ordinary sender verification. The address selects the key
// registry; only its fresh, subject-bound key response selects an ID domain.
func (c *Client) ReceivedAddressIDTreeEnrollment(ctx context.Context, address, stableID, didKey string) IDTreeEnrollmentResult {
	unknown := IDTreeEnrollmentResult{State: "unknown"}
	chain, ok := c.resolver.(*ChainResolver)
	if !ok || chain.Registry == nil {
		return unknown
	}
	domain, name, ok := splitRegistryAddress(address)
	if !ok {
		return unknown
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	registry := chain.Registry
	resolved, err := registry.resolveAddress(ctx, domain, name)
	if err != nil || resolved.response.DIDAW != stableID {
		return unknown
	}
	reader := NewAWIDRegistryClient(registry.HTTPClient, registry.DNSResolver)
	reader.Now = registry.Now
	reader.Resolver.inheritRegistryPolicy(registry)
	key, err := reader.ResolveKeyAt(ctx, resolved.authority.RegistryURL, stableID)
	if err != nil {
		return unknown
	}
	return key.IDTreeEnrollmentOf(stableID, didKey, registry.now())
}

// teamMemberAlias is the alias a same-team roster reference names.
func teamMemberAlias(team *TeamRosterResolver, address string) string {
	if _, alias, ok := splitTeamMemberReference(address); ok {
		return alias
	}
	if _, alias, ok := team.reference(address); ok {
		return alias
	}
	return ""
}
