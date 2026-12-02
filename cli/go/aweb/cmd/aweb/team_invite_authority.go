package main

// The team invite's ID-child authority is aw's prepareTeamInviteAuthority
// (cmd/aw/team_invite_attribution.go:73-185 at 8a93651be7) for an issuer on
// the standing home. Install's invite minting calls it in process: a machine
// under its person fixes an agent-spawn invitation, from its own verified
// chain, for the child the invite will create, and the invite records the
// returned link and the person the machine answers to. A team key is never an
// ID parent, and nothing here is a command.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

type teamInviteChildPolicy uint8

const (
	inviteMembershipOnly teamInviteChildPolicy = iota
	inviteCreatesChild
)

// teamInviteAuthorityRequest is aw's request with the standing issuer home in
// place of aw's working directory and identity home.
type teamInviteAuthorityRequest struct {
	Home      standinghome.Home
	Child     teamInviteChildPolicy
	ForHuman  *string
	ExpiresAt time.Time
	Resolver  awid.TXTResolver
	Now       func() time.Time
}

// prepareTeamInviteAuthority returns the invite's ID-child link and the
// issuer's nearest human, as aw does:
//   - an issuer with no chain links nothing and names no human: a local
//     did:key seat, or a registered ID its registry reports not enrolled; an
//     enrolled ID without its installed chain, or unreadable enrollment,
//     refuses;
//   - the issuer's own chain must verify now as an agent's;
//   - a membership-only invite, or one for a human other than the issuer's
//     nearest human, links nothing and writes nothing;
//   - otherwise an agent-spawn invitation is fixed, expiring at ExpiresAt (7
//     days when unset; a lifetime already ended refuses).
func prepareTeamInviteAuthority(ctx context.Context, req teamInviteAuthorityRequest) (*awconfig.TeamInviteIDChild, *string, error) {
	if req.Child != inviteMembershipOnly && req.Child != inviteCreatesChild {
		return nil, nil, errors.New("unknown invite parentage policy")
	}
	self, err := selectStandingIdentity(req.Home, req.Resolver)
	if err != nil {
		return nil, nil, err
	}
	if self.chain == nil {
		return nil, nil, chainlessInviter(ctx, self)
	}
	issuer, err := selectChildIssuer(issuerSelection{Home: req.Home}, req.Resolver)
	if err != nil {
		return nil, nil, err
	}
	defer issuer.close()
	verdict, err := teamInviteAuthority(ctx, issuer)
	if err != nil {
		return nil, nil, err
	}
	if req.Child == inviteMembershipOnly || (req.ForHuman != nil && (verdict.HumanID == nil || *req.ForHuman != *verdict.HumanID)) {
		return nil, verdict.HumanID, nil
	}
	now := time.Now
	if req.Now != nil {
		now = req.Now
	}
	at := now()
	expires := 7 * 24 * time.Hour
	if !req.ExpiresAt.IsZero() {
		if expires = req.ExpiresAt.Sub(at); expires <= 0 {
			return nil, nil, awconfig.ErrTeamInviteLifetime
		}
	}
	// The invitation is written by the same selection whose chain was just
	// verified: a home rebound since then refuses under the lock.
	out, err := issueInvitation(ctx, issuer, idChildInviteRequest{
		Kind: "agent", Recipient: "agent spawn", Purpose: "agent spawn", Expires: expires,
		Resolver: req.Resolver, Now: func() time.Time { return at },
	})
	if err != nil {
		return nil, nil, err
	}
	parent, ok := out.Parent["id"].(string)
	if !ok || parent == "" {
		return nil, nil, errors.New("child invitation has no issuer ID; retain its record and restore the issuer's original chain before retrying")
	}
	return &awconfig.TeamInviteIDChild{InvitationID: out.InvitationID, Parent: parent, Domain: out.Domain, IssuerHome: req.Home.Root, RegistryURL: issuer.pin}, verdict.HumanID, nil
}

// chainlessInviter is aw's decision for an inviter with no installed chain
// (cmd/aw/team_invite_attribution.go:112-136): nil when it links nothing.
func chainlessInviter(ctx context.Context, self *standingIdentity) error {
	if self.record.StableID == "" {
		return nil
	}
	pin := strings.TrimSpace(self.record.RegistryURL)
	if pin == "" {
		return fmt.Errorf("inviter cannot issue: %s records no registry", self.id)
	}
	client, err := registrysel.Client(self.resolver, pin)
	if err != nil {
		return err
	}
	resolution, err := client.ResolveKeyAt(ctx, pin, self.record.StableID)
	if err != nil {
		return fmt.Errorf("inviter cannot issue: evidence_unavailable; check the inviter's identity registry connection and retry: %w", err)
	}
	if resolution.DIDAW != self.record.StableID || resolution.CurrentDIDKey != self.record.DID {
		return fmt.Errorf("inviter key is not current; restore the identity's current signing key before inviting")
	}
	switch resolution.IDTreeEnrollment(time.Now()).State {
	case "not_enrolled":
		return nil
	case "enrolled":
		return fmt.Errorf("inviter cannot issue: install this identity's ID chain first")
	default:
		return fmt.Errorf("inviter cannot issue: %w; check or upgrade the inviter's identity registry, then retry", &awid.IDCertificateError{Code: "evidence_unavailable"})
	}
}

// teamInviteAuthority is aw's selectedTeamInviteAuthority
// (cmd/aw/team_invite_attribution.go:192-213): the issuer's own chain
// verifies now as an agent's, and its verdict names the nearest human.
func teamInviteAuthority(ctx context.Context, issuer *childIssuer) (awid.IDChainResult, error) {
	evidence, err := issuer.evidence(ctx)
	if err != nil {
		return awid.IDChainResult{}, err
	}
	bundle := map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": issuer.parentChain}
	verdict := awid.VerifyIDChain(bundle, awid.IDChainSubject{ID: issuer.id, DIDKey: issuer.didKey}, evidence, issuer.domain)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid || verdict.Kind == nil || *verdict.Kind != "agent" {
		if verdict.Reason == "evidence_unavailable" {
			return awid.IDChainResult{}, fmt.Errorf("inviter cannot issue: %w; check the inviter's namespace DNS and identity registry, then retry", &awid.IDCertificateError{Code: verdict.Reason})
		}
		return awid.IDChainResult{}, fmt.Errorf("inviter cannot issue: %s", verdict.Reason)
	}
	return verdict, nil
}
