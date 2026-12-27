package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// Removing a person stops their agents (product spec section 7, "Removal is
// real"; aweb-aegm.23). When the removed certificate's member is a
// registered ID, every other active certificate in the team whose member's
// nearest human, by the ID-tree evaluation, is that ID is revoked with the
// same team key. Each revocation is an ordinary team-certificate revocation,
// which the standing feed and the registry's status carry everywhere.
//
// What the registry cannot attribute is listed, never guessed: a local
// member's certificate names no ID, so its chain to a person is not at the
// registry (aweb-aegm.24 makes the server enforce it), and a registered
// member whose chain this read cannot evaluate. With any such member the
// removal is partial, and the command never says it is complete.
//
// A person who still owns a permanent agent of the team, in the applied
// organization record, is not removed: who owns that agent next is the
// spec's open point (section 17).

const removalPartial = "partial"

// teamRemovedMember is one other member the removal revoked, or could not
// attribute.
type teamRemovedMember struct {
	Alias         string `json:"alias"`
	CertificateID string `json:"certificate_id"`
	Status        string `json:"status,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// personRemoval is what removing person's certificate does to the rest of
// the team: the certificates to revoke and the members nobody can attribute.
type personRemoval struct {
	agents       []awid.RegistryCertificate
	unattributed []teamRemovedMember
}

// planPersonRemoval reads the team's roster and the organization record
// and decides, before any revocation, what removing removed also revokes.
// It is no person's removal (ok false) when removed's own verified chain
// says it answers to someone else, or to nobody: an agent's certificate is
// revoked alone. A member whose own chain cannot be evaluated may be a
// person, so its removal is planned as one, and says what it cannot see.
func planPersonRemoval(ctx context.Context, controller teamController, domain, team string, removed awid.RegistryCertificate, roster []awid.RegistryCertificate, resolver awid.TXTResolver) (personRemoval, bool, error) {
	person := strings.TrimSpace(removed.MemberDIDAW)
	statuses := map[string]*awid.IDStatusClient{}
	if human, reason := nearestHumanOf(ctx, controller, removed, statuses, resolver); reason == "" && human != person {
		return personRemoval{}, false, nil
	}
	if err := refuseOwnedPermanentAgents(ctx, controller, domain, awid.BuildTeamID(domain, team), person, roster, resolver); err != nil {
		return personRemoval{}, false, err
	}
	var plan personRemoval
	for _, member := range roster {
		if member.CertificateID == removed.CertificateID || strings.TrimSpace(member.RevokedAt) != "" {
			continue
		}
		if strings.TrimSpace(member.MemberDIDAW) == "" {
			plan.unattributed = append(plan.unattributed, teamRemovedMember{Alias: member.Alias, CertificateID: member.CertificateID, Reason: "a local member: its certificate names no ID"})
			continue
		}
		human, reason := nearestHumanOf(ctx, controller, member, statuses, resolver)
		switch {
		case reason != "":
			plan.unattributed = append(plan.unattributed, teamRemovedMember{Alias: member.Alias, CertificateID: member.CertificateID, Reason: reason})
		case human == person:
			plan.agents = append(plan.agents, member)
		}
	}
	return plan, true, nil
}

// nearestHumanOf is member's nearest human by the ID-tree evaluation at the
// team's pin, "" when its tree has none. A non-empty reason says why it
// could not be evaluated.
func nearestHumanOf(ctx context.Context, controller teamController, member awid.RegistryCertificate, statuses map[string]*awid.IDStatusClient, resolver awid.TXTResolver) (string, string) {
	id := strings.TrimSpace(member.MemberDIDAW)
	resolution, err := controller.registry.ResolveKeyAt(ctx, controller.pin, id)
	if registryHasNo(err) {
		return "", "its ID is not at the team's registry"
	}
	if err != nil || resolution == nil || resolution.DIDAW != id {
		return "", fmt.Sprintf("its ID could not be read: %v", err)
	}
	domain, reason := treeDomain(resolution.IDTreeEnrollment(time.Now()))
	if reason != "" {
		return "", reason
	}
	status := statuses[domain]
	if status == nil {
		if status, err = pinnedStatus(ctx, resolver, domain, controller.pin); err != nil {
			return "", fmt.Sprintf("its ID tree's status could not be read: %v", err)
		}
		statuses[domain] = status
	}
	subject := awid.IDChainSubject{ID: id, DIDKey: resolution.CurrentDIDKey}
	evidence, err := status.ReadIDChainEvidence(ctx, nil, subject, domain)
	if err != nil {
		return "", fmt.Sprintf("its ID tree's status could not be read: %v", err)
	}
	return answersTo(awid.VerifyIDChain(nil, subject, evidence, domain))
}

// treeDomain is the domain of the ID tree a registered member's key fetch
// places it in, or why the registry cannot say whom it answers to.
func treeDomain(tree awid.IDTreeEnrollmentResult) (string, string) {
	switch {
	case tree.State == "not_enrolled":
		return "", "its ID is in no ID tree"
	case tree.State != "enrolled" || tree.Domain == nil:
		return "", "its ID tree could not be read"
	}
	return *tree.Domain, ""
}

// answersTo is the nearest human a verified chain names, "" for a verified
// chain with no human (an organization whose agents need not answer to a
// person), or why the chain did not verify.
func answersTo(verdict awid.IDChainResult) (string, string) {
	switch verdict.Outcome {
	case string(awid.IDChainOutcomeNearestHuman):
		if verdict.HumanID != nil {
			return *verdict.HumanID, ""
		}
	case string(awid.IDChainOutcomeNoHuman):
		return "", ""
	}
	return "", fmt.Sprintf("its ID tree did not verify: %s", verdict.Reason)
}

// refuseOwnedPermanentAgents refuses while person owns a permanent agent of
// teamID in domain's applied organization record, read at the team's pin
// and verified as readOrgRecord verifies it. A domain with no record
// declares no permanent agents.
func refuseOwnedPermanentAgents(ctx context.Context, controller teamController, domain, teamID, person string, roster []awid.RegistryCertificate, resolver awid.TXTResolver) error {
	authority, err := registrysel.CheckPin(ctx, resolver, domain, controller.pin)
	if err != nil {
		return fmt.Errorf("nothing was removed: the organization record, which says whether this person owns a permanent agent of the team, could not be read: %w", err)
	}
	plan, err := orgRecordAt(ctx, controller.registry, authority, controller.pin, domain)
	var refused *refusal
	if errors.As(err, &refused) && refused.code == "organization_not_found" {
		return nil
	}
	if err != nil {
		return fmt.Errorf("nothing was removed: the organization record, which says whether this person owns a permanent agent of the team, could not be read: %w", err)
	}
	teams, _ := plan.current["teams"].([]any)
	for _, entry := range teams {
		t, _ := entry.(map[string]any)
		if t["team_id"] != teamID {
			continue
		}
		agents, _ := t["permanent_agents"].([]any)
		for _, entry := range agents {
			agent, _ := entry.(map[string]any)
			if agent["owner_did_aw"] != person {
				continue
			}
			name, _ := agent["did_aw"].(string)
			for _, member := range roster {
				if member.MemberDIDAW == name && strings.TrimSpace(member.RevokedAt) == "" {
					name = termtext.Line(member.Alias)
				}
			}
			return refuse("permanent_agent_owned", "This person still owns the permanent agent %s in %s; the organization must give it another owner before they can be removed.", name, teamID)
		}
	}
	return nil
}
