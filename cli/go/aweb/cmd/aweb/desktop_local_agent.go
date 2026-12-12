package main

import (
	"context"
	"errors"

	"github.com/awebai/aw/aweb/awid"
)

// desktopAgentScope is supplied by an authorized organization read for the
// selected person and applied team. A locator or local declaration cannot
// produce it. There is no public consumer of this input.
type desktopAgentScope struct {
	personID, personKey, personDomain, personRegistry string
	organization, teamID, registry, memberCertificate string
}

// desktopLocalLaunch is one caller-visible launch already selected by the
// local runtime. Its public chain and exact admission are evidence to check,
// and its activity is an observation of that launch.
type desktopLocalLaunch struct {
	id          string
	binding     seatBinding
	seat        seatBindingSeat
	certificate string
	chain       map[string]any
	activity    *string
	threads     bool
}

type desktopLocalAgent struct {
	scope             desktopAgentScope
	id                string
	participant       string
	responsiblePerson string
	activity          *string
	resolvesThreads   bool
}

// readDesktopLocalAgent checks the selected launch against the caller's
// current team read and verifies its public seat chain. The person's custody
// signs the roster read. This read never opens the agent's signing home.
func readDesktopLocalAgent(ctx context.Context, person *personSelection, scope desktopAgentScope, agentID string, launch desktopLocalLaunch, resolver awid.TXTResolver) (desktopLocalAgent, error) {
	binding := launch.binding
	domain, name, err := awid.ParseTeamID(scope.teamID)
	if err != nil || domain != scope.organization || binding.Team.ID != scope.teamID ||
		binding.Team.Namespace != domain || binding.Team.Name != name ||
		!awid.SameRegistryOrigin(binding.Team.RegistryURL, scope.registry) ||
		scope.personID == "" || scope.personKey == "" || scope.personDomain == "" || scope.memberCertificate == "" ||
		scope.personRegistry == "" ||
		person == nil || person.ID != scope.personID || person.Domain != scope.personDomain ||
		agentID == "" || launch.id != agentID || launch.certificate == "" ||
		launch.seat.DIDKey == "" || launch.seat.DIDKey == binding.Issuer.ID || binding.Issuer.DIDKey == "" {
		return desktopLocalAgent{}, seatBindingMismatch("the selected person, team or local agent does not match the launch binding")
	}

	chain, err := readSeatChain(binding, launch.seat, launch.chain)
	if err != nil {
		return desktopLocalAgent{}, err
	}
	if err := chain.checkMachine(binding, launch.seat); err != nil {
		return desktopLocalAgent{}, err
	}

	selected, err := loadHumanParent(scope.personDomain, scope.personID)
	if err != nil {
		return desktopLocalAgent{}, err
	}
	if selected.record.DIDKey != scope.personKey || !awid.SameRegistryOrigin(selected.record.RegistryURL, scope.personRegistry) {
		return desktopLocalAgent{}, seatBindingMismatch("the selected person's current key or issuer registry does not match the organization scope")
	}

	// The Desktop read is defined only for the retained selected custody.
	// Even if the selection changes before opening it, do not ask a keychain.
	headless := *person
	headless.Terminal = func() error { return errors.New("the Desktop read requires the selected person's retained custody") }
	roster, err := executePersonTeamMembers(ctx, &headless, scope.teamID, scope.registry, false, resolver)
	if err != nil {
		return desktopLocalAgent{}, err
	}
	var callerMatches, seatMatches int
	for _, member := range roster.Members {
		if member.TeamID != scope.teamID || member.RevokedAt != "" {
			continue
		}
		if member.IdentityScope == awid.IdentityModeGlobal && member.CertificateID == scope.memberCertificate && member.MemberDIDAW == scope.personID && member.MemberDIDKey == scope.personKey {
			callerMatches++
		}
		if member.IdentityScope == awid.IdentityModeLocal && member.CertificateID == launch.certificate &&
			member.MemberDIDKey == launch.seat.DIDKey && member.MemberDIDAW == "" && member.MemberAddress == "" {
			seatMatches++
		}
	}
	if roster.TeamID != scope.teamID || callerMatches != 1 || seatMatches != 1 {
		return desktopLocalAgent{}, seatBindingUnavailable("the current team roster does not establish the selected person and exact seat admission")
	}

	status, err := readSeatStatus(ctx, binding.Issuer, launch.chain, launch.seat.subject(), resolver)
	if err != nil {
		return desktopLocalAgent{}, err
	}
	facts, err := chain.check(binding, launch.seat, status)
	if err != nil {
		return desktopLocalAgent{}, err
	}

	return desktopLocalAgent{
		scope: scope, id: launch.id, participant: facts.DIDKey, responsiblePerson: facts.NearestHuman,
		activity: launch.activity, resolvesThreads: launch.threads,
	}, nil
}

// canReadThread checks this exact caller and peer in their participant index.
// It returns no preview or other thread data when the conversation is absent.
func (agent desktopLocalAgent) canReadThread(ctx context.Context, caller messaging, conversationID string) (bool, error) {
	if agent.participant == "" || !agent.resolvesThreads || !conversationUUID.MatchString(conversationID) ||
		caller.person == nil || caller.standing == nil || caller.standing.signed.Certificate == nil ||
		caller.standing.signed.Certificate.CertificateID != agent.scope.memberCertificate || caller.StableID() != agent.scope.personID || caller.DID() != agent.scope.personKey ||
		caller.Service.Team != agent.scope.teamID || !awid.SameRegistryOrigin(caller.Service.Registry, agent.scope.registry) ||
		!awid.SameRegistryOrigin(caller.Service.IdentityRegistry, agent.scope.personRegistry) {
		return false, nil
	}
	row, err := findIndexedThread(ctx, caller, agent.participant, conversationID)
	if err != nil {
		return false, err
	}
	pair := nativeThreadPair(row, conversationID, agent.scope.personID)
	return pair[0] == agent.participant || pair[1] == agent.participant, nil
}
