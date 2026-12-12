package main

import (
	"context"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// desktopAgentScope is supplied by an authorized organization read for the
// selected person and applied team. A locator or local declaration cannot
// produce it. There is no public consumer of this input.
type desktopAgentScope struct {
	personID, personKey, personDomain, personRegistry          string
	organization, teamID, registry, teamKey, memberCertificate string
}

// desktopLocalLaunch is one caller-visible launch already selected by the
// local runtime. Its public chain and exact admission are evidence to check,
// and its activity is an observation of that launch.
type desktopLocalLaunch struct {
	id          string
	binding     seatBinding
	seat        seatBindingSeat
	admission   seatBindingAdmission
	certificate *awid.TeamCertificate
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
// current certificate evidence and verifies its public seat chain. The
// caller uses retained custody, and both certificate reads use the pinned
// registry's exact status operation.
func readDesktopLocalAgent(ctx context.Context, person *personSelection, scope desktopAgentScope, agentID string, launch desktopLocalLaunch, resolver awid.TXTResolver) (desktopLocalAgent, error) {
	binding := launch.binding
	domain, name, err := awid.ParseTeamID(scope.teamID)
	if err != nil || domain != scope.organization || binding.Team.ID != scope.teamID ||
		binding.Team.Namespace != domain || binding.Team.Name != name ||
		!awid.SameRegistryOrigin(binding.Team.RegistryURL, scope.registry) ||
		scope.personID == "" || scope.personKey == "" || scope.personDomain == "" || scope.memberCertificate == "" ||
		scope.personRegistry == "" || scope.teamKey == "" ||
		person == nil || person.ID != scope.personID || person.Domain != scope.personDomain ||
		agentID == "" || launch.id != agentID || launch.admission.CertificateID == "" ||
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

	retained, err := personlocal.Selected()
	if err != nil {
		return desktopLocalAgent{}, err
	}
	if retained.ID != scope.personID || retained.Domain != scope.personDomain {
		return desktopLocalAgent{}, seatBindingMismatch("the Desktop read requires the selected person's retained custody")
	}
	custody, err := founderauth.OpenSelectedPerson(ctx, scope.personID, scope.personDomain)
	if err != nil {
		return desktopLocalAgent{}, err
	}
	defer custody.Close()
	if custody.DIDKey != scope.personKey || !awid.SameRegistryOrigin(custody.Registry, scope.personRegistry) {
		return desktopLocalAgent{}, seatBindingMismatch("the selected person's current key or issuer registry does not match the organization scope")
	}
	selected, err := loadHumanParent(scope.personDomain, scope.personID)
	if err != nil {
		return desktopLocalAgent{}, err
	}
	membership, err := readPersonMembership(selected, scope.teamID)
	if err != nil {
		return desktopLocalAgent{}, err
	}
	if selected.dir != custody.RecordDir || selected.record.DIDKey != custody.DIDKey ||
		membership.cert.CertificateID != scope.memberCertificate || membership.cert.TeamDIDKey != scope.teamKey ||
		!awid.SameRegistryOrigin(membership.pin, scope.registry) {
		return desktopLocalAgent{}, seatBindingMismatch("the installed person certificate does not match the organization scope")
	}
	if launch.certificate == nil || launch.admission.TeamID != scope.teamID ||
		!awid.SameRegistryOrigin(launch.admission.RegistryURL, scope.registry) {
		return desktopLocalAgent{}, seatBindingUnavailable("the launch has no exact public certificate for the selected team")
	}
	if refusal := checkAdmittedCertificate(launch.certificate, launch.admission, launch.seat.DIDKey); refusal != nil {
		return desktopLocalAgent{}, refusal
	}

	if _, err := registrysel.CheckPin(ctx, resolver, domain, scope.registry); err != nil {
		return desktopLocalAgent{}, seatBindingUnavailable("check team %s's registry: %v", scope.teamID, err)
	}
	registry, err := registrysel.Client(resolver, scope.registry)
	if err != nil {
		return desktopLocalAgent{}, seatBindingUnavailable("read current certificates for %s: %v", scope.teamID, err)
	}
	for _, cert := range []*awid.TeamCertificate{membership.cert, launch.certificate} {
		if err := registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: scope.registry, Certificate: cert}); err != nil {
			return desktopLocalAgent{}, membershipRefusal(err)
		}
		if cert.TeamDIDKey != scope.teamKey {
			return desktopLocalAgent{}, seatBindingMismatch("the current team key changed during the Desktop read")
		}
	}

	status, err := readSeatStatus(ctx, binding.Issuer, launch.chain, launch.seat.subject(), resolver)
	if err != nil {
		return desktopLocalAgent{}, err
	}
	facts, err := chain.check(binding, launch.seat, status)
	if err != nil {
		return desktopLocalAgent{}, err
	}

	current, err := personlocal.Selected()
	if err != nil || current != retained {
		return desktopLocalAgent{}, seatBindingUnavailable("the selected person changed during the Desktop read")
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
		caller.standing.signed.Certificate.CertificateID != agent.scope.memberCertificate ||
		caller.standing.signed.Certificate.TeamDIDKey != agent.scope.teamKey || caller.StableID() != agent.scope.personID || caller.DID() != agent.scope.personKey ||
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
