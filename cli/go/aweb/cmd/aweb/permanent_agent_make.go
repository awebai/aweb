package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// permanentAgentMaker makes the permanent agent that a person starts for the
// first time, on the computer that holds their domain's key: the acts of
// `aweb id create --founder-home`, `id team add-member`, `id team fetch-cert`,
// `team connect` and `org apply`, each as that command does it. Every act
// first looks for what it left before, so the same command run again goes on.
type permanentAgentMaker struct {
	resolver awid.TXTResolver
	// person is who signs for a new agent, or nil when nobody is at a
	// terminal.
	person func() *personSelection
	out    io.Writer
}

// makeDeclaredPermanentAgent makes the agent that `aweb spawn SOUL --team TEAM
// --permanent NAME` names, when it is this person's to make here. In every
// other case it does nothing, and the start gives its own refusal.
func makeDeclaredPermanentAgent(cmd *cobra.Command, args []string) error {
	team, name, soul := frameworkFlag(args, "--team"), frameworkFlag(args, "--permanent"), args[0]
	if team == "" || name == "" || slices.Contains(args, "--preview") {
		return nil
	}
	ctx := commandContext(cmd)
	definition, problems, err := readOrgDefinition(ctx)
	if err != nil || len(problems) > 0 {
		return nil
	}
	for _, declared := range definition.Teams {
		for _, agent := range declared.PermanentAgents {
			if declared.Name != team || agent.Name != name || agent.Soul != soul || agent.Owner == nil {
				continue
			}
			selected, err := personlocal.Selected()
			if err != nil || selected.ID != *agent.Owner {
				return nil
			}
			maker := permanentAgentMaker{resolver: teamServiceResolver, out: cmd.ErrOrStderr(), person: func() *personSelection { return creatingPerson(cmd) }}
			return maker.make(ctx, definition, declared, agent)
		}
	}
	return nil
}

func (m permanentAgentMaker) make(ctx context.Context, definition *orgDefinition, team orgTeam, agent orgPermanentAgent) error {
	domain := definition.Organization
	founder, err := orgcreate.FounderHome(".", domain)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(founder); errors.Is(err, os.ErrNotExist) {
		return nil // Another computer holds the domain's key, or a service does.
	} else if err != nil {
		return err
	}
	record, err := readOrgRecord(ctx, m.resolver, domain)
	if err != nil {
		return err
	}
	root, err := awconfig.PathInUserState("permanent-agents", "homes", domain, agent.Name)
	if err != nil {
		return err
	}
	home, err := standinghome.Resolve("", &root)
	if err != nil {
		return err
	}
	address, err := namespaceAddress(ctx, record.client, record.registryURL, domain, agent.Name, nil)
	if err != nil && !registryHasNo(err) {
		return fmt.Errorf("look for %s: %w", agent.Address, err)
	}
	if address != nil {
		if kept, err := keptResidentHome(address.DIDAW); err == nil {
			home = kept
		} else if home.State == standinghome.StateFresh {
			if !recordNames(record.current, team.TeamID, address.DIDAW) {
				return refuse("permanent_agent_name_taken", "%s exists already, and it was not made on this computer. Give the new agent another name in aweb-org.yaml, or start this one on the computer that made it.", agent.Address)
			}
			return nil // The team has it, from elsewhere: the start says how to tell where it is.
		}
	}

	// 1. The agent, signed for by its creator (product spec section 13).
	if _, chained := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); address == nil || home.Root == root && errors.Is(chained, os.ErrNotExist) {
		person := m.person()
		if person == nil {
			return refuse("permanent_agent_not_made", "%s is not made yet, and only you can say yes to that. Run this at your own terminal.", agent.Address)
		}
		// Asked before anything is made, so that a no leaves nothing behind.
		yes, err := person.Confirm(fmt.Sprintf("Make %s your permanent agent? You are responsible for what it does. [y/N] ", agent.Address))
		if err != nil {
			return err
		}
		if !yes && address != nil {
			return refuse("permanent_agent_not_signed", "%s was begun by an earlier run and is not finished: it answers to nobody and was not started. Run the same command again if you want it.", agent.Address)
		}
		if !yes {
			return refuse("permanent_agent_not_made", "%s was not made. Run the same command again if you want it.", agent.Address)
		}
		agreed := *person
		agreed.Confirm = func(string) (bool, error) { return true, nil }
		_, err = createAndSign(ctx, home, agent.Name, domain, func(ctx context.Context) (idCreateOutput, error) {
			return executeIDCreate(ctx, home, idCreateRequest{Name: agent.Name, Domain: domain, FounderHome: founder, Resolver: m.resolver})
		}, &agreed, m.resolver)
		if err != nil {
			return err
		}
		if home, err = standinghome.Resolve("", &root); err != nil {
			return err
		}
	}
	if err := keepResidentPlace(home, m.resolver); err != nil {
		return err
	}

	// 2. Its membership of the team, and the team's service.
	if _, err := standinghome.LoadSignedService(home, team.TeamID); err != nil {
		if err := m.join(ctx, record, home, founder, team, agent); err != nil {
			return err
		}
		fmt.Fprintf(m.out, "%s is made. It is in team %s and answers to you.\n", agent.Address, team.Name)
	}
	if err := m.delivered(ctx, record, home, founder, team, agent); err != nil {
		return err
	}
	self, err := selectStandingIdentity(home, m.resolver)
	if err != nil {
		return err
	}
	return m.apply(ctx, definition, founder, self.record.StableID, team, agent)
}

// join admits the agent to the team with the key that founder keeps, and
// connects it to the team's service.
func (m permanentAgentMaker) join(ctx context.Context, record *orgPlan, home standinghome.Home, founder string, team orgTeam, agent orgPermanentAgent) error {
	// As id team add-member --founder-home: no agent uses a founder's key.
	if marker := agentRuntimeMarker(); marker != "" {
		return refuse("permanent_agent_not_admitted", "%s is not in team %s yet, and an agent cannot take it in (%s is set). Run this at your own terminal.", agent.Address, team.Name, marker)
	}
	domain, _, err := awid.ParseTeamID(team.TeamID)
	if err != nil {
		return err
	}
	self, err := selectStandingIdentity(home, m.resolver)
	if err != nil {
		return err
	}
	source := founderTeamController(founder, m.resolver)
	certificate, err := certificateIn(ctx, source, domain, team.Name, self.record.StableID)
	if err != nil {
		return err
	}
	if certificate == "" {
		admitted, err := addTeamMember(ctx, teamAddMemberRequest{Team: team.Name, Namespace: domain, Member: agent.Address}, m.resolver, source)
		if err != nil {
			return err
		}
		certificate = admitted.CertificateID
	}
	if _, err := executeTeamFetchCert(ctx, home, domain, team.Name, certificate, false, m.resolver); err != nil {
		return err
	}
	_, err = executeWorkspaceConnect(ctx, home, "", team.TeamID, m.resolver)
	return err
}

// delivered refuses when mail for the agent does not reach the service that it
// is connected to, which its start needs too.
func (m permanentAgentMaker) delivered(ctx context.Context, record *orgPlan, home standinghome.Home, founder string, team orgTeam, agent orgPermanentAgent) error {
	domain, _, err := awid.ParseTeamID(team.TeamID)
	if err != nil {
		return err
	}
	service, err := standinghome.LoadSignedService(home, team.TeamID)
	if err != nil {
		return err
	}
	_, origin, err := awid.CanonicalTeamServerURL(service.Base)
	if err != nil {
		return err
	}
	address, err := namespaceAddress(ctx, record.client, record.registryURL, domain, agent.Name, nil)
	if err != nil {
		return err
	}
	if address.Delivery == nil || address.Delivery.Origin != origin {
		return refuse("permanent_delivery_mismatch", "Mail for the addresses of %s is not delivered to this team's service yet. Run aweb org set-delivery-origin --domain %s --origin %s --founder-home %s, then this again.", domain, domain, origin, shellQuote(founder))
	}
	return nil
}

// certificateIn is the certificate that the team's registry holds for the
// agent, from a run that stopped before it was fetched, or "".
func certificateIn(ctx context.Context, source teamControllerSource, domain, team, did string) (string, error) {
	controller, _, closeController, err := source(ctx, domain, team)
	if err != nil {
		return "", err
	}
	defer closeController()
	certificates, err := controller.registry.ListCertificates(ctx, controller.pin, domain, team, true, controller.key)
	if err != nil {
		return "", fmt.Errorf("read the members of team %s: %w", team, err)
	}
	for _, certificate := range certificates {
		if certificate.MemberDIDAW == did {
			return certificate.CertificateID, nil
		}
	}
	return "", nil
}

// apply applies the file. When this agent is all that it adds, that was
// declared, committed and signed for; what else it changes is shown and asked.
func (m permanentAgentMaker) apply(ctx context.Context, definition *orgDefinition, founder, did string, team orgTeam, agent orgPermanentAgent) error {
	plan, err := planOrg(ctx, m.resolver, definition)
	if err != nil {
		return err
	}
	if len(plan.changes) == 0 {
		return nil
	}
	if definitionCommit(ctx, definition.source) == nil {
		return refuse("definition_not_committed", "%s is made. Commit aweb-org.yaml, which names it, then run this again.", agent.Address)
	}
	own := func(change string) bool {
		return change == fmt.Sprintf("add permanent agent %s to team %s", did, team.Name)
	}
	others := slices.DeleteFunc(slices.Clone(plan.changes), own)
	if len(others) > 0 {
		more := fmt.Sprintf("aweb-org.yaml changes more than this agent:\n  %s\n", strings.Join(others, "\n  "))
		if len(plan.uncompared) > 0 {
			more += "What it says of these is applied too, and cannot be compared here: " + strings.Join(plan.uncompared, ", ") + ".\n"
		}
		person := m.person()
		if person == nil {
			return refuse("definition_not_applied", "%sIt was not applied, so %s was not started. Run this at your own terminal, or apply the file with aweb org apply.", more, agent.Name)
		}
		yes, err := person.Confirm(more + "Apply aweb-org.yaml with these changes? [y/N] ")
		if err != nil {
			return err
		}
		if !yes {
			return refuse("definition_not_applied", "You did not apply aweb-org.yaml, so %s was not started. Run the same command again when it says what you want.", agent.Name)
		}
	}
	if err := runOrgApply(ctx, io.Discard, m.resolver, orgApply{home: founder}, false); err != nil {
		return err
	}
	holds := ""
	if len(plan.uncompared) > 0 {
		holds = ", with what it says of: " + strings.Join(plan.uncompared, ", ")
	}
	fmt.Fprintf(m.out, "Applied aweb-org.yaml%s. Starting %s.\n", holds, agent.Name)
	return nil
}

// recordNames is whether an organisation's record has the agent did in team.
func recordNames(record map[string]any, team, did string) bool {
	declared, ok := recordTeams(record)[team]
	return ok && slices.ContainsFunc(declared["permanent_agents"].([]any), func(item any) bool { return item.(map[string]any)["did_aw"] == did })
}

// frameworkFlag is the value of the framework's flag name in args, given as
// one word or two.
func frameworkFlag(args []string, name string) string {
	for i, arg := range args {
		if value, joined := strings.CutPrefix(arg, name+"="); joined {
			return value
		}
		if arg == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}
