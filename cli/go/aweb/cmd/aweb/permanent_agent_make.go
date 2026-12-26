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
			return nil // It was made elsewhere: the start says how to tell where it is.
		}
	}

	// 1. The agent, signed for by its creator (product spec section 13).
	if _, chained := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); address == nil || home.Root == root && errors.Is(chained, os.ErrNotExist) {
		person := m.person()
		if person == nil {
			return refuse("permanent_agent_not_made", "%s does not exist yet, and you sign for it when it is made. Run this at your own terminal.", agent.Address)
		}
		created, err := createAndSign(ctx, home, agent.Name, domain, func(ctx context.Context) (idCreateOutput, error) {
			return executeIDCreate(ctx, home, idCreateRequest{Name: agent.Name, Domain: domain, FounderHome: founder, Resolver: m.resolver})
		}, person, m.resolver)
		if err != nil {
			return err
		}
		if created.Unsigned != "" {
			return refuse("permanent_agent_not_signed", "You did not sign for %s, so it was not started. Run the same command again to sign for it.", agent.Address)
		}
		fmt.Fprintf(m.out, "Made %s. It answers to you.\n", agent.Address)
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
		fmt.Fprintf(m.out, "%s is in team %s.\n", agent.Address, team.Name)
	}
	return m.apply(ctx, definition, founder, team, agent)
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
	connected, err := executeWorkspaceConnect(ctx, home, "", team.TeamID, m.resolver)
	if err != nil {
		return err
	}
	// Mail for it has to reach the service that it is connected to.
	_, origin, err := awid.CanonicalTeamServerURL(connected.AwebURL)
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

// apply applies the file when this agent is all that it adds. What else a
// person has changed there is theirs to look at first.
func (m permanentAgentMaker) apply(ctx context.Context, definition *orgDefinition, founder string, team orgTeam, agent orgPermanentAgent) error {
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
		return strings.HasPrefix(change, "add permanent agent ") && strings.HasSuffix(change, " to team "+team.Name)
	}
	if len(plan.changes) != 1 || !own(plan.changes[0]) {
		return refuse("definition_not_applied", "%s is made. aweb-org.yaml changes more than this agent:\n  %s\nApply it with aweb org apply, then run this again.", agent.Address, strings.Join(plan.changes, "\n  "))
	}
	return runOrgApply(ctx, m.out, m.resolver, orgApply{home: founder}, false)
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
