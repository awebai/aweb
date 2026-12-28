package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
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
	// agreed is the file that the person has said yes to, with all that it
	// does (permanent_agent_declare.go); nil when they are still to be asked.
	// effects is what else, beside the agent, they saw that applying it does.
	agreed  []byte
	effects []string
	// command is what the person runs, for an agent's session that ran it.
	command []string
	// computer refuses a computer on which the agent could not start then; nil
	// where a test has none.
	computer func(context.Context) error
}

// makeDeclaredPermanentAgent makes the agent that `aweb spawn SOUL --team TEAM
// --permanent NAME` names, when it is this person's to make here. In every
// other case it does nothing, and the start gives its own refusal.
//
// A team's full name, which aweb itself prints, is shortened in args, as the
// file and the framework name the organization's own teams.
func makeDeclaredPermanentAgent(cmd *cobra.Command, args []string) (made error) {
	team, name, soul := frameworkFlag(args, "--team"), frameworkFlag(args, "--permanent"), args[0]
	if team == "" || name == "" || slices.Contains(args, "--preview") {
		return nil
	}
	ctx := commandContext(cmd)
	// A command that the framework would refuse, or answer with its help, makes nothing.
	if accepted, err := frameworkAccepts(ctx, args); err != nil || !accepted {
		return err
	}
	// From a folder below the organisation's, as the framework finds the file.
	here, err := os.Getwd()
	if err != nil {
		return err
	}
	above := here
	for {
		if _, err := os.Lstat(filepath.Join(above, orgDefinitionFile)); err == nil {
			break
		}
		if filepath.Dir(above) == above {
			return nil // The framework says that this is no organisation's folder.
		}
		above = filepath.Dir(above)
	}
	if above != here {
		if err := os.Chdir(above); err != nil {
			return err
		}
		defer func() { made = errors.Join(made, os.Chdir(here)) }()
	}
	// A mistake in the file is said with its line.
	definition, err := validOrgDefinition(ctx, cmd.ErrOrStderr(), false)
	if err != nil {
		return err
	}
	if short, full := strings.CutSuffix(team, ":"+definition.Organization); full {
		for i, arg := range args {
			if arg == team && i > 0 && args[i-1] == "--team" || arg == "--team="+team {
				args[i] = strings.TrimSuffix(arg, team) + short
			}
		}
		team = short
	}
	selected, err := personlocal.Selected()
	if err != nil || selected.ID == "" {
		return nil
	}
	maker := permanentAgentMaker{resolver: teamServiceResolver, out: cmd.ErrOrStderr(), person: func() *personSelection { return creatingPerson(cmd) }, command: append([]string{"aweb", "spawn"}, args...),
		computer: func(ctx context.Context) error { return computerForPermanentAgents(ctx, teamServiceResolver, args) }}
	return maker.start(ctx, definition, team, orgPermanentAgent{Name: name, Address: definition.Organization + "/" + name, Soul: soul, Owner: &selected.ID})
}

// start makes wanted, an agent that the person in use here answers for, from
// its entry in the file, and first adds the entry when there is none.
func (m permanentAgentMaker) start(ctx context.Context, definition *orgDefinition, team string, wanted orgPermanentAgent) error {
	i := slices.IndexFunc(definition.Teams, func(declared orgTeam) bool { return declared.Name == team })
	if i < 0 {
		return nil
	}
	declared := definition.Teams[i]
	at := slices.IndexFunc(declared.PermanentAgents, func(agent orgPermanentAgent) bool { return agent.Name == wanted.Name })
	if at < 0 && team == "admin" {
		return nil // No agent starts there, and the framework says so.
	}
	if at < 0 {
		return m.declare(ctx, definition, definition.source, declared, wanted)
	}
	agent := declared.PermanentAgents[at]
	if agent.Soul != wanted.Soul || agent.Owner == nil {
		return nil // The framework says what the file has.
	}
	if *agent.Owner != *wanted.Owner {
		return refuse("permanent_agent_other_owner", "In aweb-org.yaml %s answers to %s, and you are %s. Only its owner can start it.", termtext.Line(agent.Name), termtext.Line(*agent.Owner), *wanted.Owner)
	}
	if m.agreed == nil && definitionCommit(ctx, definition.source) == nil {
		before, err := beforeEntry(ctx, definition, team, agent)
		if err != nil {
			return err
		}
		if before != nil {
			return m.declare(ctx, before, definition.source, declared, agent)
		}
	}
	return m.make(ctx, definition, declared, agent)
}

func (m permanentAgentMaker) make(ctx context.Context, definition *orgDefinition, team orgTeam, agent orgPermanentAgent) error {
	domain := definition.Organization
	founder, err := orgcreate.FounderHome(".", domain)
	if err != nil {
		return err
	}
	_, kept := os.Lstat(founder)
	if kept != nil && !errors.Is(kept, os.ErrNotExist) {
		return kept
	}
	record, err := readOrgRecord(ctx, m.resolver, domain)
	if err != nil {
		return err
	}
	if kept != nil {
		if record.hosted {
			_, err = m.makeHeld(ctx, definition, record, team, agent)
		}
		return err // Another computer holds the domain's key.
	}
	root, home, address, err := m.place(ctx, record, team, agent)
	if err != nil {
		return err
	}
	if address != nil && home.State == standinghome.StateFresh {
		return nil // The team has it, from elsewhere: the start says how to tell where it is.
	}

	// 1. The agent, signed for by its creator (product spec section 13).
	if _, chained := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); address == nil || home.Root == root && errors.Is(chained, os.ErrNotExist) {
		person := m.person()
		if marker := agentRuntimeMarker(); marker != "" {
			return m.personRuns(marker)
		}
		if person == nil {
			return refuse("permanent_agent_not_made", "%s is not made yet, and only you can say yes to that. Run this at your own terminal.", termtext.Line(agent.Address))
		}
		if m.agreed == nil {
			if err := m.checkComputer(ctx, address == nil); err != nil {
				return err
			}
		}
		// Asked before anything is made, so that a no leaves nothing behind.
		yes, err := m.agreed != nil, error(nil)
		question := asWhom(person.ID) + makePermanentQuestion(agent)
		if address != nil {
			question = takeResponsibility(termtext.Line(agent.Address), person.ID)
		}
		if !yes {
			if yes, err = person.Confirm(question); err != nil {
				return err
			}
		}
		if !yes && address != nil {
			return refuse("permanent_agent_not_signed", "Cancelled. An earlier run created %s, and that stays: nobody is responsible for it yet, and it hasn't started. Run the same command again to go on with it.", termtext.Line(agent.Address))
		}
		if !yes {
			return refuse("permanent_agent_not_made", "Cancelled. %s wasn't created.", termtext.Line(agent.Address))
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
	if _, err := keepResidentPlace(home, m.resolver); err != nil {
		return err
	}

	// 2. Its membership of the team, and the team's service.
	if _, err := standinghome.LoadSignedService(home, team.TeamID); err != nil {
		if err := m.join(ctx, record, home, founder, team, agent); err != nil {
			return stoppedAfter(fmt.Sprintf("%s is created, but hasn't joined %s", termtext.Line(agent.Name), termtext.Line(team.Name)), err)
		}
		fmt.Fprint(m.out, permanentAgentCreated(team, agent))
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

// makePermanentQuestion asks the person whether agent is made, as theirs.
func makePermanentQuestion(agent orgPermanentAgent) string {
	return fmt.Sprintf("Make %s your permanent agent? You are responsible for what it does. [y/N] ", termtext.Line(agent.Address))
}

// permanentAgentCreated says that agent is made and in team.
func permanentAgentCreated(team orgTeam, agent orgPermanentAgent) string {
	return fmt.Sprintf("You created %s in team %s.\n", termtext.Line(agent.Address), termtext.Line(team.Name))
}

// checkComputer refuses a computer on which the agent could not start, before
// the person is asked; untouched is whether nothing of it exists yet.
func (m permanentAgentMaker) checkComputer(ctx context.Context, untouched bool) error {
	if m.computer == nil {
		return nil
	}
	err := m.computer(ctx)
	var refused *refusal
	if untouched && errors.As(err, &refused) {
		return refuse(refused.code, "%s Nothing was created.", refused.message)
	}
	return err
}

// place is where the agent's own identity is, or goes, on this computer, and
// its address when it has one. A fresh home beside an address is an agent of
// the team that was made elsewhere; one that is not the team's is refused.
func (m permanentAgentMaker) place(ctx context.Context, record *orgPlan, team orgTeam, agent orgPermanentAgent) (root string, home standinghome.Home, address *awid.RegistryAddress, err error) {
	domain, _, err := awid.ParseTeamID(team.TeamID)
	if err != nil {
		return "", home, nil, err
	}
	if root, err = awconfig.PathInUserState("permanent-agents", "homes", domain, agent.Name); err != nil {
		return "", home, nil, err
	}
	if home, err = standinghome.Resolve("", &root); err != nil {
		return "", home, nil, err
	}
	address, err = namespaceAddress(ctx, record.client, record.registryURL, domain, agent.Name, nil)
	if err != nil && !registryHasNo(err) {
		return "", home, nil, fmt.Errorf("look for %s: %w", termtext.Line(agent.Address), err)
	}
	if address != nil {
		if kept, err := keptResidentHome(address.DIDAW); err == nil {
			home = kept
		} else if home.State == standinghome.StateFresh && !recordNames(record.current, team.TeamID, address.DIDAW) {
			return "", home, nil, refuse("permanent_agent_name_taken", "%s exists already, and it isn't among the agents that this computer keeps. If you made it here in a folder of its own, name that folder: aweb --identity-home FOLDER spawn %s --team %s --permanent %s. If another computer made it, start it there. Otherwise give the new agent another name.", termtext.Line(agent.Address), termtext.Line(agent.Soul), termtext.Line(team.Name), termtext.Line(agent.Name))
		}
	}
	return root, home, address, nil
}

// join admits the agent to the team with the key that founder keeps, and
// connects it to the team's service.
func (m permanentAgentMaker) join(ctx context.Context, record *orgPlan, home standinghome.Home, founder string, team orgTeam, agent orgPermanentAgent) error {
	// As id team add-member --founder-home: no agent uses a founder's key.
	if marker := agentRuntimeMarker(); marker != "" {
		return refuse("permanent_agent_not_admitted", "An agent cannot take it in (%s is set). Run this at your own terminal.", marker)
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
		return refuse("permanent_delivery_mismatch", "%s joined %s but hasn't started. Mail for the addresses of %s is not delivered to this team's service yet. Run aweb org set-delivery-origin --domain %s --origin %s --founder-home %s, then this again.", termtext.Line(agent.Name), termtext.Line(team.Name), domain, domain, origin, shellQuote(founder))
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
		return "", fmt.Errorf("read the members of team %s: %w", termtext.Line(team), err)
	}
	for _, certificate := range certificates {
		if certificate.MemberDIDAW == did {
			return certificate.CertificateID, nil
		}
	}
	return "", nil
}

// apply applies the file where the agent is not in the applied one yet. When it
// is all that the file changes, the person has said yes to that; everything
// else is shown, and asked, before it holds.
func (m permanentAgentMaker) apply(ctx context.Context, definition *orgDefinition, founder, did string, team orgTeam, agent orgPermanentAgent) error {
	plan, err := planOrg(ctx, m.resolver, definition)
	if err != nil {
		return err
	}
	own := fmt.Sprintf("add permanent agent %s to team %s", did, team.Name)
	if commit, _ := plan.current["definition_commit"].(string); commit != "" && !slices.Contains(plan.changes, own) {
		return nil
	}
	commit := definitionCommit(ctx, definition.source)
	if commit == nil {
		return refuse("definition_not_committed", "%s joined %s but hasn't started. Commit aweb-org.yaml, which names it, then run this again.", termtext.Line(agent.Name), termtext.Line(team.Name))
	}
	others := beyondAgent(slices.DeleteFunc(slices.Clone(plan.changes), func(change string) bool { return change == own }), team, agent)
	if len(others)+len(plan.uncompared) > 0 && !(len(plan.uncompared) == 0 && bytes.Equal(definition.source, m.agreed) && slices.Equal(others, m.effects)) {
		more := "aweb-org.yaml changes more than this agent:\n" + shownChanges(others, *agent.Owner)
		if len(plan.uncompared) > 0 {
			more += "The applied file can't be read here, so these can't be compared, and are applied as they are: " + strings.Join(plan.uncompared, ", ") + ".\n"
		}
		person := m.person()
		if person == nil {
			return refuse("definition_not_applied", "%s joined %s but hasn't started. %sRun this at your own terminal to apply it, or run aweb org apply.", termtext.Line(agent.Name), termtext.Line(team.Name), more)
		}
		yes, err := person.Confirm(more + "Apply aweb-org.yaml with these changes? [y/N] ")
		if err != nil {
			return err
		}
		if !yes {
			return refuse("definition_not_applied", "Cancelled. aweb-org.yaml wasn't applied. %s joined %s but hasn't started. Run the same command again when the file says what you want.", termtext.Line(agent.Name), termtext.Line(team.Name))
		}
	}
	// The plan that was shown is what is signed; all of it, so nothing asks again.
	shown := orgApply{home: founder, shown: true}
	if err := applyOrgPlan(ctx, io.Discard, m.resolver, definition, plan, commit, shown, false); err != nil {
		return stoppedAfter(fmt.Sprintf("%s joined %s but hasn't started, and aweb-org.yaml wasn't applied; once it is, run this again", termtext.Line(agent.Name), termtext.Line(team.Name)), err)
	}
	m.sayApplied(ctx, commit, agent)
	return nil
}

// sayApplied says that the file which names agent is in effect, what the
// organization's other computers need, and that the agent starts now.
func (m permanentAgentMaker) sayApplied(ctx context.Context, commit any, agent orgPermanentAgent) {
	fmt.Fprintln(m.out, "Applied aweb-org.yaml.")
	if note := pushNote(ctx, commit, termtext.Line(agent.Name)); note != "" {
		fmt.Fprintln(m.out, note)
	} else if !hasRemote(ctx) {
		fmt.Fprintf(m.out, "Does your organization have another computer? It knows %s once this commit reaches it, through a Git repository that both can read.\n", termtext.Line(agent.Name))
	}
	fmt.Fprintf(m.out, "Starting %s.\n", termtext.Line(agent.Name))
}

// personRuns refuses an agent's session what its person decides, with the
// command for them.
func (m permanentAgentMaker) personRuns(marker string) error {
	return refuse("person_required", "Nothing was changed: an agent cannot make a permanent agent as its person (%s is set). Your person runs this here, in a terminal of their own:\n  %s", marker, shellCommand(m.command...))
}

// beyondAgent is changes without the one that agent's own entry implies: that
// its team offers its soul.
func beyondAgent(changes []string, team orgTeam, agent orgPermanentAgent) []string {
	return slices.DeleteFunc(slices.Clone(changes), func(change string) bool { return change == offersSoul(team.Name, agent.Soul) })
}

// shownChanges is a plan's changes as the person did reads them before their
// yes, one line each.
func shownChanges(changes []string, did string) string {
	lines := ""
	for _, change := range changes {
		lines += "  " + strings.ReplaceAll(strings.TrimSuffix(change, holdsOnceApplied), did, "you") + "\n"
	}
	return lines
}

// stoppedAfter is err with what was done before it, and the next act where err
// names none itself.
func stoppedAfter(done string, err error) error {
	var refused *refusal
	if errors.As(err, &refused) {
		return refuse(refused.code, "%s. %s", done, refused.message)
	}
	return fmt.Errorf("%s: %w. It isn't running yet. Run the same command again to go on", done, err)
}

// recordNames is whether an organisation's record has the agent did in team.
func recordNames(record map[string]any, team, did string) bool {
	declared, ok := recordTeams(record)[team]
	return ok && slices.ContainsFunc(declared["permanent_agents"].([]any), func(item any) bool { return item.(map[string]any)["did_aw"] == did })
}

// frameworkAccepts is whether the framework accepts the words args of a spawn
// of a permanent agent; otherwise it answers them itself, and starts nothing.
func frameworkAccepts(ctx context.Context, args []string) (bool, error) {
	framework, err := foregroundFramework()
	if err != nil {
		return false, refuse(codeFrameworkRefused, "%v", err)
	}
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return false, refuse(codeFrameworkRefused, "%v", err)
	}
	said, err := exec.CommandContext(ctx, interpreter.Path, append([]string{proof.Launcher, "permanent-spawn-words"}, args...)...).Output()
	if err != nil {
		return false, refuse(codeFrameworkRefused, "the framework could not read the command: %v", err)
	}
	var answer struct {
		Accepted *bool `json:"accepted"`
	}
	if err := json.Unmarshal(said, &answer); err != nil || answer.Accepted == nil {
		return false, refuse(codeFrameworkRefused, "the framework's answer about the command is malformed")
	}
	return *answer.Accepted, nil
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
