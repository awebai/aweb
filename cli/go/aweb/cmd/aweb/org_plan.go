package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/spf13/cobra"
)

func newOrgPlanCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "plan",
		Short: "Show how aweb-org.yaml differs from what the registry holds",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
			sayOrganizationKeysTracked(cmd.ErrOrStderr())
			return runOrgPlan(cmd.Context(), cmd.OutOrStdout(), &awid.NetTXTResolver{}, asJSON)
		},
	}
}

func runOrgPlan(ctx context.Context, out io.Writer, resolver awid.TXTResolver, asJSON bool) error {
	definition, err := validOrgDefinition(ctx, out, asJSON)
	if err != nil {
		return err
	}
	plan, err := planOrg(ctx, resolver, definition)
	if err != nil {
		return err
	}
	plan.notePermanentMembership()
	if len(plan.changes) == 0 {
		return plan.write(out, asJSON, "unchanged", nothingToApply)
	}
	them := "them"
	if len(plan.changes) == 1 {
		them = "it"
	}
	next := "Apply " + them + " with aweb org apply."
	if definitionCommit(ctx, definition.source) == nil {
		next = "Commit aweb-org.yaml, then apply it with aweb org apply."
	}
	return plan.write(out, asJSON, "changes", fmt.Sprintf("%s, not applied yet. %s", howMany(len(plan.changes), "change"), next))
}

const nothingToApply = "aweb-org.yaml changes nothing in the registry. There is nothing to apply."

// permanentMembershipNotCompared is said wherever permanent agents are
// declared: the record is configuration, and admission is a registry fact that
// the reader relying on it checks (docs/awid-sot.md, "The record establishes
// signed configuration only").
const permanentMembershipNotCompared = "team membership of permanent agents and their owners (checked when the agent starts)"

func (p *orgPlan) notePermanentMembership() {
	if len(p.permanent) > 0 && !slices.Contains(p.uncompared, permanentMembershipNotCompared) {
		p.uncompared = append(p.uncompared, permanentMembershipNotCompared)
	}
}

// write prints the plan's changes, one line each, then conclusion, then what
// was not compared.
func (p *orgPlan) write(out io.Writer, asJSON bool, status, conclusion string) error {
	type ownerOutput struct {
		TeamID  string  `json:"team_id"`
		Address string  `json:"agent_address"`
		DID     string  `json:"did_aw"`
		Name    *string `json:"name"`
	}
	var owners []ownerOutput
	for _, check := range p.permanent {
		if id := check.identity.owner.ID; id != "" {
			owners = append(owners, ownerOutput{TeamID: check.teamID, Address: check.declaration.Address, DID: id})
		}
	}
	if asJSON {
		answer := map[string]any{"status": status, "organization": p.record["domain"], "registry_url": p.registryURL, "changes": p.changes, "not_compared": p.uncompared}
		if len(owners) > 0 {
			answer["permanent_agent_owners"] = owners
		}
		return json.NewEncoder(out).Encode(answer)
	}
	lines := []string{conclusion}
	if !p.announced {
		lines = append(slices.Clone(p.changes), conclusion)
	}
	self, _ := personlocal.Selected()
	for _, owner := range owners {
		if owner.DID == self.ID {
			continue // Their own ID tells them nothing.
		}
		lines = append(lines, fmt.Sprintf("Verified owner of %s in %s is %s (name unavailable).", owner.Address, owner.TeamID, owner.DID))
	}
	if len(p.uncompared) > 0 && !p.announced {
		lines = append(lines, p.notCompared())
	}
	_, err := fmt.Fprintln(out, strings.Join(lines, "\n"))
	return err
}

func (p *orgPlan) notCompared() string {
	return "Not compared: " + strings.Join(p.uncompared, ", ") + ". The registry's record does not hold them."
}

// announce prints what the plan changes, and what was not compared, before it
// is applied; write then says only how that ended.
func (p *orgPlan) announce(out io.Writer) error {
	p.notePermanentMembership()
	lines := slices.Clone(p.changes)
	if len(p.uncompared) > 0 {
		lines = append(lines, p.notCompared())
	}
	p.announced = true
	if len(lines) == 0 {
		return nil
	}
	_, err := fmt.Fprintln(out, strings.Join(lines, "\n"))
	return err
}

// uncompared is what d declares that an organisation's record does not hold.
// The warm coordinators are named: they are this machine's own, and org apply
// sends them nowhere.
func (d *orgDefinition) uncompared() []string {
	souls, automations, repositories := false, false, len(d.Repositories) > 0
	for _, team := range d.Teams {
		souls = souls || len(team.Souls) > 0
		automations = automations || len(team.Automations) > 0
		repositories = repositories || len(team.Repositories) > 0
	}
	found := []string{}
	for _, kind := range []struct {
		name     string
		declared bool
	}{
		{"souls", souls}, {"automations", automations}, {"default capabilities", len(d.DefaultCapabilities) > 0},
		{"repositories", repositories}, {"packages", len(d.Packages) > 0}, {"session reader", len(d.SessionReader) > 0},
		{"Task reader", len(d.TaskReader) > 0}, {"rule that threads close by themselves", d.ThreadsCloseByThemselves},
	} {
		if kind.declared {
			found = append(found, kind.name)
		}
	}
	for _, team := range d.Teams {
		if n := len(team.WarmCoordinators); n > 0 {
			found = append(found, fmt.Sprintf("the warm %s of team %s (%s)", plural(n, "coordinator", "coordinators"), team.Name, strings.Join(team.WarmCoordinators, ", ")))
		}
	}
	return found
}

// validOrgDefinition is the working directory's definition. It prints the
// problems of one that is not valid.
func validOrgDefinition(ctx context.Context, out io.Writer, asJSON bool) (*orgDefinition, error) {
	definition, problems, err := readOrgDefinition(ctx)
	if err != nil || definition != nil {
		return definition, err
	}
	if err := writeOrgProblems(out, problems, asJSON); err != nil {
		return nil, err
	}
	return nil, orgDefinitionNotValid()
}

// orgDefinitionNotValid ends a command that printed the file's problems.
func orgDefinitionNotValid() error {
	return &retainedResult{exit: 2, message: orgDefinitionFile + " is not valid"}
}

// orgPlan is a definition beside the organisation's signed record.
type orgPlan struct {
	registryURL string
	client      *awid.RegistryClient
	// hosted is whether the domain is under another's DNS record, which is
	// how a hosted service's organisations are.
	hosted bool
	// current is the record the registry holds.
	current map[string]any
	// record is the record that holds the definition, with no commit.
	record map[string]any
	// uncompared is what the definition declares that no record holds.
	uncompared []string
	permanent  []orgPermanentCheck
	// changes are what applying the record would change, one line each, and
	// removes those of them that remove a team or what a team holds.
	changes, removes []string
	// unread is whether the applied file cannot be read here, so that what this
	// one changes of it cannot be told.
	unread bool
	// announced is whether the changes are printed already.
	announced bool
}

// readOrgRecord is the record domain's registry holds, verified under the
// domain's own controller, in a plan that names no definition yet.
func readOrgRecord(ctx context.Context, resolver awid.TXTResolver, domain string) (*orgPlan, error) {
	authority, err := awid.DiscoverAuthoritativeRegistry(ctx, resolver, domain)
	if err != nil {
		return nil, fmt.Errorf("find the registry of %s: %w", domain, err)
	}
	if authority.ControllerDID == "" {
		return nil, refuse("organization_not_found", "DNS names no organization at %s. Create it with aweb org create.", domain)
	}
	registryURL := authority.RegistryURL
	if registrysel.Frozen(registryURL) {
		return nil, refuse("registry_frozen", "DNS names the frozen registry for %s, which holds no organization record.", domain)
	}
	client := awid.NewAWIDRegistryClient(nil, resolver)
	if err := client.TrustRegistryOrigin(registryURL); err != nil {
		return nil, err
	}
	return orgRecordAt(ctx, client, authority, registryURL, domain)
}

// orgRecordAt is the organization record of domain at registryURL, verified
// against authority, the domain's _awid record.
func orgRecordAt(ctx context.Context, client *awid.RegistryClient, authority awid.DomainAuthority, registryURL, domain string) (*orgPlan, error) {
	namespace, _, err := client.GetNamespaceAt(ctx, registryURL, domain)
	if registryHasNo(err) || (err == nil && len(namespace.OrganisationRecord) == 0) {
		return nil, refuse("organization_not_found", "The registry holds no organization at %s. Create it with aweb org create.", domain)
	}
	if err != nil {
		return nil, err
	}
	signed, err := awid.DecodeOrganisationRecord(namespace.OrganisationRecord)
	if err != nil {
		return nil, err
	}
	controller, err := awid.IDNamespaceControllerOf(domain, authority, namespace)
	if err != nil && authority.Inherited {
		return nil, refuse("namespace_not_delegated", "The domain %s is under has not authorized its controller, so its record cannot be verified.", domain)
	}
	if err != nil {
		return nil, err
	}
	if namespace.ControllerDID != controller {
		return nil, refuse("namespace_controller_conflict", "DNS and the registry name different controllers of %s.", domain)
	}
	if err := awid.VerifyOrganisationRecord(signed, domain, registryURL, controller); err != nil {
		return nil, fmt.Errorf("verify the organization's record: %w", err)
	}
	return &orgPlan{registryURL: registryURL, client: client, hosted: authority.Inherited, current: signed["record"].(map[string]any)}, nil
}

// planOrg compares definition with the record its domain's registry holds.
func planOrg(ctx context.Context, resolver awid.TXTResolver, definition *orgDefinition) (*orgPlan, error) {
	domain := definition.Organization
	plan, err := readOrgRecord(ctx, resolver, domain)
	if err != nil {
		return nil, err
	}
	current, client, registryURL := plan.current, plan.client, plan.registryURL
	teams := make([]any, 0, len(definition.Teams))
	hasAdmin := false
	for _, team := range definition.Teams {
		hasAdmin = hasAdmin || team.TeamID == current["admin_team_id"]
		if _, err := client.GetTeamKeyAct(ctx, registryURL, domain, team.Name); registryHasNo(err) && plan.hosted {
			return nil, refuse("team_not_found", "The registry has no team %[1]s. Create it with aweb id team create --name %[1]s, or take it out of aweb-org.yaml.", team.Name)
		} else if registryHasNo(err) {
			home, err := orgcreate.FounderHome(".", domain)
			if err != nil {
				return nil, err
			}
			return nil, refuse("team_not_found", "The registry has no team %[1]s. Create it with aweb id team create --name %[1]s --namespace %[2]s --founder-home '%[3]s', or take it out of aweb-org.yaml.", team.Name, domain, home)
		} else if err != nil {
			return nil, err
		}
		machines, operations := make([]any, len(team.Machines)), make([]any, len(team.Operations))
		for i, machine := range team.Machines {
			machines[i] = machine.ID
		}
		for i, operation := range team.Operations {
			operations[i] = operation
		}
		permanent := make([]any, 0, len(team.PermanentAgents))
		for _, agent := range team.PermanentAgents {
			resolved, err := plan.resolvePermanentAgent(ctx, resolver, domain, team.TeamID, agent)
			if err != nil {
				return nil, err
			}
			row := map[string]any{"did_aw": resolved.agent.ID}
			if resolved.owner.ID != "" {
				row["owner_did_aw"] = resolved.owner.ID
			}
			permanent = append(permanent, row)
			plan.permanent = append(plan.permanent, orgPermanentCheck{teamID: team.TeamID, declaration: agent, identity: resolved})
		}
		teams = append(teams, map[string]any{"team_id": team.TeamID, "machine_ids": machines, "permanent_agents": permanent, "operations": operations})
	}
	if !hasAdmin {
		return nil, refuse("admin_team_missing", "aweb-org.yaml must name the organization's admin team, %s.", current["admin_team_id"])
	}
	record := map[string]any{
		"v": 1, "domain": domain, "issuer": registryURL, "definition_commit": nil, "teams": teams,
		"every_agent_answers_to_a_person": definition.EveryAgentAnswersToAPerson, "admin_team_id": current["admin_team_id"],
	}
	if err := awid.CheckOrganisationRecord(record, domain, registryURL); err != nil {
		return nil, fmt.Errorf("aweb-org.yaml cannot be applied: %w", err)
	}
	plan.record = record
	plan.changes, plan.removes = orgChanges(current, record)
	plan.compareFiles(ctx, definition)
	for _, lines := range [][]string{plan.changes, plan.removes} {
		for i, line := range lines {
			lines[i] = oneLine(line)
		}
	}
	return plan, nil
}

// definitionAt is the aweb-org.yaml of the working directory as commit has it.
func definitionAt(ctx context.Context, commit string) (*orgDefinition, error) {
	source, err := exec.CommandContext(ctx, "git", "--no-replace-objects", "cat-file", "blob", commit+":./"+orgDefinitionFile).Output()
	if err != nil {
		return nil, err
	}
	framework, err := foregroundFramework()
	if err != nil {
		return nil, err
	}
	return standingOrgDefinition(ctx, framework, source)
}

func registryHasNo(err error) bool {
	var answer *awid.RegistryError
	return errors.As(err, &answer) && answer.StatusCode == http.StatusNotFound
}

// orgChanges is what replacing the record current with next would change:
// what next adds, in its order, then what it removes. removes are those of
// the changes that remove a team, or a machine, operation or permanent agent
// of one.
func orgChanges(current, next map[string]any) (changes, removes []string) {
	changes = []string{}
	remove := func(format string, args ...any) {
		change := fmt.Sprintf(format, args...)
		changes, removes = append(changes, change), append(removes, change)
	}
	none := map[string]any{"machine_ids": []any{}, "operations": []any{}, "permanent_agents": []any{}}
	compare := func(name string, old, team map[string]any) {
		for _, field := range []struct{ key, add, remove string }{
			{"machine_ids", "add machine %v to team %s", "remove machine %v from team %s"},
			{"operations", "give operation %v to team %s", "take operation %v from team %s"},
		} {
			was, is := old[field.key].([]any), team[field.key].([]any)
			for _, value := range is {
				if !slices.Contains(was, value) {
					changes = append(changes, fmt.Sprintf(field.add, value, name))
				}
			}
			for _, value := range was {
				if !slices.Contains(is, value) {
					remove(field.remove, value, name)
				}
			}
		}
		oldAgents, agents := old["permanent_agents"].([]any), team["permanent_agents"].([]any)
		for _, item := range agents {
			agent := item.(map[string]any)
			id := agent["did_aw"]
			index := slices.IndexFunc(oldAgents, func(item any) bool { return item.(map[string]any)["did_aw"] == id })
			if index < 0 {
				changes = append(changes, fmt.Sprintf("add permanent agent %v to team %s", id, name))
				continue
			}
			was := oldAgents[index].(map[string]any)["owner_did_aw"]
			owner := agent["owner_did_aw"]
			if was != owner {
				if owner == nil {
					changes = append(changes, fmt.Sprintf("clear the configured owner of permanent agent %v in team %s", id, name))
				} else {
					changes = append(changes, fmt.Sprintf("set owner %v of permanent agent %v in team %s", owner, id, name))
				}
			}
		}
		for _, item := range oldAgents {
			id := item.(map[string]any)["did_aw"]
			if !slices.ContainsFunc(agents, func(item any) bool { return item.(map[string]any)["did_aw"] == id }) {
				remove("remove permanent agent %v from team %s", id, name)
			}
		}
	}
	const rule = "every_agent_answers_to_a_person"
	if next[rule] != current[rule] {
		verb := "let"
		what := "agents have no person they answer to"
		if next[rule] == true {
			verb, what = "require", "every agent to answer to a person"
		}
		changes = append(changes, verb+" "+what)
	}
	before, after := recordTeams(current), recordTeams(next)
	for _, item := range next["teams"].([]any) {
		team := item.(map[string]any)
		id := team["team_id"].(string)
		name := orgTeamName(id)
		old, kept := before[id]
		if !kept {
			changes = append(changes, "add team "+name)
			old = none
		}
		compare(name, old, team)
	}
	for _, item := range current["teams"].([]any) {
		team := item.(map[string]any)
		id := team["team_id"].(string)
		if _, kept := after[id]; !kept {
			compare(orgTeamName(id), team, none)
			remove("remove team %s", orgTeamName(id))
		}
	}
	return changes, removes
}

func recordTeams(record map[string]any) map[string]map[string]any {
	teams := map[string]map[string]any{}
	for _, item := range record["teams"].([]any) {
		team := item.(map[string]any)
		teams[team["team_id"].(string)] = team
	}
	return teams
}

// orgTeamName is the name of a team a verified record or a definition lists.
func orgTeamName(teamID string) string {
	_, name, err := awid.ParseTeamID(teamID)
	if err != nil {
		return teamID
	}
	return name
}
