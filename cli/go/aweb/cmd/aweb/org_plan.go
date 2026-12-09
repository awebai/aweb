package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/awebai/aw/aweb/awid"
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
	if asJSON {
		status := "unchanged"
		if len(plan.changes) > 0 {
			status = "changes"
		}
		return json.NewEncoder(out).Encode(map[string]any{"status": status, "organization": definition.Organization, "registry_url": plan.registryURL, "changes": plan.changes})
	}
	if len(plan.changes) == 0 {
		_, err := fmt.Fprintln(out, "The registry holds what aweb-org.yaml says. There is nothing to apply.")
		return err
	}
	for _, change := range plan.changes {
		if _, err := fmt.Fprintln(out, change); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(out, "%s, not applied yet. Apply them with aweb org apply.\n", counted(len(plan.changes), "change"))
	return err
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
	return nil, &retainedResult{exit: 2, message: orgDefinitionFile + " is not valid"}
}

// orgPlan is a definition beside the organisation's signed record.
type orgPlan struct {
	registryURL string
	controller  string
	client      *awid.RegistryClient
	// record is the record that holds the definition, with no commit.
	record map[string]any
	// changes are what applying the record would change, one line each.
	changes []string
}

// planOrg compares definition with the record its domain's registry holds,
// verified under the domain's own controller.
func planOrg(ctx context.Context, resolver awid.TXTResolver, definition *orgDefinition) (*orgPlan, error) {
	domain := definition.Organization
	authority, err := awid.DiscoverAuthoritativeRegistry(ctx, resolver, domain)
	if err != nil {
		return nil, fmt.Errorf("find the registry of %s: %w", domain, err)
	}
	if authority.ControllerDID == "" || authority.Inherited {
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
	if namespace.ControllerDID != authority.ControllerDID {
		return nil, refuse("namespace_controller_conflict", "DNS and the registry name different controllers of %s.", domain)
	}
	if err := awid.VerifyOrganisationRecord(signed, domain, registryURL, authority.ControllerDID); err != nil {
		return nil, fmt.Errorf("verify the organization's record: %w", err)
	}
	current := signed["record"].(map[string]any)

	teams := make([]any, 0, len(definition.Teams))
	hasAdmin := false
	for _, team := range definition.Teams {
		hasAdmin = hasAdmin || team.TeamID == current["admin_team_id"]
		if len(team.PermanentAgents) > 0 {
			return nil, refuse("permanent_agents_unsupported", "Permanent agents cannot be applied yet. Take %s out of team %s.", team.PermanentAgents[0].Name, team.Name)
		}
		if _, err := client.GetTeamKeyAct(ctx, registryURL, domain, team.Name); registryHasNo(err) {
			return nil, refuse("team_not_found", "The registry has no team %s. Create it there first, or take it out of aweb-org.yaml.", team.Name)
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
		teams = append(teams, map[string]any{"team_id": team.TeamID, "machine_ids": machines, "permanent_agents": []any{}, "operations": operations})
	}
	if !hasAdmin {
		return nil, refuse("admin_team_missing", "aweb-org.yaml must name the organization's admin team, %s.", current["admin_team_id"])
	}
	record := map[string]any{
		"v": 1, "domain": domain, "issuer": registryURL, "definition_commit": nil, "teams": teams,
		"every_agent_answers_to_a_person": definition.EveryAgentAnswersToAPerson, "admin_team_id": current["admin_team_id"],
	}
	return &orgPlan{registryURL: registryURL, controller: authority.ControllerDID, client: client, record: record, changes: orgChanges(current, record)}, nil
}

func registryHasNo(err error) bool {
	var answer *awid.RegistryError
	return errors.As(err, &answer) && answer.StatusCode == http.StatusNotFound
}

// orgChanges is what replacing the record current with next would change:
// what next adds, in its order, then what it removes.
func orgChanges(current, next map[string]any) []string {
	changes := []string{}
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
			old = map[string]any{"machine_ids": []any{}, "operations": []any{}, "permanent_agents": []any{}}
		}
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
					changes = append(changes, fmt.Sprintf(field.remove, value, name))
				}
			}
		}
		for _, agent := range old["permanent_agents"].([]any) {
			changes = append(changes, fmt.Sprintf("remove permanent agent %v from team %s", agent.(map[string]any)["did_aw"], name))
		}
	}
	for _, item := range current["teams"].([]any) {
		id := item.(map[string]any)["team_id"].(string)
		if _, kept := after[id]; !kept {
			changes = append(changes, "remove team "+orgTeamName(id))
		}
	}
	return changes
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
