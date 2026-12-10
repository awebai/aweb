//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// foundedOrg is a founded organisation, with the working directory holding
// the aweb-org.yaml that org create wrote.
type foundedOrg struct{ foundedWorld }

func foundOrg(t *testing.T) foundedOrg {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	useFramework(t, newOrgClient(t).framework)
	world := newFoundedWorld(t, ctx)
	t.Chdir(filepath.Dir(filepath.Dir(world.home)))
	return foundedOrg{world}
}

// createTeam runs the command that plan names for a team the registry does
// not have.
func (o foundedOrg) createTeam(t *testing.T, name string) {
	t.Helper()
	previous := teamServiceResolver
	teamServiceResolver = o.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	var stdout, stderr bytes.Buffer
	if exit := runCLI([]string{"id", "team", "create", "--name", name, "--namespace", o.domain, "--founder-home", ".aweb-founder/" + o.domain}, &stdout, &stderr); exit != 0 {
		t.Fatalf("create team %s: exit %d, %s%s", name, exit, stdout.Bytes(), stderr.Bytes())
	}
}

func (o foundedOrg) define(t *testing.T, teams string) {
	t.Helper()
	if err := os.WriteFile("aweb-org.yaml", []byte("organization: "+o.domain+"\nteams:\n"+teams), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (o foundedOrg) plan(t *testing.T) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := runOrgPlan(t.Context(), &out, o.stack.TXTResolver(), false)
	return out.String(), err
}

func TestOrgPlanAndApply(t *testing.T) {
	o := foundOrg(t)
	t.Run("plan says how the file differs from the registry", func(t *testing.T) { checkOrgPlan(t, o) })
	t.Run("apply signs the file into the registry", func(t *testing.T) { checkOrgApply(t, o) })
}

func checkOrgPlan(t *testing.T, o foundedOrg) {
	if out, err := o.plan(t); err != nil || out != "aweb-org.yaml changes nothing in the registry. There is nothing to apply.\n" {
		t.Fatalf("the file org create wrote: %q, %v", out, err)
	}

	o.define(t, "  admin: { machines: { build-1: {} } }\n  product: {}\n")
	if _, err := o.plan(t); err == nil || !strings.Contains(err.Error(), "aweb id team create --name product --namespace "+o.domain+" --founder-home .aweb-founder/"+o.domain+",") {
		t.Fatalf("a team the registry does not have: %v", err)
	}
	o.createTeam(t, "product")
	want := "add machine build-1 to team admin\nadd team product\n2 changes, not applied yet. Apply them with aweb org apply.\n"
	if out, err := o.plan(t); err != nil || out != want {
		t.Fatalf("two changes: %q, %v", out, err)
	}
	var answer struct {
		Status  string   `json:"status"`
		Changes []string `json:"changes"`
	}
	var out bytes.Buffer
	if err := runOrgPlan(t.Context(), &out, o.stack.TXTResolver(), true); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &answer); err != nil || answer.Status != "changes" || !slices.Equal(answer.Changes, []string{"add machine build-1 to team admin", "add team product"}) {
		t.Fatalf("two changes as JSON: %s, %v", out.Bytes(), err)
	}

	o.define(t, "  product: {}\n")
	if _, err := o.plan(t); err == nil || !strings.Contains(err.Error(), "admin team") {
		t.Fatalf("a file without the admin team: %v", err)
	}
	o.define(t, "  admin: { operations: [teams.rotate, nonsense] }\n")
	if out, err := o.plan(t); err == nil || !strings.HasPrefix(out, "aweb-org.yaml:3  \"nonsense\" is not an operation's name") {
		t.Fatalf("an operation the record cannot hold: %q, %v", out, err)
	}
	unsignable := &orgDefinition{Organization: o.domain, Teams: []orgTeam{{Name: "admin", TeamID: "admin:" + o.domain, Operations: []string{"no\x1b[2Jnsense"}}}}
	if plan, err := planOrg(t.Context(), o.stack.TXTResolver(), unsignable); err == nil || !strings.Contains(err.Error(), "operation") {
		t.Fatalf("a record that cannot be signed was planned: %+v, %v", plan, err)
	}

	o.define(t, "  admin: { souls: [reviewer], machines: { m: {} }, automations: { nightly: { soul: reviewer, owner: ana, runs: m } } }\ndefaults: { capabilities: [tasks] }\n")
	want = "add machine m to team admin\n1 change, not applied yet. Apply it with aweb org apply.\nNot compared: souls, automations, default capabilities. The registry's record does not hold them.\n"
	if out, err := o.plan(t); err != nil || out != want {
		t.Fatalf("a change, beside what the record does not hold: %q, %v", out, err)
	}
	o.define(t, "  admin: { souls: [reviewer], repositories: [github.com/acme/souls] }\n")
	want = "aweb-org.yaml changes nothing in the registry. There is nothing to apply.\nNot compared: souls, repositories. The registry's record does not hold them.\n"
	if out, err := o.plan(t); err != nil || out != want {
		t.Fatalf("only what the record does not hold: %q, %v", out, err)
	}
	out.Reset()
	var unchanged struct {
		Status      string   `json:"status"`
		NotCompared []string `json:"not_compared"`
	}
	if err := runOrgPlan(t.Context(), &out, o.stack.TXTResolver(), true); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &unchanged); err != nil || unchanged.Status != "unchanged" || !slices.Equal(unchanged.NotCompared, []string{"souls", "repositories"}) {
		t.Fatalf("what was not compared, as JSON: %s, %v", out.Bytes(), err)
	}

	child := &orgDefinition{Organization: "child." + o.domain}
	if _, err := planOrg(t.Context(), o.stack.TXTResolver(), child); err == nil || !strings.Contains(err.Error(), "has no DNS record of its own") {
		t.Fatalf("an organization named through its parent's DNS: %v", err)
	}

	o.define(t, "  admin: { machines: { m: { sandboxes: {} } } }\n")
	if out, err := o.plan(t); err == nil || !strings.HasPrefix(out, "aweb-org.yaml:3  sandboxes is not a field here.") {
		t.Fatalf("a file that is not valid: %q, %v", out, err)
	}
}

func TestOrgChangesSaysWhatIsRemovedAsWellAsAdded(t *testing.T) {
	record := func(rule bool, teams ...any) map[string]any {
		return map[string]any{"every_agent_answers_to_a_person": rule, "teams": teams}
	}
	team := func(name string, machines, operations []any) any {
		return map[string]any{"team_id": name + ":acme.test", "machine_ids": machines, "operations": operations, "permanent_agents": []any{}}
	}
	full := record(true, team("admin", []any{"a", "b"}, []any{"teams.rotate"}), team("product", []any{}, []any{}))
	bare := record(false, team("admin", []any{"b"}, []any{}))
	for _, test := range []struct {
		current, next map[string]any
		want          []string
	}{
		{full, full, []string{}},
		{full, bare, []string{"let agents have no person they answer to", "remove machine a from team admin", "take operation teams.rotate from team admin", "remove team product"}},
		{bare, full, []string{"require every agent to answer to a person", "add machine a to team admin", "give operation teams.rotate to team admin", "add team product"}},
	} {
		if got := orgChanges(test.current, test.next); !slices.Equal(got, test.want) {
			t.Errorf("got %q, want %q", got, test.want)
		}
	}
}
