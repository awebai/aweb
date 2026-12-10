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

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/registryoperations"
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

func (o foundedOrg) createTeam(t *testing.T, name string) {
	t.Helper()
	controller, err := awid.LoadSigningKey(filepath.Join(o.home, "controller.key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registryoperations.CreateTeam(t.Context(), o.stack.TXTResolver(), o.pin, o.domain, name, name, didOf(newKey(t)), controller); err != nil {
		t.Fatal(err)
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

func TestOrgPlanSaysHowTheFileDiffersFromTheRegistry(t *testing.T) {
	o := foundOrg(t)
	if out, err := o.plan(t); err != nil || out != "The registry holds what aweb-org.yaml says. There is nothing to apply.\n" {
		t.Fatalf("the file org create wrote: %q, %v", out, err)
	}

	o.define(t, "  admin: { machines: { build-1: {} } }\n  product: {}\n")
	if _, err := o.plan(t); err == nil || !strings.Contains(err.Error(), "The registry has no team product") {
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
	o.define(t, "  admin: { machines: { m: { sandboxes: {} } } }\n")
	if out, err := o.plan(t); err == nil || !strings.HasPrefix(out, "aweb-org.yaml:3  sandboxes is not a field here.") {
		t.Fatalf("a file that is not valid: %q, %v", out, err)
	}
}
