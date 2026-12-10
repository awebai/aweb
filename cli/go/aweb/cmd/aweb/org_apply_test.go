//go:build unix

package main

import (
	"bytes"
	"maps"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

func (o foundedOrg) apply(t *testing.T, home string) (string, error) {
	t.Helper()
	return o.applyAsking(t, home, func(question string) (bool, error) {
		t.Errorf("asked %q, though nothing is removed", question)
		return false, nil
	})
}

func (o foundedOrg) applyAsking(t *testing.T, home string, confirm awid.ConfirmPrompt) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := runOrgApply(t.Context(), &out, o.stack.TXTResolver(), orgApply{home: home, confirm: confirm}, false)
	return out.String(), err
}

func (o foundedOrg) client(t *testing.T) *awid.RegistryClient {
	t.Helper()
	client := awid.NewAWIDRegistryClient(o.stack.RegistryHTTPClient(t), o.stack.TXTResolver())
	if err := client.TrustRegistryOrigin(o.pin); err != nil {
		t.Fatal(err)
	}
	return client
}

// published is the organisation's record as anyone reads it, verified under
// the registry's controller for the domain.
func (o foundedOrg) published(t *testing.T) map[string]any {
	t.Helper()
	namespace, _, err := o.client(t).GetNamespaceAt(t.Context(), o.pin, o.domain)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := awid.DecodeOrganisationRecord(namespace.OrganisationRecord)
	if err != nil {
		t.Fatal(err)
	}
	if err := awid.VerifyOrganisationRecord(signed, o.domain, o.pin, namespace.ControllerDID); err != nil {
		t.Fatal(err)
	}
	return signed["record"].(map[string]any)
}

// checkOrgApply follows checkOrgPlan, which registered team product.
func checkOrgApply(t *testing.T, o foundedOrg) {
	o.define(t, "  admin: {}\n  main: {}\n")
	if out, err := o.apply(t, ""); err != nil || !strings.HasPrefix(out, "aweb-org.yaml changes nothing") {
		t.Fatalf("nothing to apply: %q, %v", out, err)
	}

	o.define(t, "  admin: {}\n  main: {}\n  product: { machines: { build-1: {} }, operations: [teams.rotate] }\n")
	if _, err := o.apply(t, canonicalDir(t)); err == nil {
		t.Fatal("a home that founded nothing applied the file")
	}
	if teams := o.published(t)["teams"].([]any); len(teams) != 2 {
		t.Fatalf("a refused apply changed the record: %v", teams)
	}
	if err := runOrgApply(t.Context(), &bytes.Buffer{}, o.stack.TXTResolver(), orgApply{named: true}, false); err == nil || !strings.Contains(err.Error(), "--human") {
		t.Fatalf("a person named for a domain whose key is held here: %v", err)
	}
	want := "add team product\nadd machine build-1 to team product\ngive operation teams.rotate to team product\nApplied.\n"
	if out, err := o.apply(t, ""); err != nil || out != want {
		t.Fatalf("apply: %q, %v", out, err)
	}
	record := o.published(t)
	product := recordTeams(record)["product:"+o.domain]
	if record["definition_commit"] != nil || product == nil || product["machine_ids"].([]any)[0] != "build-1" || product["operations"].([]any)[0] != "teams.rotate" {
		t.Fatalf("the published record: %v", record)
	}
	if out, err := o.plan(t); err != nil || !strings.HasPrefix(out, "aweb-org.yaml changes nothing") {
		t.Fatalf("plan after apply: %q, %v", out, err)
	}

	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", "aweb-org.yaml")
	git("commit", "-q", "-m", "organization")
	if out, err := o.apply(t, ""); err != nil || o.published(t)["definition_commit"] != git("rev-parse", "HEAD") {
		t.Fatalf("a committed file: %q, %v, %v", out, err, o.published(t)["definition_commit"])
	}
	if err := os.WriteFile("aweb-org.yaml", []byte("organization: "+o.domain+"\nteams: { admin: {}, main: {} }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	removed := "remove machine build-1 from team product\ntake operation teams.rotate from team product\nremove team product\n"
	asks := "Applying aweb-org.yaml to " + o.domain + " will:\n" + removed + "Apply it? [y/N] "
	before := o.published(t)
	refused := func(what, code, says string, confirm awid.ConfirmPrompt) {
		t.Helper()
		out, err := o.applyAsking(t, "", confirm)
		if confirmationClass(err) != code || !strings.Contains(err.Error(), says) || out != "" {
			t.Fatalf("%s: %q, %v", what, out, err)
		}
	}
	refused("a no", "apply_not_confirmed", "Nothing was applied", func(question string) (bool, error) {
		if question != asks {
			t.Errorf("asked %q, want %q", question, asks)
		}
		return false, nil
	})
	// Beside an agent nobody is at the terminal.
	t.Setenv("CLAUDECODE", "1")
	refused("no terminal", "confirmation_required", removed, nil)
	if after := o.published(t); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused apply changed the record: %v", after)
	}
	refused("the organization changed meanwhile", "organization_changed", "aweb org plan", func(string) (bool, error) {
		changed := maps.Clone(before)
		changed["every_agent_answers_to_a_person"] = before["every_agent_answers_to_a_person"] != true
		if err := orgcreate.Apply(t.Context(), o.home, o.domain, o.client(t), changed); err != nil {
			t.Error(err)
		}
		return true, nil
	})
	if teams := recordTeams(o.published(t)); teams["product:"+o.domain] == nil {
		t.Fatalf("a team was removed from a record nobody was asked about: %v", teams)
	}
	yes := func(string) (bool, error) { return true, nil }
	if out, err := o.applyAsking(t, "", yes); err != nil || !strings.HasSuffix(out, removed+"Applied.\n") || recordTeams(o.published(t))["product:"+o.domain] != nil || o.published(t)["definition_commit"] != nil {
		t.Fatalf("a file that differs from its commit: %q, %v, %v", out, err, o.published(t))
	}
}
