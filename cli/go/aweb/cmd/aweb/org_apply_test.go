//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

func (o foundedOrg) apply(t *testing.T, home string) (string, error) {
	t.Helper()
	return o.applyAsking(t, home, func(question string) (bool, error) {
		if !strings.HasSuffix(question, "\nApply these changes to "+o.domain+"? [y/N] ") {
			t.Errorf("asked %q, without the changes", question)
		}
		return true, nil
	})
}

func (o foundedOrg) applyAsking(t *testing.T, home string, confirm awid.ConfirmPrompt) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := runOrgApply(t.Context(), &out, o.stack.TXTResolver(), orgApply{home: home, confirm: confirm}, false)
	return out.String(), err
}

// applied is what aweb org applied answers, with or without the domain.
func (o foundedOrg) applied(t *testing.T, domain string) (orgAppliedOutput, error) {
	t.Helper()
	var out bytes.Buffer
	if err := runOrgApplied(t.Context(), &out, o.stack.TXTResolver(), domain, true); err != nil {
		return orgAppliedOutput{}, err
	}
	var answer orgAppliedOutput
	if err := json.Unmarshal(out.Bytes(), &answer); err != nil {
		t.Fatalf("aweb org applied answered %q: %v", out.String(), err)
	}
	return answer, nil
}

// appliedAutomationsScript is the framework's discovery of an organisation's
// automations (framework/lib/org-automations.mjs), in the working directory,
// with the pair's own client: one line, the commit and each schedule.
const appliedAutomationsScript = `
const [pair] = process.argv.slice(1);
const O = await import("file://" + pair + "/lib/org-automations.mjs");
const T = await import("file://" + pair + "/lib/triggers.mjs");
const S = await import("file://" + pair + "/lib/schedule.mjs");
const dir = process.cwd();
const found = await O.discoverOrgAutomations(dir, { kinds: [T.triggerKind(), S.scheduleKind({ dep: dir })], memberLabels: new Set(), io: { tz: "UTC" } });
if (found.problems.length) { console.log(JSON.stringify(found.problems)); process.exit(0); }
console.log("commit " + found.organisation.commit + ": " + found.byKind.schedule.map((a) => [a.id, a.definition.cron, a.definition.agent].join(" ")).join(", "));
`

// orgApplyPackageDir is this package's directory, before any test leaves it.
var orgApplyPackageDir, _ = os.Getwd()

func (o foundedOrg) appliedAutomations(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// The pair is made from this package's directory, as its paths say.
	if err := os.Chdir(orgApplyPackageDir); err != nil {
		t.Fatal(err)
	}
	framework := filepath.Join(fixtureFrameworkPair(t), "framework")
	if err := os.Chdir(wd); err != nil {
		t.Fatal(err)
	}
	node := exec.CommandContext(t.Context(), "node", "--input-type=module", "-e", appliedAutomationsScript, framework)
	node.Dir = wd
	node.Env = append(os.Environ(), clientZoneEnv+"="+o.stack.zoneAddress(), "OATS_HOME_DIR="+t.TempDir())
	var stderr bytes.Buffer
	node.Stderr = &stderr
	out, err := node.Output()
	if err != nil {
		t.Fatalf("the framework's discovery: %v\n%s\n%s", err, out, stderr.String())
	}
	return strings.TrimSpace(string(out))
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

	o.define(t, "  admin: {}\n  main: {}\n  product: { souls: [reviewer], warm-coordinator: reviewer, machines: { build-1: {} }, operations: [teams.rotate], automations: { nightly: { soul: reviewer, owner: ana, runs: build-1, schedule: \"0 6 * * *\" } } }\n")
	if _, err := o.apply(t, canonicalDir(t)); err == nil {
		t.Fatal("a home that founded nothing applied the file")
	}
	if teams := o.published(t)["teams"].([]any); len(teams) != 2 {
		t.Fatalf("a refused apply changed the record: %v", teams)
	}
	if err := runOrgApply(t.Context(), &bytes.Buffer{}, o.stack.TXTResolver(), orgApply{named: true}, false); err == nil || !strings.Contains(err.Error(), "--human") {
		t.Fatalf("a person named for a domain whose key is held here: %v", err)
	}
	// An agent's session does not apply it, and leaves the command to the person.
	t.Setenv(agentRuntimeMarkers[0], "1")
	if _, err := o.apply(t, ""); refusalCode(err) != "definition_not_applied" || !strings.Contains(err.Error(), "aweb org apply at your own terminal") {
		t.Fatalf("in an agent's session: %v", err)
	}
	if teams := o.published(t)["teams"].([]any); len(teams) != 2 {
		t.Fatalf("an agent's session changed the record: %v", teams)
	}
	t.Setenv(agentRuntimeMarkers[0], "")
	want := "add team product\nadd machine build-1 to team product\ngive operation teams.rotate to team product\nNot compared: souls, automations, the warm coordinator of team product (reviewer). The registry's record does not hold them.\nApplied.\n"
	if out, err := o.apply(t, ""); err != nil || out != want {
		t.Fatalf("apply: %q, %v", out, err)
	}
	record := o.published(t)
	product := recordTeams(record)["product:"+o.domain]
	if record["definition_commit"] != nil || product == nil || product["machine_ids"].([]any)[0] != "build-1" || product["operations"].([]any)[0] != "teams.rotate" {
		t.Fatalf("the published record: %v", record)
	}
	// The warm coordinator is the machine's own: the registry never gets it.
	if sent, err := json.Marshal(record); err != nil || bytes.Contains(sent, []byte("warm")) || bytes.Contains(sent, []byte("reviewer")) {
		t.Fatalf("the published record holds the warm coordinator: %s, %v", sent, err)
	}
	if out, err := o.plan(t); err != nil || !strings.HasPrefix(out, "aweb-org.yaml changes nothing") {
		t.Fatalf("plan after apply: %q, %v", out, err)
	}
	if _, err := o.applied(t, ""); !refusedAs(t, err, "definition_commit_unavailable") {
		t.Fatalf("a record applied from no commit: %v", err)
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
	head := git("rev-parse", "HEAD")
	appliedFrom := orgAppliedOutput{Organization: o.domain, RegistryURL: o.pin, DefinitionCommit: head}
	if answer, err := o.applied(t, ""); err != nil || answer != appliedFrom {
		t.Fatalf("the applied commit, from the working file's organization: %+v, %v", answer, err)
	}
	// The rest of the working file is not read: one mid-edit names the same record.
	if err := os.WriteFile("aweb-org.yaml", []byte("organization: "+o.domain+"\nteams: [this, is not a definition]\nmachines: 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if answer, err := o.applied(t, ""); err != nil || answer != appliedFrom {
		t.Fatalf("the applied commit, beside a file mid-edit: %+v, %v", answer, err)
	}
	git("checkout", "--", "aweb-org.yaml")
	if answer, err := o.applied(t, o.domain); err != nil || answer != appliedFrom {
		t.Fatalf("the applied commit, for a named domain: %+v, %v", answer, err)
	}
	// The framework, with this client and this registry, runs what the record
	// was applied from, and nothing that is only in the working file.
	committed := mustRead(t, "aweb-org.yaml")
	if err := os.WriteFile("aweb-org.yaml", []byte(strings.Replace(string(committed), "automations: {", `automations: { extra: { soul: reviewer, owner: ana, runs: build-1, schedule: "* * * * *" }, `, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if found := o.appliedAutomations(t); found != "commit "+head+": product/nightly 0 6 * * * reviewer" {
		t.Fatalf("the framework's automations of the applied record: %q", found)
	}
	git("checkout", "--", "aweb-org.yaml")
	// A computer added to the file and not committed: applied like that, the
	// record would name no commit, and nothing would run from it.
	if err := os.WriteFile("aweb-org.yaml", []byte(strings.Replace(string(committed), "build-1: {}", "build-1: {}, build-2: {}", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := o.apply(t, ""); !refusedAs(t, err, "definition_not_committed") || strings.Contains(out, "Applied") || !strings.Contains(err.Error(), "every automation would stop") {
		t.Fatalf("a file that isn't committed: %q, %v", out, err)
	}
	if found := o.appliedAutomations(t); found != "commit "+head+": product/nightly 0 6 * * * reviewer" {
		t.Fatalf("the automations after it: %q", found)
	}
	if err := os.WriteFile("aweb-org.yaml", []byte("organization: "+o.domain+"\nteams: { admin: {}, main: {} }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("commit", "-q", "-m", "less", "--", "aweb-org.yaml")
	less := git("rev-parse", "HEAD")
	removed := "remove machine build-1 from team product\ntake operation teams.rotate from team product\nremove team product\n"
	stops := "stop team product from starting agents of soul reviewer\nkeep no warm coordinator of soul reviewer in team product\nstop automation nightly of team product\n"
	asks := removed + stops + "Apply these changes to " + o.domain + "? [y/N] "
	before := o.published(t)
	refused := func(what, code, says string, confirm awid.ConfirmPrompt) {
		t.Helper()
		out, err := o.applyAsking(t, "", confirm)
		if confirmationClass(err) != code || !strings.Contains(err.Error(), says) || !strings.HasPrefix(out, removed) || strings.Contains(out, "Applied") {
			t.Fatalf("%s: %q, %v", what, out, err)
		}
	}
	refused("a no", "apply_not_confirmed", "Nothing was applied", func(question string) (bool, error) {
		if !strings.HasSuffix(question, asks) {
			t.Errorf("asked %q, want %q", question, asks)
		}
		return false, nil
	})
	refused("no terminal", "confirmation_required", removed, func(string) (bool, error) { return false, errors.New("no terminal") })
	if after := o.published(t); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused apply changed the record: %v", after)
	}
	refused("the organization changed meanwhile", "organization_changed", "aweb org plan", func(string) (bool, error) {
		changed := maps.Clone(before)
		changed["every_agent_answers_to_a_person"] = before["every_agent_answers_to_a_person"] != true
		if err := orgcreate.Apply(t.Context(), o.home, o.domain, o.client(t), changed, nil); err != nil {
			t.Error(err)
		}
		return true, nil
	})
	if teams := recordTeams(o.published(t)); teams["product:"+o.domain] == nil {
		t.Fatalf("a team was removed from a record nobody was asked about: %v", teams)
	}
	yes := func(string) (bool, error) { return true, nil }
	if out, err := o.applyAsking(t, "", yes); err != nil || !strings.HasSuffix(out, removed+stops+"Applied.\n") || recordTeams(o.published(t))["product:"+o.domain] != nil {
		t.Fatalf("a yes to what is removed: %q, %v, %v", out, err, o.published(t))
	}
	if answer, err := o.applied(t, o.domain); err != nil || answer.DefinitionCommit != less {
		t.Fatalf("applied from %+v, %v, not %s", answer, err, less)
	}
}

// An organisation changed since its founding is taken up again from a backup
// of its founder's home, on another computer. The founding's first file would
// undo the changes, so it is not written.
func TestAChangedOrganisationIsTakenUpFromABackup(t *testing.T) {
	o := foundOrg(t)
	o.define(t, "  admin: {}\n  main: { machines: { build-1: {} } }\n")
	if out, err := o.apply(t, ""); err != nil || !strings.HasSuffix(out, "Applied.\n") {
		t.Fatalf("apply: %q, %v", out, err)
	}
	applied := o.published(t)
	// Made after the backup, so its key is not in it.
	backup := filepath.Join(canonicalDir(t), o.domain)
	if err := os.CopyFS(backup, os.DirFS(o.home)); err != nil {
		t.Fatal(err)
	}
	if _, err := createTeam(t.Context(), idTeamCreateRequest{Name: "crew", Namespace: o.domain, Resolver: o.stack.TXTResolver()}, founderTeamCreator(o.home, o.stack.TXTResolver())); err != nil {
		t.Fatalf("make a third team: %v", err)
	}

	t.Setenv("HOME", canonicalDir(t))
	home := filepath.Join(canonicalDir(t), o.domain)
	if err := os.CopyFS(home, os.DirFS(backup)); err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(home, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.Chmod(path, 0o700)
		}
		return os.Chmod(path, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	create := func(directory string) orgcreate.Result {
		t.Helper()
		out, err := orgcreate.Create(t.Context(), orgcreate.Options{Domain: o.domain, Name: "acme", Home: home, Directory: directory, Resolver: o.stack.TXTResolver(), Client: o.client(t)})
		if err != nil || out.Status != "created" {
			t.Fatalf("taken up in %s: %+v, %v", directory, out, err)
		}
		if selected, err := personlocal.Selected(); err != nil || selected.Home != home {
			t.Fatalf("signed in as %+v, %v", selected, err)
		}
		return out
	}
	empty := canonicalDir(t)
	out := create(empty)
	if !out.DefinitionMissing {
		t.Fatalf("did not say that the file is missing: %+v", out)
	}
	person, err := loadHumanParent(o.domain, out.FounderID)
	if err != nil {
		t.Fatal(err)
	}
	for _, team := range []string{"admin", "main", "crew"} {
		if _, err := readPersonMembership(person, awid.BuildTeamID(o.domain, team)); err != nil {
			t.Errorf("the founder's membership of %s is not on this computer: %v", team, err)
		}
	}
	if len(out.TeamsNotTakenUp) != 0 {
		t.Errorf("teams not taken up: %+v", out.TeamsNotTakenUp)
	}
	if _, err := os.Stat(filepath.Join(empty, "aweb-org.yaml")); !os.IsNotExist(err) {
		t.Fatalf("wrote a file that undoes the changes: %v", err)
	}
	if out := create(o.directory); out.DefinitionMissing {
		t.Fatalf("missed the file that is there: %+v", out)
	}
	if now := o.published(t); !reflect.DeepEqual(now, applied) {
		t.Fatalf("the organisation changed: %v", now)
	}
}
