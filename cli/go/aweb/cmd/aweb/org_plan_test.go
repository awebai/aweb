//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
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
	t.Chdir(world.directory)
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
	if exit := runCLI([]string{"id", "team", "create", "--name", name, "--namespace", o.domain, "--founder-home", o.home}, &stdout, &stderr); exit != 0 {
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

// The hosted organization has a test of its own: the registry limits what one
// test may ask of it.
func TestHostedOrgPlanAndApply(t *testing.T) {
	hosted := hostedOrg(t, foundOrg(t))
	t.Run("plan reads an organization under another's domain", func(t *testing.T) { checkHostedOrgPlan(t, hosted) })
	t.Run("apply asks the hosted service that holds the key", func(t *testing.T) { checkHostedOrgApply(t, hosted) })
}

// hostedOrganization is an organization whose keys a hosted service holds;
// here the test holds them.
type hostedOrganization struct {
	foundedOrg
	parent       string
	key, teamKey ed25519.PrivateKey
}

// hostedOrg registers an organisation the way a hosted one is: under o's
// domain with o's controller's authorisation, its own key, its admin team and
// its first record.
func hostedOrg(t *testing.T, o foundedOrg) hostedOrganization {
	t.Helper()
	ctx := t.Context()
	parent, err := orgcreate.OpenFounderController(o.home, o.domain)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	hosted := hostedOrganization{foundedOrg: o, parent: o.domain, key: newKey(t), teamKey: newKey(t)}
	key := hosted.key
	hosted.domain = "hosted." + o.domain
	client := awid.NewAWIDRegistryClient(o.stack.RegistryHTTPClient(t), o.stack.TXTResolver())
	if err := client.TrustRegistryOrigin(o.pin); err != nil {
		t.Fatal(err)
	}

	registerHostedNamespace(t, o.stack, o.pin, hosted.domain, key, parent.Key)
	if _, err := standingregistry.CreateTeam(ctx, o.stack.TXTResolver(), o.pin, hosted.domain, "admin", "", didOf(hosted.teamKey), key); err != nil {
		t.Fatal(err)
	}
	signed, err := awid.SignOrganisationRecord(orgcreate.InitialOrganisationRecord(hosted.domain, o.pin, false), hosted.domain, o.pin, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateOrganisationRecordAt(ctx, o.pin, hosted.domain, signed, key); err != nil {
		t.Fatal(err)
	}
	return hosted
}

// registerHostedNamespace registers domain at pin the way a hosted service
// registers an organisation's: under its parent domain, with the parent's
// controller authorising key as its controller.
func registerHostedNamespace(t *testing.T, stack realStack, pin, domain string, key, parentKey ed25519.PrivateKey) {
	t.Helper()
	ctx := t.Context()
	body, err := json.Marshal(map[string]string{"controller_did": didOf(key), "domain": domain})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, pin+"/v1/namespaces", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	timestamp := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	for _, proof := range []struct {
		prefix, operation string
		claims            map[string]any
		signer            ed25519.PrivateKey
	}{
		{"", "register", nil, key},
		{"Parent-", "authorize_subdomain_registration", map[string]any{"child_domain": domain, "controller_did": didOf(key)}, parentKey},
	} {
		payload, err := awid.ControllerRequestPayload(pin, http.MethodPost, "/v1/namespaces", body, timestamp, domain, proof.operation, proof.claims)
		if err != nil {
			t.Fatal(err)
		}
		signature := "DIDKey " + didOf(proof.signer) + " " + base64.RawStdEncoding.EncodeToString(ed25519.Sign(proof.signer, payload))
		if proof.prefix == "" {
			request.Header.Set("Authorization", signature)
		} else {
			request.Header.Set("X-AWEB-"+proof.prefix+"Authorization", signature)
		}
		request.Header.Set("X-AWEB-"+proof.prefix+"Timestamp", timestamp)
		request.Header.Set("X-AWEB-"+proof.prefix+"Signed-Payload", base64.RawURLEncoding.EncodeToString(payload))
	}
	answer, err := stack.RegistryHTTPClient(t).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	if text, _ := io.ReadAll(answer.Body); answer.StatusCode != http.StatusOK {
		t.Fatalf("register %s: %d %s", domain, answer.StatusCode, text)
	}
}

func checkHostedOrgPlan(t *testing.T, hosted hostedOrganization) {
	hosted.define(t, "  admin: {}\n")
	if out, err := hosted.plan(t); err != nil || out != nothingToApply+"\n" {
		t.Fatalf("the file of a new hosted organization: %q, %v", out, err)
	}
	hosted.define(t, "  admin: { machines: { build-1: {} } }\n")
	want := "add machine build-1 to team admin\n1 change, not applied yet. Commit aweb-org.yaml, then apply it with aweb org apply.\n"
	if out, err := hosted.plan(t); err != nil || out != want {
		t.Fatalf("one change to a hosted organization: %q, %v", out, err)
	}

	hosted.define(t, "  admin: {}\n  product: {}\n")
	definition, _, err := readOrgDefinition(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	me := "did:aw:36BhQPTiSs6zPR3yMoBoPQ5zJQXL"
	maker := permanentAgentMaker{resolver: hosted.stack.TXTResolver(), person: func() *personSelection { t.Error("asked for a person"); return nil }}
	if err := maker.start(t.Context(), definition, "product", orgPermanentAgent{Name: "librarian", Address: hosted.domain + "/librarian", Soul: "s", Owner: &me}); refusalCode(err) != "permanent_agent_not_declared" || !strings.Contains(err.Error(), "You hold your own key, and aweb holds the key of "+hosted.domain) {
		t.Fatalf("a missing entry in a hosted organization: %v", err)
	}
	if _, err := hosted.plan(t); err == nil || !strings.Contains(err.Error(), "aweb id team create --name product, or") || strings.Contains(err.Error(), "founder-home") {
		t.Fatalf("a team a hosted organization does not have: %v", err)
	}

	// DNS now names another controller of the parent's domain, which has not
	// authorized this organization.
	resolver := staticTXTResolver{"_awid." + hosted.parent: {"awid=v1; controller=" + didOf(newKey(t)) + "; registry=" + hosted.pin + ";"}}
	var out bytes.Buffer
	if err := runOrgPlan(t.Context(), &out, resolver, false); err == nil || !strings.Contains(err.Error(), "has not authorized") {
		t.Fatalf("a hosted organization its parent's controller has not authorized: %q, %v", out.String(), err)
	}
}

func checkOrgPlan(t *testing.T, o foundedOrg) {
	if out, err := o.plan(t); err != nil || out != "aweb-org.yaml changes nothing in the registry. There is nothing to apply.\nNot compared: souls, report-agents: true (nothing is told yet; it holds once aweb-org.yaml is committed and applied). The registry's record does not hold them.\n" {
		t.Fatalf("the file org create wrote: %q, %v", out, err)
	}

	o.define(t, "  admin: { machines: { build-1: {} } }\n  main: {}\n  product: {}\n")
	if _, err := o.plan(t); err == nil || !strings.Contains(err.Error(), "aweb id team create --name product --namespace "+o.domain+" --founder-home '"+o.home+"',") {
		t.Fatalf("a team the registry does not have: %v", err)
	}
	o.createTeam(t, "product")
	want := "add machine build-1 to team admin\nadd team product\n2 changes, not applied yet. Commit aweb-org.yaml, then apply it with aweb org apply.\n"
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

	o.define(t, "  admin: { souls: [reviewer], warm-coordinator: reviewer, machines: { m: {} }, automations: { nightly: { soul: reviewer, owner: ana, runs: m, schedule: \"0 6 * * *\" } } }\n  main: {}\ndefaults: { capabilities: [tasks] }\nmemory: { reader: [sessions-of, the-log] }\ntasks: { reader: [tasks-of, acme] }\n")
	want = "add machine m to team admin\n1 change, not applied yet. Commit aweb-org.yaml, then apply it with aweb org apply.\nNot compared: souls, automations, default capabilities, session reader, Task reader, the warm coordinator of team admin (reviewer). The registry's record does not hold them.\n"
	if out, err := o.plan(t); err != nil || out != want {
		t.Fatalf("a change, beside what the record does not hold: %q, %v", out, err)
	}
	o.define(t, "  admin: { souls: [reviewer, planner], warm-coordinator: [reviewer, planner] }\n  main: {}\n")
	want = "aweb-org.yaml changes nothing in the registry. There is nothing to apply.\nNot compared: souls, the warm coordinators of team admin (reviewer, planner). The registry's record does not hold them.\n"
	if out, err := o.plan(t); err != nil || out != want {
		t.Fatalf("two warm coordinators: %q, %v", out, err)
	}
	o.define(t, "  admin: { souls: [reviewer], repositories: [github.com/acme/souls] }\n  main: {}\n")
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
	if _, err := planOrg(t.Context(), o.stack.TXTResolver(), child); err == nil || !strings.Contains(err.Error(), "The registry holds no organization at child."+o.domain) {
		t.Fatalf("a name under an organization's domain that the registry does not have: %v", err)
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
	full := record(true, team("admin", []any{"a", "b"}, []any{"teams.rotate"}), team("product", []any{"c"}, []any{"members.admit"}))
	bare := record(false, team("admin", []any{"b"}, []any{}))
	for _, test := range []struct {
		current, next map[string]any
		want, removes []string
	}{
		{full, full, []string{}, nil},
		{full, bare, []string{"let agents have no person they answer to", "remove machine a from team admin", "take operation teams.rotate from team admin", "remove machine c from team product", "take operation members.admit from team product", "remove team product"},
			[]string{"remove machine a from team admin", "take operation teams.rotate from team admin", "remove machine c from team product", "take operation members.admit from team product", "remove team product"}},
		{bare, full, []string{"require every agent to answer to a person", "add machine a to team admin", "give operation teams.rotate to team admin", "add team product", "add machine c to team product", "give operation members.admit to team product"}, nil},
	} {
		got, removes := orgChanges(test.current, test.next)
		if !slices.Equal(got, test.want) || !slices.Equal(removes, test.removes) {
			t.Errorf("got %q removing %q, want %q removing %q", got, removes, test.want, test.removes)
		}
	}
}
