//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

func TestPermanentOwnerStatusErrorReport(t *testing.T) {
	const upstreamDetail = "upstream diagnostic must not reach the command"
	for _, tc := range []struct {
		name, code, hint string
		status           int
		cause            error
		seconds          *uint64
	}{
		{"throttle", "owner_identity_throttled", "13", http.StatusTooManyRequests, nil, new(uint64(13))},
		{"throttle with no valid hint", "owner_identity_throttled", "invalid", http.StatusTooManyRequests, nil, nil},
		{"unavailable with zero wait", "owner_identity_unavailable", "0", http.StatusServiceUnavailable, nil, new(uint64(0))},
		{"unavailable without HTTP", "owner_identity_unavailable", "", 0, context.DeadlineExceeded, nil},
		{"invalid success", "owner_identity_invalid_status", "", 0, awid.ErrMalformedIDStatus, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := tc.cause
			if cause == nil {
				cause = &awid.RegistryError{StatusCode: tc.status, RetryAfter: tc.hint, Detail: upstreamDetail}
			}
			err := fmt.Errorf("verify the declared owner: %w", permanentOwnerStatusFailure(cause))
			if !errors.Is(err, cause) {
				t.Fatal("the CLI error lost its underlying cause")
			}
			var output, diagnostic bytes.Buffer
			if err := reportCLIError(&trackedWriter{w: &output}, &diagnostic, err, true); err != nil {
				t.Fatal(err)
			}
			var envelope cliErrorEnvelope
			if err := json.Unmarshal(output.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			body := envelope.Error
			if body.Code != tc.code || body.HTTPStatus != tc.status || !reflect.DeepEqual(body.RetryAfterSeconds, tc.seconds) ||
				strings.Contains(output.String()+diagnostic.String(), upstreamDetail) {
				t.Fatalf("unexpected owner status error report: %+v", body)
			}
			if tc.seconds != nil && !strings.Contains(diagnostic.String(), fmt.Sprintf("Retry after %d seconds.", *tc.seconds)) {
				t.Fatal("the terminal omitted the valid retry hint")
			}
		})
	}
}

func TestOrgPermanentAgentWithoutAddressRefusesWithoutPublishing(t *testing.T) {
	org := foundOrg(t)
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	before, err := readOrgRecord(ctx, resolver, org.domain)
	if err != nil {
		t.Fatal(err)
	}
	org.define(t, fmt.Sprintf("  admin: {souls: [librarian], permanent-agents: {librarian: {soul: librarian, owner: %s}}}\n  main: {}\n", org.person.Person.StableID))
	var out bytes.Buffer
	if err := runCLI([]string{"org", "check", "--json"}, &out, &out); err != 0 {
		t.Fatalf("check of the declaration with a well-formed owner DID: exit %d, %s", err, out.String())
	}
	for _, check := range []struct {
		name string
		run  func() error
	}{
		{"plan", func() error { return runOrgPlan(ctx, &out, resolver, true) }},
		{"apply", func() error { return runOrgApply(ctx, &out, resolver, orgApply{home: org.home}, true) }},
	} {
		t.Run(check.name, func(t *testing.T) {
			if err := check.run(); refusalCode(err) != "agent_unresolved" {
				t.Errorf("missing organization address should refuse: %v", err)
			}
		})
	}
	after, err := readOrgRecord(ctx, resolver, org.domain)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before.current, after.current) {
		t.Fatal("an unresolved declaration changed the signed organization record")
	}
}

func TestHostedOrgPermanentAgentPlanUsesVerifiedNamespace(t *testing.T) {
	org := hostedOrg(t, foundOrg(t))
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	issuer := seatBindingMembershipWorld{person: org.person, binding: seatBinding{
		Issuer: seatBindingIssuer{RegistryURL: org.pin, Domain: org.person.Domain},
	}}
	owner := issuer.personHolder(t)
	agent := issuer.registeredUnder(t, ctx, owner)
	if _, err := org.client(t).RegisterAddressAt(ctx, org.pin, org.domain, "librarian", agent.id, agent.didKey, org.key); err != nil {
		t.Fatal(err)
	}
	org.define(t, fmt.Sprintf("  admin: {souls: [s], permanent-agents: {librarian: {soul: s, owner: %s}}}\n", owner.id))
	var out bytes.Buffer
	definition, err := validOrgDefinition(ctx, &out, false)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planOrg(ctx, resolver, definition)
	if err != nil {
		t.Fatal(err)
	}
	teamID := awid.BuildTeamID(org.domain, "admin")
	rows := recordTeams(plan.record)[teamID]["permanent_agents"]
	want := []any{map[string]any{"did_aw": agent.id, "owner_did_aw": owner.id}}
	if !plan.hosted || plan.registryURL != org.pin || !reflect.DeepEqual(rows, want) {
		t.Fatalf("hosted configuration: %v", plan.record)
	}
	if out, err := org.plan(t); err != nil || !strings.Contains(out, permanentMembershipNotCompared) {
		t.Fatalf("hosted plan with no certificates: %q, %v", out, err)
	}
}

// Apply signs the definition only (product spec v1 section 7; docs/awid-sot.md,
// "The record establishes signed configuration only"): a declared permanent
// agent is applied on its identity facts, with nobody admitted to the team and
// no membership handback, and admission stays a separate act at the registry.
func TestOrgPermanentAgentAppliesTheDefinitionOnly(t *testing.T) {
	org := foundOrg(t)
	org.createTeam(t, "crew")
	ctx, resolver, client := t.Context(), org.stack.TXTResolver(), org.client(t)
	teamID := awid.BuildTeamID(org.domain, "crew")
	if _, err := client.GetTeam(ctx, org.pin, org.domain, "crew", nil); err == nil {
		t.Fatal("an anonymous caller could read the private team")
	}
	world := seatBindingMembershipWorld{person: org.person, binding: seatBinding{
		Issuer: seatBindingIssuer{RegistryURL: org.pin, Domain: org.person.Domain},
	}}
	owner := world.personHolder(t)
	agent := world.registeredUnder(t, ctx, owner)
	controller, err := orgcreate.OpenFounderController(org.home, org.domain)
	if err != nil {
		t.Fatal(err)
	}
	founderID := controller.FounderID
	for name, holder := range map[string]idHolder{"librarian": agent, "person": owner} {
		_, err := client.RegisterAddressAt(ctx, org.pin, org.domain, name, holder.id, holder.didKey, controller.Key)
		if err != nil {
			controller.Close()
			t.Fatalf("register address %s: %v", name, err)
		}
	}
	controller.Close()

	authority, err := orgcreate.OpenFounderTeamAuthority(org.home, teamID)
	if err != nil {
		t.Fatal(err)
	}
	teamKey := append(ed25519.PrivateKey(nil), authority.Key...)
	authority.Close()
	t.Cleanup(func() { clear(teamKey) })
	issue := func(name string, subject idHolder) *awid.TeamCertificate {
		t.Helper()
		issuer := teamMembershipIssuer{TeamID: teamID, Key: teamKey, Registry: client, RegistryURL: org.pin}
		cert, err := issuer.issue(ctx, awid.TeamCertificateFields{
			MemberDIDAW: subject.id, MemberDIDKey: subject.didKey, MemberAddress: org.domain + "/" + name,
			Alias: name, IdentityScope: awid.IdentityModeGlobal,
		})
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	before := org.published(t)
	define := func(name, ownerID string) {
		org.define(t, fmt.Sprintf("  admin: {}\n  main: {}\n  crew: {souls: [s], machines: {build: {}}, operations: [teams.rotate], permanent-agents: {%s: {soul: s, owner: %s}}}\n", name, ownerID))
	}
	apply := func(confirm awid.ConfirmPrompt) (string, error) {
		var out bytes.Buffer
		err := runOrgApply(ctx, &out, resolver, orgApply{home: org.home, confirm: confirm}, false)
		return out.String(), err
	}
	assertUnchanged := func(t *testing.T, want map[string]any) {
		t.Helper()
		if got := org.published(t); !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected signed record: %v", got)
		}
	}
	for _, test := range []struct{ name, address, owner, code string }{
		{"person at the declared agent address", "person", owner.id, "agent_identity_ineligible"},
		{"another registered person", "librarian", founderID, "owner_conflict"},
		{"unregistered owner", "librarian", awid.ComputeStableID(newKey(t).Public().(ed25519.PublicKey)), "owner_conflict"},
	} {
		t.Run(test.name, func(t *testing.T) {
			define(test.address, test.owner)
			if _, err := org.plan(t); refusalCode(err) != test.code {
				t.Fatalf("plan should refuse with %s: %v", test.code, err)
			}
			if _, err := apply(nil); refusalCode(err) != test.code {
				t.Fatalf("apply should refuse with %s: %v", test.code, err)
			}
			assertUnchanged(t, before)
		})
	}
	define("librarian", owner.id)
	var check bytes.Buffer
	if exit := runCLI([]string{"org", "check", "--json"}, &check, &check); exit != 0 {
		t.Fatalf("check of the current agent and owner: exit %d, %s", exit, check.String())
	}
	if plan, err := org.plan(t); err != nil || !strings.Contains(plan, "add permanent agent "+agent.id) ||
		!strings.Contains(plan, permanentMembershipNotCompared) || strings.Contains(plan, "unverified") {
		t.Fatalf("anonymous plan of private team: %q, %v", plan, err)
	}
	previousResolver := net.DefaultResolver
	net.DefaultResolver = zoneResolver(org.stack.zoneAddress())
	t.Cleanup(func() { net.DefaultResolver = previousResolver })
	// The released 0.1.5 and 0.1.6 took membership handbacks on standard
	// input. The flag is still taken, says it is no longer needed, and
	// reads nothing.
	applyCommand := func(args ...string) (string, string, error) {
		var out, said bytes.Buffer
		root := newRootCommand(&out, &said)
		root.SetIn(strings.NewReader("not a handback\n"))
		root.SetArgs(append([]string{"org", "apply", "--home", org.home}, args...))
		err := root.ExecuteContext(ctx)
		return out.String(), said.String(), err
	}

	git := func(args ...string) string {
		t.Helper()
		args = append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid"}, args...)
		out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", "aweb-org.yaml")
	git("commit", "-qm", "define the permanent agent")
	// Nobody is a member of crew yet: neither the agent nor its owner.
	roster, err := client.ListCertificates(ctx, org.pin, org.domain, "crew", true, teamKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range roster {
		if member.MemberDIDAW == agent.id || member.MemberDIDAW == owner.id {
			t.Fatalf("crew should have neither the agent nor its owner before apply: %+v", member)
		}
	}
	if out, said, err := applyCommand(); err != nil || said != "" || !strings.Contains(out, "Applied.") || !strings.Contains(out, owner.id+" (name unavailable)") {
		t.Fatalf("apply: %q %q, %v", out, said, err)
	}
	readback, err := readOrgRecord(ctx, resolver, org.domain)
	if err != nil {
		t.Fatal(err)
	}
	teams := recordTeams(readback.current)
	want := []any{map[string]any{"did_aw": agent.id, "owner_did_aw": owner.id}}
	crew := teams[teamID]
	if !reflect.DeepEqual(crew["permanent_agents"], want) ||
		!reflect.DeepEqual(crew["machine_ids"], []any{"build"}) ||
		!reflect.DeepEqual(crew["operations"], []any{"teams.rotate"}) ||
		!reflect.DeepEqual(teams["admin:"+org.domain], recordTeams(before)["admin:"+org.domain]) ||
		readback.current["definition_commit"] != git("rev-parse", "HEAD") {
		t.Fatalf("signed declaration and other rows: %v", readback.current)
	}
	if out, said, err := applyCommand(); err != nil || said != "" || !strings.Contains(out, nothingToApply) {
		t.Fatalf("unchanged reapply: %q %q, %v", out, said, err)
	}
	if out, said, err := applyCommand("--membership-evidence", "-"); err != nil || !strings.Contains(out, nothingToApply) || !strings.Contains(said, "--membership-evidence is no longer needed") {
		t.Fatalf("reapply with the released handback flag: %q %q, %v", out, said, err)
	}
	assertUnchanged(t, readback.current)

	// Removing the owner from the team is refused while they own the
	// permanent agent, which answers to them (aweb-aegm.23; who owns it
	// next is the spec's open point), and nothing is revoked.
	issue("librarian", agent)
	ownerCert := issue("person", owner)
	removal, err := removeTeamMember(ctx, teamRemoveMemberRequest{Team: "crew", Namespace: org.domain, CertificateID: ownerCert.CertificateID},
		founderTeamController(org.home, resolver), resolver)
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != "permanent_agent_owned" || !strings.Contains(refused.message, "librarian") {
		t.Fatalf("removing the permanent agent's owner: %+v, %v", removal, err)
	}
	if status, err := client.GetTeamCertificateStatus(ctx, org.pin, org.domain, "crew", ownerCert.CertificateID); err != nil || status.Status != "active" {
		t.Fatalf("a refused removal revoked the owner: %+v, %v", status, err)
	}

	if err := client.RevokeCertificate(ctx, org.pin, org.domain, "crew", ownerCert.CertificateID, teamKey); err != nil {
		t.Fatal(err)
	}
	// Apply does not read membership: the launch does, so a revoked owner
	// changes nothing here.
	if out, _, err := applyCommand(); err != nil || !strings.Contains(out, nothingToApply) {
		t.Fatalf("unchanged reapply with the owner's membership revoked: %q, %v", out, err)
	}
	assertUnchanged(t, readback.current)

	org.define(t, "  admin: {}\n  main: {}\n  crew: {souls: [s], machines: {build: {}}, operations: [teams.rotate]}\n")
	_, err = apply(func(question string) (bool, error) {
		if !strings.Contains(question, "remove permanent agent "+agent.id+" from team crew") {
			t.Errorf("confirmation omitted the exact removal: %s", question)
		}
		return false, nil
	})
	if refusalCode(err) != "apply_not_confirmed" {
		t.Fatalf("apply should require confirmation for removal: %v", err)
	}
	assertUnchanged(t, readback.current)
}

// A declared permanent agent that does not exist yet, or that its owner has
// not signed for yet, is refused by plan and by apply with the command that
// comes next (product spec section 7, "Permanent agents ... created and
// admitted by command"; aweb-aegi.13).
func TestOrgPlanNamesWhatAPermanentAgentNeedsNext(t *testing.T) {
	org := foundOrg(t)
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	owner, _ := selectedFounder(t, org.foundedWorld)
	org.define(t, fmt.Sprintf("  admin: {}\n  main: {souls: [s], permanent-agents: {librarian: {soul: s, owner: %s}}}\n", owner.ID))
	refusedWith := func(t *testing.T, code, next string) {
		t.Helper()
		var out bytes.Buffer
		for name, err := range map[string]error{
			"plan":  runOrgPlan(ctx, &out, resolver, false),
			"apply": runOrgApply(ctx, &out, resolver, orgApply{home: org.home}, false),
		} {
			var refused *refusal
			if !errors.As(err, &refused) || refused.code != code || !strings.Contains(refused.message, next) {
				t.Errorf("%s should refuse %s naming %q: %v", name, code, next, err)
			}
		}
	}
	before := org.published(t)
	refusedWith(t, "agent_unresolved", fmt.Sprintf(
		"aweb --identity-home DIR id create --name librarian --domain %s --founder-home %s,", org.domain, shellQuote(org.home)))

	created, err := executeIDCreate(ctx, freshHome(t), idCreateRequest{Name: "librarian", Domain: org.domain, FounderHome: org.home, Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	refusedWith(t, "agent_identity_unverified", fmt.Sprintf(
		"aweb id child invite --human %s --human-domain %s --kind agent --subject-id %s --recipient librarian", owner.ID, owner.Domain, created.DIDAW))
	if got := org.published(t); !reflect.DeepEqual(got, before) {
		t.Fatalf("a refused declaration changed the signed record: %v", got)
	}

	// The same invitation asked without naming the person who signs is
	// refused with that form, not with how to start an agent.
	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"id", "child", "invite", "--kind", "agent", "--subject-id", created.DIDAW, "--recipient", "librarian"}, &stdout, &stderr)
	want := fmt.Sprintf("--human %s --human-domain %s", owner.ID, owner.Domain)
	if exit == 0 || !strings.Contains(stderr.String(), want) || strings.Contains(stderr.String(), "aweb spawn") {
		t.Fatalf("invite without the person: exit %d, %s", exit, stderr.String())
	}
}
