//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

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
	if out, err := org.plan(t); err != nil || !strings.Contains(out, "team membership (unverified)") {
		t.Fatalf("hosted plan with no certificates: %q, %v", out, err)
	}
}

func TestOrgPermanentAgentAppliesExistingPrivateTeamMemberships(t *testing.T) {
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
		// Use each artifact as its own subject reads it from the real registry.
		cert, err = client.FetchTeamCertificate(ctx, org.pin, org.domain, "crew", cert.CertificateID, subject.key)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	agentCert, ownerCert := issue("librarian", agent), issue("person", owner)
	artifacts := func(ctx context.Context, team, id string) (*awid.TeamCertificate, error) {
		if team != teamID {
			return nil, fmt.Errorf("unexpected artifact lookup for %s", team)
		}
		return map[string]*awid.TeamCertificate{agent.id: agentCert, owner.id: ownerCert}[id], nil
	}

	before := org.published(t)
	define := func(name, ownerID string) {
		org.define(t, fmt.Sprintf("  admin: {}\n  main: {}\n  crew: {souls: [s], machines: {build: {}}, operations: [teams.rotate], permanent-agents: {%s: {soul: s, owner: %s}}}\n", name, ownerID))
	}
	apply := func(input orgMembershipArtifact, confirm awid.ConfirmPrompt) (string, error) {
		var out bytes.Buffer
		err := runOrgApply(ctx, &out, resolver, orgApply{home: org.home, confirm: confirm, membership: input}, false)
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
			if _, err := apply(artifacts, nil); refusalCode(err) != test.code {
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
		!strings.Contains(plan, "team membership (unverified)") {
		t.Fatalf("anonymous plan of private team: %q, %v", plan, err)
	}
	for _, test := range []struct {
		name  string
		input orgMembershipArtifact
		code  string
	}{
		{"no authorized source", nil, "membership_unverified"},
		{"missing owner artifact", func(_ context.Context, _, id string) (*awid.TeamCertificate, error) {
			if id == agent.id {
				return agentCert, nil
			}
			return nil, nil
		}, "membership_unverified"},
		{"another subject's artifact", func(context.Context, string, string) (*awid.TeamCertificate, error) {
			return ownerCert, nil
		}, "membership_conflict"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := apply(test.input, nil); refusalCode(err) != test.code {
				t.Fatalf("apply should refuse with %s: %v", test.code, err)
			}
			assertUnchanged(t, before)
		})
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
	if out, err := apply(artifacts, nil); err != nil || !strings.Contains(out, "Applied.") {
		t.Fatalf("apply: %q, %v", out, err)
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
	if out, err := apply(nil, nil); err != nil || !strings.Contains(out, nothingToApply) {
		t.Fatalf("unchanged reapply: %q, %v", out, err)
	}
	assertUnchanged(t, readback.current)

	if err := client.RevokeCertificate(ctx, org.pin, org.domain, "crew", ownerCert.CertificateID, teamKey); err != nil {
		t.Fatal(err)
	}
	git("commit", "--allow-empty", "-qm", "new provenance requires publication")
	if out, err := apply(artifacts, nil); err == nil || out != "" {
		t.Fatalf("apply after the owner's certificate was revoked: %q, %v", out, err)
	} else {
		var standing *awid.CurrentTeamCertificateError
		if !errors.As(err, &standing) || standing.Code != awid.CurrentCertificateRevoked {
			t.Fatalf("expected the exact revoked certificate to refuse: %v", err)
		}
	}
	assertUnchanged(t, readback.current)

	org.define(t, "  admin: {}\n  main: {}\n  crew: {souls: [s], machines: {build: {}}, operations: [teams.rotate]}\n")
	_, err = apply(nil, func(question string) (bool, error) {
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
