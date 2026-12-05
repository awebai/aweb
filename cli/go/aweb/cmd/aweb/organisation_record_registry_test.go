package main

import (
	"context"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

func organisationRecordFor(domain, issuer, commit string) map[string]any {
	return map[string]any{
		"v":                               1,
		"domain":                          domain,
		"issuer":                          issuer,
		"definition_commit":               commit,
		"every_agent_answers_to_a_person": true,
		"admin_team_id":                   "admin:" + domain,
		"teams": []any{map[string]any{
			"team_id":          "admin:" + domain,
			"machine_ids":      []any{"build-1"},
			"permanent_agents": []any{},
			"operations":       []any{"teams.rotate"},
		}},
	}
}

// The Go client publishes a record it signed through the real AWID's
// controller-signed PATCH, whose registry checks the inner signature with the
// Python wire, and reads it back verified from the selected origin under the
// current controller. A record signed by another key, or a write by another
// key, is refused and changes nothing.
func TestOrganisationRecordPublishesAndReadsBackVerified(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	stack, registry, domain, namespaceKey := namespaceOnStack(t, ctx)
	issuer, err := awid.CanonicalServerOrigin(stack.RegistryURL)
	if err != nil {
		t.Fatal(err)
	}
	read := func() map[string]any {
		t.Helper()
		record, err := registry.GetOrganisationRecordAt(ctx, stack.RegistryURL, domain, didOf(namespaceKey))
		if err != nil {
			t.Fatalf("read the record back: %v", err)
		}
		return record
	}
	if read() != nil {
		t.Fatal("a fresh namespace serves a record")
	}

	applied := "0123456789abcdef0123456789abcdef01234567"
	signed, err := awid.SignOrganisationRecord(organisationRecordFor(domain, issuer, applied), domain, namespaceKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.UpdateNamespaceOrganisationRecordAt(ctx, stack.RegistryURL, domain, namespaceKey, signed); err != nil {
		t.Fatalf("publish the record: %v", err)
	}
	if got := read(); got == nil || got["definition_commit"] != applied {
		t.Fatalf("read back %v, want commit %s", got, applied)
	}

	other := newKey(t)
	next := organisationRecordFor(domain, issuer, "fedcba9876543210fedcba9876543210fedcba98")
	foreign, err := awid.SignOrganisationRecord(next, domain, other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.UpdateNamespaceOrganisationRecordAt(ctx, stack.RegistryURL, domain, namespaceKey, foreign); err == nil {
		t.Fatal("the registry published a record another key signed")
	}
	own, err := awid.SignOrganisationRecord(next, domain, namespaceKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.UpdateNamespaceOrganisationRecordAt(ctx, stack.RegistryURL, domain, other, own); err == nil {
		t.Fatal("the registry took a record write from a key that is not the controller")
	}
	if got := read(); got["definition_commit"] != applied {
		t.Fatalf("a refused write changed the record: %v", got)
	}
	if _, err := registry.GetOrganisationRecordAt(ctx, stack.RegistryURL, domain, didOf(other)); err == nil {
		t.Fatal("the record verified under a key that is not the current controller")
	}
}
