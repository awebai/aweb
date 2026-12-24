package main

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

// siteOrganization is what the service lists for an organization the held
// person made on the site: one label under the domain the service issues
// under, with its admin team and its first team.
func siteOrganization(h *heldPersonService, slug string) map[string]any {
	domain := slug + "." + h.person.Domain
	return map[string]any{"domain": domain, "registry_origin": h.person.Person.RegistryURL, "person_id": h.person.Person.StableID,
		"custody": "service", "admin_team_id": "admin:" + domain, "teams": []any{"admin:" + domain, "main:" + domain}}
}

// A person who made their organization on the site signs in on their
// computer: aweb status names that organization, and does not tell them to
// make one. Found by a real walk of a site-made person on aweb 0.1.8, where
// status said "Organizations: none yet" and gave `aweb org create NAME` as
// the next step (person-model build plan, C5).
func TestStatusNamesAnOrganizationMadeOnTheSite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	h := &heldPersonService{t: t, person: w.person, resolver: teamServiceResolver}
	signInHeld(t, ctx, h)
	h.organizations = []map[string]any{siteOrganization(h, "acme")}
	t.Chdir(canonicalDir(t))
	status := func(args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if exit := runCLI(append([]string{"status"}, args...), &stdout, &stderr); exit != 0 || stderr.Len() != 0 {
			t.Fatalf("aweb status: exit %d\n%s%s", exit, stdout.String(), stderr.String())
		}
		return stdout.String()
	}
	made := "acme." + w.person.Domain

	said := status()
	if !strings.Contains(said, "Organizations: "+made) || strings.Contains(said, "aweb org create NAME") {
		t.Fatalf("aweb status of a person with an organization made on the site:\n%s", said)
	}
	var answer struct {
		Organizations []string `json:"organizations"`
		Unread        string   `json:"organizations_unread"`
		Next          string   `json:"next"`
	}
	if err := json.Unmarshal([]byte(status("--json")), &answer); err != nil || !slices.Contains(answer.Organizations, made) || answer.Unread != "" || answer.Next == "aweb org create NAME" {
		t.Fatalf("aweb status --json: %+v, %v", answer, err)
	}

	// A list that names a team of another organization is not one the
	// service can mean: nothing of it is shown, and status says it could
	// not read them.
	wrong := siteOrganization(h, "acme")
	wrong["teams"] = []any{"main:elsewhere.example"}
	h.organizations = []map[string]any{wrong}
	if said := status(); strings.Contains(said, made) || !strings.Contains(said, "Those you have at aweb could not be read: ") {
		t.Fatalf("aweb status with a list that cannot be meant:\n%s", said)
	}

	// The service not answering is said, and is not "none yet".
	h.organizations, h.organizationsDown = nil, true
	said = status()
	if !strings.Contains(said, "Those you have at aweb could not be read: ") || strings.Contains(said, "none yet") {
		t.Fatalf("aweb status with the service not answering:\n%s", said)
	}
}
