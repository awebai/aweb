package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standingregistry"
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

// madeOnSite is an organization the service made for the held person at the
// real registry, as the site does: a namespace one label under the domain
// the service issues under, whose controller authorises its own, with its
// admin team and its first team, each under a key the service keeps, and
// the person's certificate of each, registered.
type madeOnSite struct {
	domain   string
	registry *awid.RegistryClient
	pin      string
	keys     map[string]ed25519.PrivateKey
}

func makeOnSite(t *testing.T, ctx context.Context, w foundedWorld, h *heldPersonService, slug string) madeOnSite {
	t.Helper()
	m := madeOnSite{domain: slug + "." + h.person.Domain, pin: h.person.Person.RegistryURL, keys: map[string]ed25519.PrivateKey{}}
	m.registry = awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), h.resolver)
	if err := m.registry.Resolver.TrustRegistryOrigin(m.pin); err != nil {
		t.Fatal(err)
	}
	controller := newKey(t)
	registerHostedNamespace(t, w.stack, m.pin, m.domain, controller, h.person.NamespaceKey)
	h.memberships = map[string]string{}
	for _, team := range []string{"admin", orgcreate.MainTeam} {
		m.keys[team] = newKey(t)
		if _, err := standingregistry.CreateTeam(ctx, h.resolver, m.pin, m.domain, team, "", didOf(m.keys[team]), controller); err != nil {
			t.Fatalf("the service creates %s:%s: %v", team, m.domain, err)
		}
		certificate := m.certify(t, team, m.keys[team], h)
		if err := m.registry.RegisterCertificate(ctx, m.pin, m.domain, team, certificate, m.keys[team]); err != nil {
			t.Fatalf("the service registers the person's certificate of %s: %v", team, err)
		}
		h.memberships[awid.BuildTeamID(m.domain, team)] = encodedCertificate(t, certificate)
	}
	h.organizations = []map[string]any{siteOrganization(h, slug)}
	return m
}

// certify signs the held person's certificate of team with key.
func (m madeOnSite) certify(t *testing.T, team string, key ed25519.PrivateKey, h *heldPersonService) *awid.TeamCertificate {
	t.Helper()
	certificate, err := awid.SignTeamCertificate(key, awid.TeamCertificateFields{
		Team: awid.BuildTeamID(m.domain, team), MemberDIDKey: h.person.Person.DIDKey, MemberDIDAW: h.person.Person.StableID,
		Alias: "bea", IdentityScope: "global",
	})
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func encodedCertificate(t *testing.T, certificate *awid.TeamCertificate) string {
	t.Helper()
	encoded, err := awid.EncodeTeamCertificateHeader(certificate)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// A person who made their organization on the site gives it a directory on
// their computer with the command status names, `aweb org create NAME`: the
// organization, its teams and their own current certificate of each are
// read at its registry, and the directory gets the aweb-org.yaml a creation
// writes, so `aweb spawn` works there. What the service says is checked,
// never taken: a certificate that is not theirs, or one the registry does
// not hold, writes nothing. A directory that already holds other settings
// keeps them (person-model build plan, C5).
func TestOrgCreateGivesAnOrganizationMadeOnTheSiteItsDirectory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	h := &heldPersonService{t: t, person: w.person, resolver: teamServiceResolver}
	signInHeld(t, ctx, h)
	m := makeOnSite(t, ctx, w, h, "acme")
	main, admin := awid.BuildTeamID(m.domain, orgcreate.MainTeam), awid.BuildTeamID(m.domain, "admin")
	create := func(directory string) (int, string) {
		t.Helper()
		t.Chdir(directory)
		var stdout, stderr bytes.Buffer
		exit := runCLI([]string{"org", "create", "acme"}, &stdout, &stderr)
		return exit, stdout.String() + stderr.String()
	}
	settings := func(directory string) string {
		t.Helper()
		held, err := os.ReadFile(filepath.Join(directory, "aweb-org.yaml"))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return string(held)
	}

	// The service hands over the admin certificate as the first team's.
	theirs := h.memberships[main]
	h.memberships[main] = h.memberships[admin]
	refused := canonicalDir(t)
	if exit, said := create(refused); exit == 0 || !strings.Contains(said, "is not your certificate of "+main) || settings(refused) != "" {
		t.Fatalf("a certificate of another team: exit %d, settings %q\n%s", exit, settings(refused), said)
	}
	// It hands over one the registry does not hold, under a key that is
	// not the team's.
	h.memberships[main] = encodedCertificate(t, m.certify(t, orgcreate.MainTeam, newKey(t), h))
	if exit, said := create(refused); exit == 0 || settings(refused) != "" {
		t.Fatalf("a certificate the registry does not hold: exit %d, settings %q\n%s", exit, settings(refused), said)
	}
	h.memberships[main] = theirs

	// A directory with other settings keeps them.
	other := canonicalDir(t)
	if err := os.WriteFile(filepath.Join(other, "aweb-org.yaml"), []byte("organization: other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if exit, said := create(other); exit == 0 || settings(other) != "organization: other\n" {
		t.Fatalf("a directory with other settings: exit %d, settings %q\n%s", exit, settings(other), said)
	}

	directory := canonicalDir(t)
	exit, said := create(directory)
	want := "acme is ready, at " + m.domain + ". Its settings are in aweb-org.yaml, in this directory.\n" +
		"\nNext, so your agents can run on this computer:\n\n  aweb machine add\n" +
		"\nThen start your first one:\n\n  aweb spawn " + orgcreate.FirstSoul + "\n"
	if exit != 0 || said != want {
		t.Fatalf("aweb org create acme: exit %d\n%s\nwant\n%s", exit, said, want)
	}
	if got := settings(directory); got != string(orgcreate.Definition("acme", m.domain, true)) {
		t.Fatalf("the directory's settings:\n%s", got)
	}
	// The same command again changes nothing and says the same.
	if exit, again := create(directory); exit != 0 || again != want {
		t.Fatalf("aweb org create acme again: exit %d\n%s", exit, again)
	}
}
