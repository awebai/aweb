package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

func TestIDAddressRecordUsesTheAssignedNamespaceAndSignedTeamService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	observed := registryRequests{receipts: filepath.Join(canonicalDir(t), "requests.jsonl")}
	w := newFoundedWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+observed.receipts)
	resolver, service := w.stack.TXTResolver(), w.stack.ServerURL
	team, teamID := "main", awid.BuildTeamID(w.domain, "main")
	source := founderTeamController(w.home, resolver)
	controller, _, closeController, err := source(ctx, w.domain, team)
	if err != nil {
		t.Fatal(err)
	}
	registerTeamService(t, service, teamID, controller.key)
	record := awid.NewTeamServerRecord(teamID, didOf(controller.key), service, time.Now())
	signed, err := awid.SignTeamServerRecord(controller.key, record)
	if err != nil {
		closeController()
		t.Fatal(err)
	}
	_, err = controller.registry.PublishTeamServerRecord(ctx, w.pin, w.domain, team, record, signed)
	closeController()
	if err != nil {
		t.Fatal(err)
	}

	// The founding's person and resident use the named registry, rather than
	// the fixture's additional loopback registry.
	owner := w.person
	owner.Stack.RegistryURL = w.pin
	resident, subject, imported := owner.machineUnderPerson(t, ctx)
	self, err := selectStandingIdentity(resident, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if imported.ID != subject || imported.Registration != "registered" || self.record.Address != "" {
		t.Fatalf("expected a registered resident without an address, got %+v", imported)
	}
	addressDomain := w.person.Domain
	registry := awid.NewAWIDRegistryClient(w.stack.RegistryHTTPClient(t), resolver)
	if err := registry.TrustRegistryOrigin(w.pin); err != nil {
		t.Fatal(err)
	}
	assigned, err := registry.RegisterAddressAt(ctx, w.pin, addressDomain, "resident", subject, self.record.DID, w.person.NamespaceKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.RegisterAddressAt(ctx, w.pin, addressDomain, "crossed", w.person.Person.StableID, w.person.Person.DIDKey, w.person.NamespaceKey); err != nil {
		t.Fatal(err)
	}
	address := addressDomain + "/resident"
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := []string{clientZoneEnv + "=" + w.stack.zoneAddress()}
	run := func(args ...string) awebRun {
		return runAweb(t, ctx, client, w.directory, service, env, args...)
	}
	readAddress := func(home, subject, address, team, endpoint string) awebRun {
		return run("--identity-home", home, "id", "address", "record", "--address", address,
			"--subject-id", subject, "--team", team, "--namespace", w.domain, "--service", endpoint, "--json")
	}
	observed.receiving(t)
	assertReadOnly := func(before int) {
		t.Helper()
		for _, request := range observed.since(t, before) {
			if !strings.HasPrefix(request, "GET ") && request != statusRead {
				t.Fatalf("address recording sent a registry mutation: %s", request)
			}
		}
	}
	refuse := func(t *testing.T, result awebRun, diagnostic string) {
		t.Helper()
		if result.exit == 0 || !strings.Contains(string(result.stdout)+string(result.stderr), diagnostic) {
			t.Fatalf("want refusal %q, exit %d\nstdout: %s\nstderr: %s", diagnostic, result.exit, result.stdout, result.stderr)
		}
	}
	before := homeFiles(t, resident.Root)
	mark := len(observed.since(t, 0))
	t.Log("address record refuses an assigned address while namespace delivery is unset")
	refuse(t, readAddress(resident.Root, subject, address, team, service), "the current address, subject key and delivery")
	wantUnchanged(t, resident.Root, before)
	assertReadOnly(mark)

	_, origin, err := awid.CanonicalTeamServerURL(service)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.UpdateNamespaceDeliveryOriginAt(ctx, w.pin, addressDomain, w.person.NamespaceKey, origin); err != nil {
		t.Fatal(err)
	}
	mark = len(observed.since(t, 0))
	for _, test := range []struct{ name, id, address, team, service, diagnostic string }{
		{"crossed address", subject, addressDomain + "/crossed", team, service, "the current address, subject key and delivery"},
		{"crossed subject", w.person.Person.StableID, address, team, service, "the registered addressed agent's own standing identity"},
		{"unavailable address", subject, addressDomain + "/unassigned", team, service, "read back the agent's address"},
		{"crossed origin", subject, address, team, "http://localhost:1/api", "the current address, subject key and delivery"},
		{"crossed mount at the same origin", subject, address, team, origin + "/other", "signed service base"},
		{"unavailable service", subject, address, "admin", service, "server record"},
	} {
		t.Run(test.name, func(t *testing.T) {
			refuse(t, readAddress(resident.Root, test.id, test.address, test.team, test.service), test.diagnostic)
			wantUnchanged(t, resident.Root, before)
		})
	}
	refuse(t, run("id", "address", "record", "--address", address, "--subject-id", subject,
		"--team", team, "--namespace", w.domain, "--service", service, "--json"), "explicit --identity-home")
	exchange := filepath.Join(awconfig.IdentityRequestsDir(resident.Root), imported.RequestID+".json")
	heldExchange := filepath.Join(canonicalDir(t), "original-exchange.json")
	if err := os.Rename(exchange, heldExchange); err != nil {
		t.Fatal(err)
	}
	withoutExchange := homeFiles(t, resident.Root)
	refuse(t, readAddress(resident.Root, subject, address, team, service), "no completed exchange for its original registered leaf")
	wantUnchanged(t, resident.Root, withoutExchange)
	if err := os.Rename(heldExchange, exchange); err != nil {
		t.Fatal(err)
	}
	wantUnchanged(t, resident.Root, before)
	assertReadOnly(mark)

	for _, wantStatus := range []string{"recorded", "unchanged"} {
		var out recordAddressOutput
		result := readAddress(resident.Root, subject, address, team, service)
		if err := json.Unmarshal(result.stdout, &out); err != nil || result.exit != 0 || out.Status != wantStatus ||
			out.Address != address || out.AddressID != assigned.AddressID || out.SubjectID != subject || out.CurrentDIDKey != self.record.DID ||
			out.OwnerID != w.person.Person.StableID || out.OwnerIssuer != w.person.Domain || out.AddressRegistry != w.pin ||
			out.TeamID != teamID || out.ServiceURL != service || out.DeliveryOrigin != origin {
			t.Fatalf("address readback exit %d\nstdout: %s\nstderr: %s (%v)", result.exit, result.stdout, result.stderr, err)
		}
		if wantStatus == "recorded" {
			stored, err := selectStandingIdentity(resident, resolver)
			want := *self.record
			want.Address = address
			if err != nil || !reflect.DeepEqual(stored.record, &want) {
				t.Fatalf("address record changed another identity field: %v", err)
			}
			before["identity.yaml"] = homeFiles(t, resident.Root)["identity.yaml"]
		}
		wantUnchanged(t, resident.Root, before)
	}
	refuse(t, readAddress(resident.Root, subject, addressDomain+"/crossed", team, service), "already records a different address")
	wantUnchanged(t, resident.Root, before)
	assertReadOnly(mark)

	if _, err := registry.UpdateNamespaceDeliveryOriginAt(ctx, w.pin, addressDomain, w.person.NamespaceKey, "http://localhost:1"); err != nil {
		t.Fatal(err)
	}
	refuse(t, readAddress(resident.Root, subject, address, team, service), "the current address, subject key and delivery")
	wantUnchanged(t, resident.Root, before)
	if _, err := registry.UpdateNamespaceDeliveryOriginAt(ctx, w.pin, addressDomain, w.person.NamespaceKey, origin); err != nil {
		t.Fatal(err)
	}

	// With its verified address recorded, the same resident can use an exact
	// membership, connect and export. Pilot's fixed invitation is a separate
	// HTTP fixture using this same native command path.
	member, err := addTeamMember(ctx, teamAddMemberRequest{Team: team, Namespace: w.domain, Member: address}, resolver, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamFetchCert(ctx, resident, w.domain, team, member.CertificateID, false, resolver); err != nil {
		t.Fatal(err)
	}
	var workspace string
	var handback string
	exports := filepath.Join(canonicalDir(t), "handbacks")
	if err := os.Mkdir(exports, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, filename := range []string{"first.json", "repeat.json"} {
		connected := run("--identity-home", resident.Root, "workspace", "connect", "--team", teamID, "--service", service, "--json")
		var connection connectOutput
		if err := json.Unmarshal(connected.stdout, &connection); err != nil || connected.exit != 0 || connection.Address != address ||
			connection.StableID != subject || connection.TeamID != teamID || connection.AwebURL != service || connection.WorkspaceID == "" ||
			(workspace != "" && connection.WorkspaceID != workspace) {
			t.Fatalf("connect exit %d\nstdout: %s\nstderr: %s (%v)", connected.exit, connected.stdout, connected.stderr, err)
		}
		workspace = connection.WorkspaceID
		artifact := filepath.Join(exports, filename)
		exported := run("--identity-home", resident.Root, "id", "team", "fetch-cert", "--namespace", w.domain, "--team", team,
			"--cert-id", member.CertificateID, "--subject-id", subject, "--export", artifact, "--json")
		if exported.exit != 0 {
			t.Fatalf("export exit %d\nstdout: %s\nstderr: %s", exported.exit, exported.stdout, exported.stderr)
		}
		contents := string(mustRead(t, artifact))
		if handback != "" && contents != handback {
			t.Fatal("subject export retry changed the existing membership evidence")
		}
		handback = contents
	}
	t.Logf("recorded=%s owner=%s owner_issuer=%s address_id=%s team=%s service=%s delivery=%s certificate=%s workspace=%s",
		address, w.person.Person.StableID, w.person.Domain, assigned.AddressID, teamID, service, origin, member.CertificateID, workspace)
}
