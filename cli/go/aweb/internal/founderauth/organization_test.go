//go:build !windows

package founderauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

type refusingRegistryTransport struct{ calls *int }

func (t refusingRegistryTransport) RoundTrip(*http.Request) (*http.Response, error) {
	*t.calls++
	return nil, fmt.Errorf("registry request forbidden in this pre-authority control")
}

func coordinatesFor(t *testing.T, p *Profile) organisationCoordinates {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"domain": "acme.aweb.ai", "state": "active", "registry_origin": p.state.Registry, "namespace": map[string]any{"controller_did": p.Key(), "epoch": 1}, "admin_team_id": "admin:acme.aweb.ai", "first_admin": map[string]string{"did_aw": p.ID()}, "waiting_on": nil})
	if err != nil {
		t.Fatal(err)
	}
	var c organisationCoordinates
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestServiceActiveDoesNotReplaceIndependentOrganisationAuthority(t *testing.T) {
	requests := 0
	o := testOptions(t, "https://cloud.example.test")
	o.Resolver = dnsRecords{}
	o.RegistryClient = awid.NewAWIDRegistryClient(&http.Client{Transport: refusingRegistryTransport{&requests}}, o.Resolver)
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	coordinates := coordinatesFor(t, p)
	if err := p.checkCoordinates(coordinates, "acme.aweb.ai"); err != nil {
		t.Fatal("valid coordinate neighbor:", err)
	}
	original := &organisationOriginal{Version: 1, Domain: "acme.aweb.ai", Registry: p.state.Registry, CreatorID: p.ID(), CreatorKey: p.Key(), Accepted: true}
	if _, err := p.verifyOrganisation(context.Background(), coordinates, original); err == nil {
		t.Fatal("unsigned active state granted completion without DNS/registry evidence")
	}
	if requests != 0 || original.Certificate != nil || original.Record != nil {
		t.Fatal("missing independent authority reached a registry request or retained completion")
	}
	// Before the organisation is active the service may not have read who its
	// first admin is. That is nobody else, and a named one is this person.
	for _, state := range []string{"creating", "frozen"} {
		c := coordinatesFor(t, p)
		c.State, c.Namespace, c.AdminTeam, c.FirstAdmin.ID = state, nil, nil, nil
		if err := p.checkCoordinates(c, "acme.aweb.ai"); err != nil {
			t.Errorf("%s with no first admin yet: %v", state, err)
		}
		other := "did:aw:other"
		if c.FirstAdmin.ID = &other; p.checkCoordinates(c, "acme.aweb.ai") == nil {
			t.Errorf("%s with another first admin was accepted", state)
		}
	}
	for _, mode := range []string{"domain", "registry", "creator", "no_creator", "team", "unknown_state", "epoch", "missing_namespace"} {
		t.Run(mode, func(t *testing.T) {
			c := coordinatesFor(t, p)
			switch mode {
			case "domain":
				c.Domain = "other.aweb.ai"
			case "registry":
				c.Registry = "https://other.example.test"
			case "creator":
				other := "did:aw:other"
				c.FirstAdmin.ID = &other
			case "no_creator":
				c.FirstAdmin.ID = nil
			case "team":
				team := "builders:acme.aweb.ai"
				c.AdminTeam = &team
			case "unknown_state":
				c.State = "historically_active"
			case "epoch":
				c.Namespace.Epoch = 0
			case "missing_namespace":
				c.Namespace = nil
			}
			if err := p.checkCoordinates(c, "acme.aweb.ai"); err == nil {
				t.Fatal("crossed coordinates accepted:", mode)
			}
		})
	}
}

func TestOrganisationOriginalKeepsTheCreatorAndPriorAcceptance(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	original, err := p.loadOrganisation("acme.aweb.ai")
	if err != nil {
		t.Fatal(err)
	}
	original.Accepted = true
	if err := p.saveOrganisation(original); err != nil {
		t.Fatal(err)
	}
	p.Close()
	p, err = OpenExisting(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	kept, err := p.loadOrganisation("acme.aweb.ai")
	if err != nil || !kept.Accepted || kept.CreatorID != p.ID() || kept.CreatorKey != p.Key() {
		t.Fatalf("original changed: %+v %v", kept, err)
	}
	kept.CreatorID = "did:aw:other"
	if err := p.saveOrganisation(kept); err != nil {
		t.Fatal(err)
	}
	if _, err := p.loadOrganisation("acme.aweb.ai"); !isCode(err, "organisation_original_conflict") {
		t.Fatalf("different original selected: %v", err)
	}
}

func TestHostedCreationProofCannotBeDroppedOrBackdated(t *testing.T) {
	o := testOptions(t, "https://cloud.example.test")
	p, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	original, err := p.loadOrganisation("acme.aweb.ai")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.creationProof(original, false); err != nil {
		t.Fatal("default does not require independent proof:", err)
	}
	if err := p.creationProof(original, true); !isCode(err, "proof_unavailable") || !original.ProofRequested {
		t.Fatalf("unavailable proof was not retained: %v", err)
	}
	p.Close()
	p, err = OpenExisting(o)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	original, err = p.loadOrganisation("acme.aweb.ai")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.creationProof(original, false); !isCode(err, "proof_unavailable") {
		t.Fatalf("plain retry downgraded proof: %v", err)
	}
	late, err := p.loadOrganisation("late.aweb.ai")
	if err != nil {
		t.Fatal(err)
	}
	late.InstructionStarted = true
	if err := p.saveOrganisation(late); err != nil {
		t.Fatal(err)
	}
	if err := p.creationProof(late, true); !isCode(err, "creation_proof_too_late") || late.ProofRequested {
		t.Fatalf("backdated creation proof: %v", err)
	}
}

func TestFirstAdminCertificateCannotNameAnotherPrincipalOrScope(t *testing.T) {
	p, err := Open(testOptions(t, "https://cloud.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	pub, admin, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(admin)
	teamKey := awid.ComputeDIDKey(pub)
	for _, mode := range []string{"original", "other_person", "other_key", "other_team", "local_scope", "other_alias"} {
		t.Run(mode, func(t *testing.T) {
			fields := awid.TeamCertificateFields{Team: "admin:acme.aweb.ai", MemberDIDAW: p.ID(), MemberDIDKey: p.Key(), IdentityScope: "global", Alias: "creator"}
			switch mode {
			case "other_person":
				fields.MemberDIDAW = awid.ComputeStableID(pub)
			case "other_key":
				fields.MemberDIDKey = teamKey
			case "other_team":
				fields.Team = "builders:acme.aweb.ai"
			case "local_scope":
				fields.IdentityScope = "local"
			case "other_alias":
				fields.Alias = "later"
			}
			certificate, err := awid.SignTeamCertificate(admin, fields)
			if err != nil {
				t.Fatal(err)
			}
			err = p.checkCreatorCertificate(certificate, "admin:acme.aweb.ai", teamKey, "creator")
			if (err == nil) != (mode == "original") {
				t.Fatalf("%s: %v", mode, err)
			}
		})
	}
}
