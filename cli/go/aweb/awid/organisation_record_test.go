package awid

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// organisationRecordVector is a record signed by the Python SDK's
// awid.organisation_record (docs/awid-sot.md, "Organisation record wire").
type organisationRecordVector struct {
	ControllerSeedHex string         `json:"controller_seed_hex"`
	ControllerDIDKey  string         `json:"controller_did_key"`
	Domain            string         `json:"domain"`
	RegistryOrigin    string         `json:"registry_origin"`
	SigningBytesHex   string         `json:"signing_bytes_hex"`
	Signed            map[string]any `json:"signed"`
}

func loadOrganisationRecordVector(t *testing.T) organisationRecordVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/organisation-record-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var vector organisationRecordVector
	if err := decoder.Decode(&vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

func (v organisationRecordVector) record() map[string]any {
	return v.Signed["record"].(map[string]any)
}

func (v organisationRecordVector) key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed, err := hex.DecodeString(v.ControllerSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// mutated is a deep copy of the vector's record with change applied.
func (v organisationRecordVector) mutated(t *testing.T, change func(map[string]any)) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v.record())
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var record map[string]any
	if err := decoder.Decode(&record); err != nil {
		t.Fatal(err)
	}
	change(record)
	return record
}

func TestOrganisationRecordSigningBytesMatchThePythonWire(t *testing.T) {
	v := loadOrganisationRecordVector(t)
	got, err := OrganisationRecordSigningBytes(v.record(), v.Domain)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != v.SigningBytesHex {
		t.Fatalf("signing bytes\n got %x\nwant %s", got, v.SigningBytesHex)
	}
	signed, err := SignOrganisationRecord(v.record(), v.Domain, v.key(t))
	if err != nil {
		t.Fatal(err)
	}
	if signed["signature"] != v.Signed["signature"] {
		t.Fatalf("signature %v, want the Python SDK's %v", signed["signature"], v.Signed["signature"])
	}
}

func TestOrganisationRecordVerifiesUnderTheSelectedOriginAndController(t *testing.T) {
	v := loadOrganisationRecordVector(t)
	record, err := VerifyOrganisationRecord(v.Signed, v.Domain, v.RegistryOrigin, v.ControllerDIDKey)
	if err != nil {
		t.Fatal(err)
	}
	if record["definition_commit"] != v.record()["definition_commit"] {
		t.Fatalf("verified record %v", record)
	}

	other := ComputeDIDKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey))
	for name, check := range map[string]func() error{
		"another controller": func() error {
			_, err := VerifyOrganisationRecord(v.Signed, v.Domain, v.RegistryOrigin, other)
			return err
		},
		"another registry": func() error {
			_, err := VerifyOrganisationRecord(v.Signed, v.Domain, "https://registry.elsewhere.example", v.ControllerDIDKey)
			return err
		},
		"another domain": func() error {
			_, err := VerifyOrganisationRecord(v.Signed, "elsewhere.example", v.RegistryOrigin, v.ControllerDIDKey)
			return err
		},
		"a changed record": func() error {
			changed := v.mutated(t, func(r map[string]any) { r["definition_commit"] = "fedcba9876543210fedcba9876543210fedcba98" })
			_, err := VerifyOrganisationRecord(map[string]any{"record": changed, "signature": v.Signed["signature"]}, v.Domain, v.RegistryOrigin, v.ControllerDIDKey)
			return err
		},
		"a padded signature": func() error {
			_, err := VerifyOrganisationRecord(map[string]any{"record": v.record(), "signature": v.Signed["signature"].(string) + "=="}, v.Domain, v.RegistryOrigin, v.ControllerDIDKey)
			return err
		},
		"an extra member": func() error {
			_, err := VerifyOrganisationRecord(map[string]any{"record": v.record(), "signature": v.Signed["signature"], "extra": true}, v.Domain, v.RegistryOrigin, v.ControllerDIDKey)
			return err
		},
	} {
		if check() == nil {
			t.Errorf("%s verified", name)
		}
	}
}

func TestOrganisationRecordValidationFollowsTheWire(t *testing.T) {
	v := loadOrganisationRecordVector(t)
	team := func(r map[string]any, i int) map[string]any { return r["teams"].([]any)[i].(map[string]any) }
	refused := map[string]func(map[string]any){
		"people":                 func(r map[string]any) { r["admitted_people"] = []any{} },
		"team people":            func(r map[string]any) { team(r, 1)["people"] = []any{} },
		"version 2":              func(r map[string]any) { r["v"] = json.Number("2") },
		"version as a string":    func(r map[string]any) { r["v"] = "1" },
		"a non-canonical issuer": func(r map[string]any) { r["issuer"] = "https://registry.oats.example/" },
		"a short commit":         func(r map[string]any) { r["definition_commit"] = "0123456" },
		"a person rule string":   func(r map[string]any) { r["every_agent_answers_to_a_person"] = "true" },
		"an undeclared admin":    func(r map[string]any) { r["admin_team_id"] = "ops:oats.example" },
		"a team in another namespace": func(r map[string]any) {
			team(r, 1)["team_id"] = "release:other.example"
		},
		"a duplicate team":    func(r map[string]any) { team(r, 1)["team_id"] = "admin:oats.example" },
		"a bad machine id":    func(r map[string]any) { team(r, 1)["machine_ids"] = []any{"Release 1"} },
		"a duplicate machine": func(r map[string]any) { team(r, 1)["machine_ids"] = []any{"m", "m"} },
		"a one-segment operation": func(r map[string]any) {
			team(r, 1)["operations"] = []any{"rotate"}
		},
		"an operation held twice": func(r map[string]any) { team(r, 0)["operations"] = []any{"teams.rotate"} },
		"an agent that is a did:key": func(r map[string]any) {
			team(r, 1)["permanent_agents"] = []any{map[string]any{"did_aw": v.ControllerDIDKey}}
		},
		"an agent field beyond the wire": func(r map[string]any) {
			team(r, 1)["permanent_agents"].([]any)[0].(map[string]any)["soul"] = "x"
		},
	}
	for name, change := range refused {
		if _, err := OrganisationRecordSigningBytes(v.mutated(t, change), v.Domain); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	accepted := map[string]func(map[string]any){
		"a null commit": func(r map[string]any) { r["definition_commit"] = nil },
		"a 64-hex commit": func(r map[string]any) {
			r["definition_commit"] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		},
		"the person rule off": func(r map[string]any) { r["every_agent_answers_to_a_person"] = false },
		"an agent with no owner": func(r map[string]any) {
			delete(team(r, 1)["permanent_agents"].([]any)[0].(map[string]any), "owner_did_aw")
		},
	}
	for name, change := range accepted {
		if _, err := OrganisationRecordSigningBytes(v.mutated(t, change), v.Domain); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}
}
