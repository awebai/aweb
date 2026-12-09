package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

func seatBindingTestDIDKey(t *testing.T) (string, string) {
	t.Helper()
	pub, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return awid.ComputeDIDKey(pub), awid.ComputeStableID(pub)
}

// seatBindingTestBinding is a complete r4 Binding as a JSON object.
func seatBindingTestBinding(t *testing.T) map[string]any {
	t.Helper()
	machineKey, machineID := seatBindingTestDIDKey(t)
	_, personID := seatBindingTestDIDKey(t)
	root := t.TempDir()
	hash := strings.Repeat("a", 64)
	return map[string]any{
		"binding_id":    "0b6f0f5e-6a0e-4c4b-9a52-2c3a4f1b7d10",
		"client":        map[string]any{"path": filepath.Join(root, "bin", "aweb"), "sha256": hash, "edition": "standing", "integration_contract": 1},
		"instance_home": filepath.Join(root, "instance"),
		"seat_home":     filepath.Join(root, "instance", "seat"),
		"issuer": map[string]any{
			"identity_home": filepath.Join(root, "machine"), "id": machineID, "domain": "person.example",
			"registry_url": "https://registry.person.example", "did_key": machineKey,
		},
		"person":     personID,
		"enrollment": map[string]any{"path": filepath.Join(root, "enrollment.json"), "sha256": hash},
		"team": map[string]any{
			"id": "cohort:new.example", "namespace": "new.example", "name": "cohort",
			"registry_url": "https://registry.new.example", "reader_home": filepath.Join(root, "reader"),
			"admission_home": filepath.Join(root, "admission"), "service_origin": "https://app.new.example",
			"api_base": "https://app.new.example/api",
			"delivery": map[string]any{"mode": "session", "runtime_owner": "external-session", "primary_identity_home": filepath.Join(root, "instance", "seat")},
		},
		"soul": map[string]any{"id": "aweb/agent", "resolution_revision": "rev-1"},
	}
}

func seatBindingTestSurface() map[string]any {
	return map[string]any{"name": "standing-seat-binding", "version": 1}
}

func seatBindingTestResolve(t *testing.T) map[string]any {
	t.Helper()
	expected := seatBindingTestBinding(t)
	expected["issuer"].(map[string]any)["did_key"] = nil
	return map[string]any{"surface": seatBindingTestSurface(), "mode": "resolve", "expected": expected}
}

func seatBindingTestCreate(t *testing.T) map[string]any {
	t.Helper()
	return map[string]any{
		"surface": seatBindingTestSurface(), "mode": "check", "stage": "before_create",
		"binding":    seatBindingTestBinding(t),
		"membership": map[string]any{"path": filepath.Join(t.TempDir(), "membership.json"), "sha256": strings.Repeat("b", 64)},
	}
}

// writeSeatBindingFile writes raw as the operator's own private file.
func writeSeatBindingFile(t *testing.T, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "expected-binding.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeSeatBindingJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return writeSeatBindingFile(t, raw)
}

func requireSeatBindingInputRefusal(t *testing.T, err error) {
	t.Helper()
	var refused *refusal
	if !errors.As(err, &refused) || refused.code != codeSeatBindingInput || refused.exit != 2 {
		t.Fatalf("got %v, want a %s refusal with exit 2", err, codeSeatBindingInput)
	}
}

func TestReadSeatBindingInputAcceptsAResolveWithAnOpenMachineKey(t *testing.T) {
	input, err := readSeatBindingInput(writeSeatBindingJSON(t, seatBindingTestResolve(t)))
	if err != nil {
		t.Fatal(err)
	}
	if input.mode != "resolve" || input.binding.Issuer.DIDKey != "" || input.binding.Team.ID != "cohort:new.example" {
		t.Fatalf("parsed %+v", input)
	}
}

// A binding with no reader home is read by its bound person, at the domain
// the person's chain is held to: the issuer's.
func TestReadSeatBindingInputReadsTheTeamAsThePersonWithoutAReaderHome(t *testing.T) {
	v := seatBindingTestCreate(t)
	binding := v["binding"].(map[string]any)
	binding["team"].(map[string]any)["reader_home"] = nil
	input, err := readSeatBindingInput(writeSeatBindingJSON(t, v))
	if err != nil {
		t.Fatal(err)
	}
	team := input.binding.Team
	if team.ReaderHome != "" || team.ReaderPerson != binding["person"] || team.ReaderDomain != binding["issuer"].(map[string]any)["domain"] {
		t.Fatalf("parsed team %+v", team)
	}
}

func TestReadSeatBindingInputAcceptsABeforeCreateCheckWithItsMembership(t *testing.T) {
	value := seatBindingTestCreate(t)
	input, err := readSeatBindingInput(writeSeatBindingJSON(t, value))
	if err != nil {
		t.Fatal(err)
	}
	if input.stage != "before_create" || input.membership == nil || input.membership.SHA256 != strings.Repeat("b", 64) || input.binding.Issuer.DIDKey == "" {
		t.Fatalf("parsed %+v", input)
	}
}

func seatBindingTestIssue(t *testing.T) map[string]any {
	t.Helper()
	v := seatBindingTestCreate(t)
	v["stage"] = "before_issue"
	v["seat"] = map[string]any{"did_key": v["binding"].(map[string]any)["issuer"].(map[string]any)["did_key"]}
	return v
}

func seatBindingTestActivation(t *testing.T) map[string]any {
	t.Helper()
	v := seatBindingTestIssue(t)
	v["stage"] = "before_activation"
	delete(v, "membership")
	key := v["seat"].(map[string]any)["did_key"]
	v["admission"] = map[string]any{
		"team_id": "crew:example.test", "registry_url": "https://registry.example.test", "member_did_key": key,
		"certificate_id": "0d3c2b1a-4f5e-4a6b-8c7d-9e0f1a2b3c4d", "certificate_sha256": strings.Repeat("c", 64),
		"owner_receipt": map[string]any{"path": "/receipts/admit.json", "sha256": strings.Repeat("d", 64)},
	}
	return v
}

func TestReadSeatBindingInputAcceptsABeforeActivationCheckWithItsAdmission(t *testing.T) {
	v := seatBindingTestActivation(t)
	input, err := readSeatBindingInput(writeSeatBindingJSON(t, v))
	if err != nil {
		t.Fatal(err)
	}
	if input.stage != "before_activation" || input.seat == nil || input.membership != nil || input.admission == nil ||
		input.admission.CertificateID != "0d3c2b1a-4f5e-4a6b-8c7d-9e0f1a2b3c4d" || input.admission.OwnerReceipt.Path != "/receipts/admit.json" {
		t.Fatalf("input %+v admission %+v", input, input.admission)
	}
	for name, change := range map[string]func(map[string]any){
		"a membership": func(v map[string]any) {
			v["membership"] = map[string]any{"path": "/m.json", "sha256": strings.Repeat("b", 64)}
		},
		"no admission":           func(v map[string]any) { delete(v, "admission") },
		"no owner receipt":       func(v map[string]any) { delete(v["admission"].(map[string]any), "owner_receipt") },
		"an admission member":    func(v map[string]any) { v["admission"].(map[string]any)["status"] = "admitted" },
		"a digest that is short": func(v map[string]any) { v["admission"].(map[string]any)["certificate_sha256"] = "c" },
	} {
		t.Run(name, func(t *testing.T) {
			v := seatBindingTestActivation(t)
			change(v)
			_, err := readSeatBindingInput(writeSeatBindingJSON(t, v))
			requireSeatBindingInputRefusal(t, err)
		})
	}
}

func TestReadSeatBindingInputAcceptsABeforeAdmissionCheckWithItsSeat(t *testing.T) {
	v := seatBindingTestIssue(t)
	v["stage"] = "before_admission"
	input, err := readSeatBindingInput(writeSeatBindingJSON(t, v))
	if err != nil {
		t.Fatal(err)
	}
	if input.stage != "before_admission" || input.seat == nil || input.seat.DIDKey != v["seat"].(map[string]any)["did_key"] || input.membership == nil {
		t.Fatalf("input %+v", input)
	}
}

func TestReadSeatBindingInputAcceptsABeforeIssueCheckWithItsSeat(t *testing.T) {
	v := seatBindingTestIssue(t)
	input, err := readSeatBindingInput(writeSeatBindingJSON(t, v))
	if err != nil {
		t.Fatal(err)
	}
	if input.stage != "before_issue" || input.seat == nil || input.seat.DIDKey != v["seat"].(map[string]any)["did_key"] || input.membership == nil {
		t.Fatalf("input %+v", input)
	}
	for name, change := range map[string]func(map[string]any){
		"no seat":               func(v map[string]any) { delete(v, "seat") },
		"a null seat":           func(v map[string]any) { v["seat"] = nil },
		"a seat that is no key": func(v map[string]any) { v["seat"] = map[string]any{"did_key": "did:aw:x"} },
		"a seat member outside": func(v map[string]any) { v["seat"].(map[string]any)["id"] = "x" },
		"no membership":         func(v map[string]any) { delete(v, "membership") },
	} {
		t.Run(name, func(t *testing.T) {
			v := seatBindingTestIssue(t)
			change(v)
			_, err := readSeatBindingInput(writeSeatBindingJSON(t, v))
			requireSeatBindingInputRefusal(t, err)
		})
	}
}

func TestReadSeatBindingInputRefusesShapesOutsideTheContract(t *testing.T) {
	cases := map[string]func(t *testing.T) any{
		"extra member": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["extra"] = true
			return v
		},
		"missing membership": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			delete(v, "membership")
			return v
		},
		"membership in resolve": func(t *testing.T) any {
			v := seatBindingTestResolve(t)
			v["membership"] = map[string]any{"path": "/m.json", "sha256": strings.Repeat("b", 64)}
			return v
		},
		"extra binding member": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["membership"] = "x"
			return v
		},
		"missing team member": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			delete(v["binding"].(map[string]any)["team"].(map[string]any), "reader_home")
			return v
		},
		"null machine key in check": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["issuer"].(map[string]any)["did_key"] = nil
			return v
		},
		"other surface": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["surface"] = map[string]any{"name": "standing-seat-binding", "version": 2}
			return v
		},
		"unknown mode": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["mode"] = "lease"
			return v
		},
		"unknown stage": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["stage"] = "before_everything"
			return v
		},
		"string for an object": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["soul"] = "aweb/agent"
			return v
		},
		"relative path": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["seat_home"] = "instance/seat"
			return v
		},
		"uppercase hash": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["membership"].(map[string]any)["sha256"] = strings.Repeat("B", 64)
			return v
		},
		"uppercase binding id": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["binding_id"] = "0B6F0F5E-6A0E-4C4B-9A52-2C3A4F1B7D10"
			return v
		},
		"person is not a registered ID": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["person"] = "person@person.example"
			return v
		},
		"team id not its namespace and name": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["team"].(map[string]any)["id"] = "other:new.example"
			return v
		},
		"registry url with a path": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["team"].(map[string]any)["registry_url"] = "https://registry.new.example/v1"
			return v
		},
		"service origin not the api base's": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["team"].(map[string]any)["service_origin"] = "https://other.new.example"
			return v
		},
		"delivery pair crossed": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["team"].(map[string]any)["delivery"].(map[string]any)["runtime_owner"] = "native-pi"
			return v
		},
		"delivery home not the seat home": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["team"].(map[string]any)["delivery"].(map[string]any)["primary_identity_home"] = "/elsewhere"
			return v
		},
		"fractional contract": func(t *testing.T) any {
			v := seatBindingTestCreate(t)
			v["binding"].(map[string]any)["client"].(map[string]any)["integration_contract"] = 1.5
			return v
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := readSeatBindingInput(writeSeatBindingJSON(t, build(t)))
			requireSeatBindingInputRefusal(t, err)
		})
	}
}

func TestReadSeatBindingInputRefusesBytesOutsideStrictJSON(t *testing.T) {
	valid, err := json.Marshal(seatBindingTestCreate(t))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"duplicate member":  append([]byte(`{"mode":"check",`), valid[1:]...),
		"trailing document": append(append([]byte{}, valid...), []byte(` {}`)...),
		"invalid utf-8":     []byte("{\"mode\":\"\xff\"}"),
		"control character": []byte("{\"mode\":\"che\\u0001ck\"}"),
		"not an object":     []byte(`["check"]`),
		"oversized":         append(append([]byte{}, valid...), bytes.Repeat([]byte(" "), seatBindingInputMaxBytes)...),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := readSeatBindingInput(writeSeatBindingFile(t, raw))
			requireSeatBindingInputRefusal(t, err)
		})
	}
}

func TestReadSeatBindingInputRefusesFilesOutsideItsPolicy(t *testing.T) {
	raw, err := json.Marshal(seatBindingTestCreate(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("symlink", func(t *testing.T) {
		target := writeSeatBindingFile(t, raw)
		link := filepath.Join(t.TempDir(), "link.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := readSeatBindingInput(link)
		requireSeatBindingInputRefusal(t, err)
	})
	t.Run("group writable", func(t *testing.T) {
		path := writeSeatBindingFile(t, raw)
		if err := os.Chmod(path, 0o620); err != nil {
			t.Fatal(err)
		}
		_, err := readSeatBindingInput(path)
		requireSeatBindingInputRefusal(t, err)
	})
	t.Run("other writable", func(t *testing.T) {
		path := writeSeatBindingFile(t, raw)
		if err := os.Chmod(path, 0o602); err != nil {
			t.Fatal(err)
		}
		_, err := readSeatBindingInput(path)
		requireSeatBindingInputRefusal(t, err)
	})
	t.Run("directory", func(t *testing.T) {
		_, err := readSeatBindingInput(t.TempDir())
		requireSeatBindingInputRefusal(t, err)
	})
	t.Run("relative path", func(t *testing.T) {
		_, err := readSeatBindingInput("expected-binding.json")
		requireSeatBindingInputRefusal(t, err)
	})
	t.Run("missing", func(t *testing.T) {
		_, err := readSeatBindingInput(filepath.Join(t.TempDir(), "absent.json"))
		requireSeatBindingInputRefusal(t, err)
	})
}

func TestParseSeatBindingObjectBoundsNesting(t *testing.T) {
	nested := func(depth int) []byte {
		return []byte(strings.Repeat(`{"a":`, depth-1) + `{}` + strings.Repeat(`}`, depth-1))
	}
	if _, err := parseSeatBindingObject(nested(seatBindingMaxDepth), "the expected-binding file"); err != nil {
		t.Fatalf("depth %d refused: %v", seatBindingMaxDepth, err)
	}
	_, err := parseSeatBindingObject(nested(seatBindingMaxDepth+1), "the expected-binding file")
	requireSeatBindingInputRefusal(t, err)
}

// api_base follows the team server URL rule set-server signs with
// (awid.CanonicalTeamServerURL): https, or plain http on a loopback host.
func TestReadSeatBindingInputHoldsAPIBaseToTheTeamServerURLRule(t *testing.T) {
	withAPIBase := func(t *testing.T, apiBase, origin string) string {
		value := seatBindingTestCreate(t)
		team := value["binding"].(map[string]any)["team"].(map[string]any)
		team["api_base"], team["service_origin"] = apiBase, origin
		return writeSeatBindingJSON(t, value)
	}
	input, err := readSeatBindingInput(withAPIBase(t, "http://127.0.0.1:8123/api", "http://127.0.0.1:8123"))
	if err != nil || input.binding.Team.APIBase != "http://127.0.0.1:8123/api" {
		t.Fatalf("a loopback http api_base: %+v (%v)", input.binding.Team, err)
	}
	for name, base := range map[string][2]string{
		"plain http off loopback": {"http://app.new.example/api", "http://app.new.example"},
		"a trailing slash":        {"https://app.new.example/api/", "https://app.new.example"},
		"a default port":          {"https://app.new.example:443/api", "https://app.new.example"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := readSeatBindingInput(withAPIBase(t, base[0], base[1]))
			requireSeatBindingInputRefusal(t, err)
		})
	}
}
