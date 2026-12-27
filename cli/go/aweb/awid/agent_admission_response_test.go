package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Deliberately opaque field fixtures: this suite proves the closed wire
// decoder, not the validity of an identity/certificate or a real admission.
func admissionWireFixture(status string) map[string]any {
	return map[string]any{"status": status, "invite_id": "original-invite", "admission_id": "original-admission", "certificate_id": "original-certificate"}
}

func admittedWireFixture(scope string) map[string]any {
	m := admissionWireFixture("admitted")
	for key, value := range map[string]any{
		"team_id": "crew:example.test", "server_url": "https://service.example.test/mount/api",
		"subject_id": "original-subject", "subject_did_key": "original-proved-key",
		"identity_scope": scope, "team_cert": "unverified-public-certificate", "certificate_status": "active",
	} {
		m[key] = value
	}
	if scope == "local" {
		m["alias"] = "café <&>"
	} else {
		m["name"] = "original-name"
	}
	return m
}

func admissionJSON(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAgentAdmissionResponseClosedVariants(t *testing.T) {
	for _, scope := range []string{"local", "global"} {
		t.Run("active/"+scope, func(t *testing.T) {
			result, err := DecodeAgentAdmissionResponse(200, admissionJSON(t, admittedWireFixture(scope)))
			fields, claimed := result.AdmittedClaim()
			if err != nil || result.Kind() != AgentAdmissionAdmitted || !claimed || fields.CertificateID != "original-certificate" || fields.IdentityScope != scope {
				t.Fatalf("active claim: %v %v", result, err)
			}
			fields.CertificateID = "caller-replacement"
			if result.Fields().CertificateID != "original-certificate" {
				t.Fatal("snapshot mutation changed retained result")
			}
		})
	}
	for _, seconds := range []json.Number{"0", "18446744073709551615"} {
		m := admissionWireFixture("unsettled")
		m["retry_after_seconds"] = seconds
		result, err := DecodeAgentAdmissionResponse(202, admissionJSON(t, m))
		if err != nil || result.Kind() != AgentAdmissionUnsettled {
			t.Fatal("integer scheduling hint refused")
		}
		if _, admitted := result.AdmittedClaim(); admitted {
			t.Fatal("202 became an admitted claim")
		}
	}
	for _, code := range []string{"certificate_revoked", "team_key_rotated", "certificate_unregistered", "certificate_conflict"} {
		t.Run("not-current/"+code, func(t *testing.T) {
			m := admissionWireFixture("admitted_not_current")
			m["code"] = code
			result, err := DecodeAgentAdmissionResponse(409, admissionJSON(t, m))
			if err != nil || result.Kind() != AgentAdmissionNotCurrent || result.Fields().Code != code || result.Fields().CertificateID != "original-certificate" {
				t.Fatal("lost original non-current result")
			}
			if _, ok := result.AdmittedClaim(); ok {
				t.Fatal("historical result became active")
			}
		})
	}
	m := admissionWireFixture("unavailable")
	m["code"] = "evidence_unavailable"
	result, err := DecodeAgentAdmissionResponse(503, admissionJSON(t, m))
	if err != nil || result.Kind() != AgentAdmissionUnavailable || result.Fields().AdmissionID != "original-admission" {
		t.Fatal("post-slot outage lost original result")
	}
	for _, code := range []string{"starter_not_a_current_member", "future_gate_refusal"} {
		m := map[string]any{"status": "refused", "invite_id": "original-invite", "admission_id": "original-admission", "code": code}
		result, err := DecodeAgentAdmissionResponse(403, admissionJSON(t, m))
		if err != nil || result.Kind() != AgentAdmissionRefused || result.Fields().CertificateID != "" {
			t.Fatal("refusal became a recoverable certificate")
		}
		if _, ok := result.AdmittedClaim(); ok {
			t.Fatal("403 became admitted")
		}
	}
	for _, c := range []struct {
		status int
		code   string
	}{
		{400, "malformed"}, {401, "possession_unproved"}, {404, "invitation_unknown"},
		{409, "commitment_mismatch"}, {409, "invitation_already_accepted"}, {409, "team_not_in_service_custody"},
		{410, "invitation_expired"}, {410, "invitation_revoked"}, {503, "evidence_unavailable"},
	} {
		t.Run(fmt.Sprintf("pre-slot/%d/%s", c.status, c.code), func(t *testing.T) {
			result, err := DecodeAgentAdmissionResponse(c.status, admissionJSON(t, map[string]any{"code": c.code}))
			if err != nil || result.Kind() != AgentAdmissionCodeOnly || result.Fields().AdmissionID != "" || result.Fields().CertificateID != "" {
				t.Fatal("pre-slot refusal exposed another result")
			}
			if _, ok := result.AdmittedClaim(); ok {
				t.Fatal("pre-slot refusal became admitted")
			}
		})
	}
	var zero AgentAdmissionResponse
	if _, ok := zero.AdmittedClaim(); ok || zero.Kind() != AgentAdmissionInvalid || zero.Fields() != (AgentAdmissionResponseFields{}) {
		t.Fatal("zero result grants a claim")
	}
}

func TestAgentAdmissionResponseRejectsEveryMissingOrMistypedActiveField(t *testing.T) {
	for key := range admittedWireFixture("local") {
		for _, fault := range []string{"missing", "null", "boolean", "number", "empty", "object", "array"} {
			t.Run(key+"/"+fault, func(t *testing.T) {
				m := admittedWireFixture("local")
				switch fault {
				case "missing":
					delete(m, key)
				case "null":
					m[key] = nil
				case "boolean":
					m[key] = true
				case "number":
					m[key] = 7
				case "empty":
					m[key] = ""
				case "object":
					m[key] = map[string]any{}
				case "array":
					m[key] = []any{}
				}
				if r, err := DecodeAgentAdmissionResponse(200, admissionJSON(t, m)); !errors.Is(err, ErrInvalidAgentAdmissionResponse) || r.Kind() != AgentAdmissionInvalid {
					t.Fatal("malformed active shape accepted")
				}
			})
		}
	}
}

func TestAgentAdmissionResponseRejectsUnknownPostSlotCodes(t *testing.T) {
	for _, c := range []struct {
		status int
		state  string
		code   string
	}{
		{409, "admitted_not_current", "invitation_unknown"},
		{409, "admitted_not_current", "fixture_unknown"},
		{409, "admitted_not_current", "human_condition_mismatch"},
		{503, "unavailable", "certificate_revoked"},
		{503, "unavailable", "fixture_unknown"},
		{503, "unavailable", "human_condition_mismatch"},
	} {
		t.Run(fmt.Sprintf("%d/%s", c.status, c.code), func(t *testing.T) {
			m := admissionWireFixture(c.state)
			m["code"] = c.code
			result, err := DecodeAgentAdmissionResponse(c.status, admissionJSON(t, m))
			if !errors.Is(err, ErrInvalidAgentAdmissionResponse) || result.Kind() != AgentAdmissionInvalid || result.Fields() != (AgentAdmissionResponseFields{}) {
				t.Fatal("unknown post-slot code accepted")
			}
			if _, claimed := result.AdmittedClaim(); claimed {
				t.Fatal("an invalid post-slot response became an admitted claim")
			}
		})
	}
}

func TestAgentAdmissionHumanConditionMismatchIsCodeOnly409(t *testing.T) {
	for _, status := range []int{200, 202, 400, 401, 403, 404, 409, 410, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			result, err := DecodeAgentAdmissionResponse(status, []byte(`{"code":"human_condition_mismatch"}`))
			if status == 409 {
				want := AgentAdmissionResponseFields{HTTPStatus: 409, Code: "human_condition_mismatch"}
				if err != nil || result.Kind() != AgentAdmissionCodeOnly || result.Fields() != want {
					t.Fatal("human condition refusal was not a code-only 409")
				}
			} else if !errors.Is(err, ErrInvalidAgentAdmissionResponse) || result.Kind() != AgentAdmissionInvalid || result.Fields() != (AgentAdmissionResponseFields{}) {
				t.Fatal("human condition code accepted in another HTTP family")
			}
			if _, claimed := result.AdmittedClaim(); claimed {
				t.Fatal("human condition refusal became an admitted claim")
			}
		})
	}
}

func TestAgentAdmissionResponseRejectsUnknownCodeOnlyReplies(t *testing.T) {
	for _, status := range []int{400, 401, 404, 409, 410, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			result, err := DecodeAgentAdmissionResponse(status, []byte(`{"code":"fixture_unknown"}`))
			if !errors.Is(err, ErrInvalidAgentAdmissionResponse) || result.Kind() != AgentAdmissionInvalid || result.Fields() != (AgentAdmissionResponseFields{}) {
				t.Fatal("unknown code-only reply accepted")
			}
			if _, claimed := result.AdmittedClaim(); claimed {
				t.Fatal("an unknown code-only reply became an admitted claim")
			}
		})
	}
}

func TestAgentAdmissionResponseRejectsCrossedShapesAndAmbiguousJSON(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"extra-token":       func(m map[string]any) { m["token"] = "reflected-secret" },
		"legacy-credential": func(m map[string]any) { m["api_key"] = "legacy-credential" },
		"both-names":        func(m map[string]any) { m["name"] = "other-name" },
		"unknown-scope":     func(m map[string]any) { m["identity_scope"] = "unknown" },
		"revoked-as-active": func(m map[string]any) { m["certificate_status"] = "revoked" },
		"pending-as-active": func(m map[string]any) { m["status"] = "unsettled" },
	} {
		t.Run(name, func(t *testing.T) {
			m := admittedWireFixture("local")
			mutate(m)
			if _, err := DecodeAgentAdmissionResponse(200, admissionJSON(t, m)); err == nil {
				t.Fatal("crossed active shape accepted")
			}
		})
	}
	for _, body := range []string{
		`{"code":"malformed","code":"malformed"}`,
		`{"code":"malformed","c\u006fde":"malformed"}`,
		`{"code":"malformed"} {"code":"malformed"}`,
		`{"code":"malformed","other":"ignored"}`, `[]`, `null`, `"reflected-secret"`, `{"code":`,
	} {
		if _, err := DecodeAgentAdmissionResponse(400, []byte(body)); err == nil {
			t.Fatal("ambiguous JSON accepted")
		}
	}
	for _, code := range []string{"certificate_unregistered", "certificate_revoked", "unknown"} {
		if _, err := DecodeAgentAdmissionResponse(404, admissionJSON(t, map[string]any{"code": code})); err == nil {
			t.Fatal("post-slot absence became unknown-token404")
		}
	}
	for _, m := range []map[string]any{
		{"code": "commitment_mismatch", "invite_id": "other-invite"},
		{"code": "invitation_already_accepted", "admission_id": "other-result"},
	} {
		if _, err := DecodeAgentAdmissionResponse(409, admissionJSON(t, m)); err == nil {
			t.Fatal("pre-slot refusal accepted disclosure of another result")
		}
	}
	if _, err := DecodeAgentAdmissionResponse(403, admissionJSON(t, map[string]any{"status": "refused", "invite_id": "i", "admission_id": "a", "certificate_id": "c", "code": "gate_refused"})); err == nil {
		t.Fatal("final refusal accepted a certificate result")
	}
	for _, status := range []int{201, 202, 203, 301, 307, 308, 400, 401, 403, 404, 409, 410, 500, 503} {
		if _, err := DecodeAgentAdmissionResponse(status, admissionJSON(t, admittedWireFixture("local"))); err == nil {
			t.Fatal("HTTP/body disagreement accepted")
		}
	}
	for _, hint := range []string{`-1`, `1.0`, `1e2`, `"1"`, `null`, `true`, `18446744073709551616`} {
		body := `{"status":"unsettled","invite_id":"i","admission_id":"a","certificate_id":"c","retry_after_seconds":` + hint + `}`
		if _, err := DecodeAgentAdmissionResponse(202, []byte(body)); err == nil {
			t.Fatal("non-uint64 scheduling hint accepted")
		}
	}
	if _, err := DecodeAgentAdmissionResponse(400, append([]byte(`{"code":"`), 0xff)); err == nil {
		t.Fatal("invalid UTF8 accepted")
	}
	if _, err := DecodeAgentAdmissionResponse(400, []byte(strings.Repeat(" ", MaxResponseSize+1))); err == nil {
		t.Fatal("oversized body accepted")
	}
	for _, raw := range [][]byte{
		append(append([]byte(`{"status":"refused","invite_id":"i","admission_id":"a","code":"`), 0xff), []byte(`"}`)...),
		[]byte(`{"status":"refused","invite_id":"i","admission_id":"a","code":"\ud800"}`),
	} {
		if _, err := DecodeAgentAdmissionResponse(403, raw); err == nil {
			t.Fatal("invalid Unicode was silently replaced in a retained field")
		}
	}
	if _, err := DecodeAgentAdmissionResponse(403, []byte(` {"status":"refused","invite_id":"i","admission_id":"a","code":"\ud83d\ude00"} `)); err != nil {
		t.Fatal("valid escaped Unicode or noncanonical HTTP layout refused")
	}
}

func TestAgentAdmissionResponseWithholdsUnverifiedFieldsAndErrors(t *testing.T) {
	const secret = "aw_inv_v1_reflected-fixture-bearer"
	result, err := DecodeAgentAdmissionResponse(403, admissionJSON(t, map[string]any{"status": "refused", "invite_id": "i", "admission_id": "a", "code": secret}))
	if err != nil || result.Fields().Code != secret {
		t.Fatal("opaque refusal was not retained explicitly")
	}
	valueBox := struct{ response AgentAdmissionResponse }{result}
	pointerBox := struct{ response *AgentAdmissionResponse }{&result}
	for _, form := range []any{result, &result, valueBox, &valueBox, pointerBox, &pointerBox} {
		encoded, e := json.Marshal(form)
		if e != nil || strings.Contains(string(encoded), secret) {
			t.Fatal("normal JSON exposed unverified fields")
		}
		for _, verb := range []string{"%s", "%q", "%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(verb, form), secret) {
				t.Fatal("normal formatting exposed unverified fields")
			}
		}
	}
	_, err = DecodeAgentAdmissionResponse(200, []byte(`{"token":"`+secret+`"}`))
	if !errors.Is(err, ErrInvalidAgentAdmissionResponse) || strings.Contains(err.Error(), secret) {
		t.Fatal("decoder error exposed response body")
	}
}

func TestAgentAdmissionResponseBoundsValidBody(t *testing.T) {
	const prefix = `{"status":"refused","invite_id":"i","admission_id":"a","code":"`
	const suffix = `"}`
	for _, extra := range []int{0, 1} {
		t.Run(fmt.Sprintf("limit-plus-%d", extra), func(t *testing.T) {
			body := []byte(prefix + strings.Repeat("x", MaxResponseSize-len(prefix)-len(suffix)+extra) + suffix)
			result, err := DecodeAgentAdmissionResponse(403, body)
			if extra == 0 {
				if err != nil || result.Kind() != AgentAdmissionRefused {
					t.Fatal("valid body at the exact response bound refused")
				}
			} else if !errors.Is(err, ErrInvalidAgentAdmissionResponse) || result.Kind() != AgentAdmissionInvalid {
				t.Fatal("valid JSON above the response bound accepted")
			}
		})
	}
}

func TestAgentAdmissionResponseDecodesActualHTTPWithoutPromoting202(t *testing.T) {
	for _, status := range []int{200, 202} {
		m := admittedWireFixture("local")
		if status == 202 {
			m = admissionWireFixture("unsettled")
			m["retry_after_seconds"] = 1
		}
		body := admissionJSON(t, m)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status); w.Write(body) }))
		_, key, _ := ed25519.GenerateKey(nil)
		client, _ := NewWithIdentity(server.URL, key, ComputeDIDKey(key.Public().(ed25519.PublicKey)))
		response, err := client.PostAgentInvitation(context.Background(), AgentInvitationAccept, []byte(`{"token":"fixture-original"}`))
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		decoded, err := DecodeAgentAdmissionResponse(response.StatusCode(), response.Body())
		server.Close()
		_, claimed := decoded.AdmittedClaim()
		if err != nil || claimed != (status == 200) {
			t.Fatal("HTTP wire result promoted the wrong variant")
		}
	}
}

func TestAgentAdmissionCustodyRefusalIsOnlyAClosedPreSlot409(t *testing.T) {
	for _, status := range []int{200, 202, 400, 401, 403, 404, 409, 410, 503} {
		for _, extra := range []string{"", "invite_id", "admission_id", "certificate_id", "token"} {
			m := map[string]any{"code": "team_not_in_service_custody"}
			if extra != "" {
				m[extra] = "must-not-be-disclosed"
			}
			got, err := DecodeAgentAdmissionResponse(status, admissionJSON(t, m))
			if status == 409 && extra == "" {
				if err != nil || got.Kind() != AgentAdmissionCodeOnly || got.Fields() != (AgentAdmissionResponseFields{HTTPStatus: 409, Code: "team_not_in_service_custody"}) {
					t.Fatalf("closed pre-slot refusal: %v", err)
				}
			} else if !errors.Is(err, ErrInvalidAgentAdmissionResponse) {
				t.Fatalf("crossed refusal accepted: HTTP %d extra %q", status, extra)
			}
		}
	}
}

// A machine seat's accept can be refused for its machine's statement, and
// for its name: code-only, before any slot is taken.
func TestAgentAdmissionMachineSeatRefusalsAreCodeOnly(t *testing.T) {
	if r, err := DecodeAgentAdmissionResponse(409, []byte(`{"code":"seat_key_already_a_member"}`)); err != nil || r.Kind() != AgentAdmissionCodeOnly {
		t.Errorf("409 seat_key_already_a_member: %v", err)
	}
	for status, code := range map[int]string{401: "statement_stale", 403: "not_the_bound_machine", 409: "name_taken"} {
		r, err := DecodeAgentAdmissionResponse(status, []byte(`{"code":"`+code+`"}`))
		if err != nil || r.Kind() != AgentAdmissionCodeOnly || r.Fields().Code != code || r.Fields().HTTPStatus != status {
			t.Errorf("%d %s: %v", status, code, err)
		}
	}
	for status, code := range map[int]string{401: "not_the_bound_machine", 403: "statement_stale", 403 + 1000: "name_taken", 410: "name_taken"} {
		if _, err := DecodeAgentAdmissionResponse(status, []byte(`{"code":"`+code+`"}`)); err == nil {
			t.Errorf("%d %s: read", status, code)
		}
	}
	if _, err := DecodeAgentAdmissionResponse(403, []byte(`{"code":"refused_by_gate"}`)); err == nil {
		t.Error("a 403 with another code alone was read")
	}
}

// The codes a service gives alone, each with its HTTP status: thirteen
// refuse the admission, and one, with which the service says it could not
// decide, does not.
func TestAgentAdmissionCodeRefuses(t *testing.T) {
	refuses := map[string]int{
		"malformed": 400, "possession_unproved": 401, "statement_stale": 401, "not_the_bound_machine": 403, "invitation_unknown": 404,
		"commitment_mismatch": 409, "invitation_already_accepted": 409, "human_condition_mismatch": 409, "team_not_in_service_custody": 409,
		"name_taken": 409, "seat_key_already_a_member": 409, "invitation_expired": 410, "invitation_revoked": 410,
	}
	if len(refuses) != 13 {
		t.Fatalf("%d refusals", len(refuses))
	}
	reads := func(code string, status int) {
		t.Helper()
		if r, err := DecodeAgentAdmissionResponse(status, []byte(`{"code":"`+code+`"}`)); err != nil || r.Kind() != AgentAdmissionCodeOnly || r.Fields().Code != code {
			t.Errorf("%d %s: %v", status, code, err)
		}
	}
	for code, status := range refuses {
		reads(code, status)
		if !AgentAdmissionCodeRefuses(code) {
			t.Errorf("%s refuses nothing", code)
		}
	}
	reads("evidence_unavailable", 503)
	for _, code := range []string{"evidence_unavailable", "", "some_new_code", "certificate_revoked"} {
		if AgentAdmissionCodeRefuses(code) {
			t.Errorf("%q refuses", code)
		}
	}
	total := 0
	for _, codes := range agentAdmissionCodes {
		total += len(codes)
	}
	if total != len(refuses)+1 {
		t.Errorf("the service has %d codes, and this test %d", total, len(refuses)+1)
	}
}
