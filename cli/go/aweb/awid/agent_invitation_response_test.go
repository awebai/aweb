package awid_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// Deliberately opaque nonempty identifiers: these fixtures prove structural
// decoding, not identity/key/creator/certificate or selected-service authority.
func invitationReplyFixture(operation awid.AgentInvitationOperation) map[string]any {
	m := map[string]any{
		"invite_id": "original-invite", "team_id": "crew:tasks.example", "server_url": "https://service.example/mount/api",
		"subject_id": "original-subject", "subject_did_key": "original-key", "creator_id": "actual-creator", "subject_issuer_domain": "agents.example",
		"subject_kind": "agent", "identity_scope": "local", "issuer_kind": "agent", "issuer_did_key": "starter-key", "issuer_certificate_id": "starter-certificate",
		"issuer_did_aw": nil, "alias_hint": nil, "for_human": nil, "expires_at": "2000-01-01T00:00:00.123456+00:00",
	}
	if operation == awid.AgentInvitationMint {
		m["token"] = hostedToken(1, "aw_inv_abcdefgh_fixture_secret", m["server_url"].(string))
		m["token_prefix"] = "abcdefgh"
	} else {
		m["status"] = "open"
	}
	return m
}

func invitationReplyJSON(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func requireInvalidInvitationReply(t *testing.T, operation awid.AgentInvitationOperation, status int, body []byte) {
	t.Helper()
	r, err := awid.DecodeAgentInvitationResponse(operation, status, body)
	if !errors.Is(err, awid.ErrInvalidAgentInvitationResponse) || r.Kind() != awid.AgentInvitationReplyInvalid || r.Fields() != (awid.AgentInvitationReplyFields{}) {
		t.Fatal("invalid wire reply retained a claim")
	}
	if _, ok := r.MintToken(); ok {
		t.Fatal("invalid reply exposed a mint bearer")
	}
}

func TestAgentInvitationReplyClaimsAndExplicitNulls(t *testing.T) {
	for _, operation := range []awid.AgentInvitationOperation{awid.AgentInvitationMint, awid.AgentInvitationInspect} {
		for _, selection := range []struct{ issuer, scope string }{
			{"local-agent", "local"}, {"local-agent", "global"},
			{"global-agent", "local"}, {"global-agent", "global"},
			{"person", "local"}, {"person", "global"},
		} {
			issuer := selection.issuer
			t.Run(fmt.Sprintf("%d/%s/%s", operation, issuer, selection.scope), func(t *testing.T) {
				m := invitationReplyFixture(operation)
				m["identity_scope"] = selection.scope
				if issuer != "local-agent" {
					m["issuer_did_aw"] = "unverified-starter-id"
					m["alias_hint"], m["for_human"] = "Ada", "unverified-person-id"
				}
				if issuer == "person" {
					m["issuer_kind"] = "person"
				}
				r, err := awid.DecodeAgentInvitationResponse(operation, 200, invitationReplyJSON(t, m))
				if err != nil || r.Fields().Commitment.InviteID != "original-invite" || r.Fields().Commitment.SubjectIssuerDomain != "agents.example" || r.Fields().Commitment.ExpiresAt != m["expires_at"] || r.Fields().Commitment.IdentityScope != selection.scope {
					t.Fatal("valid claim or exact original values lost")
				}
				c := r.Fields().Commitment
				if c.IssuerDIDAW.Null != (issuer == "local-agent") || c.AliasHint.Null != (issuer == "local-agent") || c.ForHuman.Null != (issuer == "local-agent") {
					t.Fatal("null and nonempty strings were conflated")
				}
				token, minted := r.MintToken()
				if operation == awid.AgentInvitationMint {
					if r.Kind() != awid.AgentInvitationMintClaim || !minted || token.Encoded() != m["token"] || r.Fields().TokenPrefix != "abcdefgh" {
						t.Fatal("mint did not preserve the whole original token")
					}
				} else if r.Kind() != awid.AgentInvitationInspectClaim || minted || r.Fields().Status != "open" {
					t.Fatal("inspection exposed a bearer or changed status")
				}
				copy := r.Fields()
				copy.Commitment.ForHuman.Value = "changed"
				if copy == r.Fields() {
					t.Fatal("claim fields were not a value copy")
				}
			})
		}
	}
	for _, status := range []string{"open", "accepted", "revoked", "expired"} {
		t.Run("display/"+status, func(t *testing.T) {
			m := invitationReplyFixture(awid.AgentInvitationInspect)
			m["status"] = status
			r, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationInspect, 200, invitationReplyJSON(t, m))
			// The timestamp is in the past. Decode the claim, never a clock-based
			// admission/expiry decision; accepted means held only.
			if err != nil || r.Fields().Status != status || r.Kind() != awid.AgentInvitationInspectClaim {
				t.Fatal("inspection made a current-state decision")
			}
			if _, ok := r.MintToken(); ok {
				t.Fatal("held/expired/revoked inspection became a mint")
			}
		})
	}
}

func TestAgentInvitationReplyMissingMistypedAndEmptyFields(t *testing.T) {
	for _, operation := range []awid.AgentInvitationOperation{awid.AgentInvitationMint, awid.AgentInvitationInspect} {
		for key := range invitationReplyFixture(operation) {
			faults := []string{"missing", "empty", "number", "boolean", "object", "array"}
			if key != "issuer_did_aw" && key != "alias_hint" && key != "for_human" {
				faults = append(faults, "null")
			}
			for _, fault := range faults {
				t.Run(fmt.Sprintf("%d/%s/%s", operation, key, fault), func(t *testing.T) {
					m := invitationReplyFixture(operation)
					switch fault {
					case "missing":
						delete(m, key)
					case "empty":
						m[key] = ""
					case "null":
						m[key] = nil
					case "number":
						m[key] = 1
					case "boolean":
						m[key] = true
					case "object":
						m[key] = map[string]any{}
					case "array":
						m[key] = []any{}
					}
					requireInvalidInvitationReply(t, operation, 200, invitationReplyJSON(t, m))
				})
			}
		}
	}
}

func TestAgentInvitationReplyClosedCodes(t *testing.T) {
	for _, c := range []struct {
		operation awid.AgentInvitationOperation
		status    int
		code      string
	}{
		{awid.AgentInvitationMint, 400, "malformed"}, {awid.AgentInvitationMint, 401, "request_unauthenticated"},
		{awid.AgentInvitationMint, 403, "starter_not_a_current_member"}, {awid.AgentInvitationMint, 409, "commitment_mismatch"},
		{awid.AgentInvitationMint, 409, "team_not_in_service_custody"},
		{awid.AgentInvitationMint, 409, "human_condition_mismatch"}, {awid.AgentInvitationMint, 409, "invitation_already_outstanding"},
		{awid.AgentInvitationMint, 503, "evidence_unavailable"},
		{awid.AgentInvitationInspect, 400, "malformed"}, {awid.AgentInvitationInspect, 404, "invitation_unknown"},
	} {
		t.Run(fmt.Sprintf("%d/%d/%s", c.operation, c.status, c.code), func(t *testing.T) {
			r, err := awid.DecodeAgentInvitationResponse(c.operation, c.status, invitationReplyJSON(t, map[string]any{"code": c.code}))
			if err != nil || r.Kind() != awid.AgentInvitationReplyCodeOnly || r.Fields() != (awid.AgentInvitationReplyFields{HTTPStatus: c.status, Code: c.code}) {
				t.Fatal("known code-only variant lost")
			}
			if _, ok := r.MintToken(); ok {
				t.Fatal("refusal exposed a mint token")
			}
			requireInvalidInvitationReply(t, c.operation, c.status, []byte(`{"code":"fixture_unknown"}`))
			for _, wrongStatus := range []int{200, 201, 400, 401, 403, 404, 409, 410, 429, 500, 503} {
				if wrongStatus != c.status {
					requireInvalidInvitationReply(t, c.operation, wrongStatus, invitationReplyJSON(t, map[string]any{"code": c.code}))
				}
			}
			if c.status != 400 {
				other := awid.AgentInvitationMint
				if c.operation == other {
					other = awid.AgentInvitationInspect
				}
				requireInvalidInvitationReply(t, other, c.status, invitationReplyJSON(t, map[string]any{"code": c.code}))
			}
		})
	}
	for _, operation := range []awid.AgentInvitationOperation{awid.AgentInvitationMint, awid.AgentInvitationInspect} {
		for _, code := range []string{"starter_human_unproved", "invitation_already_accepted", "certificate_revoked"} {
			t.Run(fmt.Sprintf("removed-or-other/%d/%s", operation, code), func(t *testing.T) {
				requireInvalidInvitationReply(t, operation, 409, invitationReplyJSON(t, map[string]any{"code": code}))
			})
		}
	}
}

func TestAgentInvitationReplyNullableKeysCannotBeReplaced(t *testing.T) {
	for _, operation := range []awid.AgentInvitationOperation{awid.AgentInvitationMint, awid.AgentInvitationInspect} {
		for _, key := range []string{"issuer_did_aw", "alias_hint", "for_human"} {
			t.Run(fmt.Sprintf("%d/%s", operation, key), func(t *testing.T) {
				m := invitationReplyFixture(operation)
				delete(m, key)
				if operation == awid.AgentInvitationMint {
					m["status"] = "open"
				} else {
					m["token_prefix"] = "abcdefgh"
				}
				requireInvalidInvitationReply(t, operation, 200, invitationReplyJSON(t, m))
			})
		}
	}
}

func TestAgentInvitationReplyDiscriminatorsAndPrefix(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"subject-human":       func(m map[string]any) { m["subject_kind"] = "human" },
		"unknown-scope":       func(m map[string]any) { m["identity_scope"] = "unknown" },
		"unknown-issuer":      func(m map[string]any) { m["issuer_kind"] = "controller" },
		"person-with-null-id": func(m map[string]any) { m["issuer_kind"] = "person" },
		"old-team-key":        func(m map[string]any) { m["canonical_team_id"] = m["team_id"]; delete(m, "team_id") },
		"extra-admission-id":  func(m map[string]any) { m["admission_id"] = "not-an-inspection-result" },
		"bad-status":          func(m map[string]any) { m["status"] = "active" },
	} {
		t.Run(name, func(t *testing.T) {
			m := invitationReplyFixture(awid.AgentInvitationInspect)
			mutate(m)
			requireInvalidInvitationReply(t, awid.AgentInvitationInspect, 200, invitationReplyJSON(t, m))
		})
	}
	for _, prefix := range []string{"", "abcdefg", "abcdefghi", "aw_inv_a", "different"} {
		t.Run("prefix/"+prefix, func(t *testing.T) {
			m := invitationReplyFixture(awid.AgentInvitationMint)
			m["token_prefix"] = prefix
			requireInvalidInvitationReply(t, awid.AgentInvitationMint, 200, invitationReplyJSON(t, m))
		})
	}
	for _, operation := range []awid.AgentInvitationOperation{0, awid.AgentInvitationAccept} {
		requireInvalidInvitationReply(t, operation, 200, invitationReplyJSON(t, invitationReplyFixture(awid.AgentInvitationMint)))
	}
	for _, status := range []int{201, 202, 204, 409} {
		requireInvalidInvitationReply(t, awid.AgentInvitationMint, status, invitationReplyJSON(t, invitationReplyFixture(awid.AgentInvitationMint)))
	}
}

func TestAgentInvitationReplyUTCRepresentation(t *testing.T) {
	for _, stamp := range []string{"2000-01-01T00:00:00Z", "2000-01-01T00:00:00+00:00", "2000-01-01T00:00:00.123456789123Z"} {
		t.Run("permitted/"+stamp, func(t *testing.T) {
			m := invitationReplyFixture(awid.AgentInvitationInspect)
			m["expires_at"] = stamp
			r, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationInspect, 200, invitationReplyJSON(t, m))
			if err != nil || r.Fields().Commitment.ExpiresAt != stamp {
				t.Fatal("UTC wire spelling was normalized or refused")
			}
		})
	}
	for _, stamp := range []string{"2000-01-01T00:00:00", "2000-01-01T00:00:00-00:00", "2000-01-01T00:00:00+01:00", "2000-01-01T00:00:00,1Z", "2000-01-01 00:00:00Z", "2000-02-30T00:00:00Z", "2000-01-01T24:00:00Z"} {
		t.Run("outside-profile/"+stamp, func(t *testing.T) {
			m := invitationReplyFixture(awid.AgentInvitationInspect)
			m["expires_at"] = stamp
			requireInvalidInvitationReply(t, awid.AgentInvitationInspect, 200, invitationReplyJSON(t, m))
		})
	}
}

func TestAgentInvitationReplyWholeMintToken(t *testing.T) {
	m := invitationReplyFixture(awid.AgentInvitationMint)
	original := hostedEnvelope(`{ "v":1, "t":"aw_inv_abcdefgh_fixture_secret", "a":"https://service.example/mount/api" }`)
	m["token"] = original
	r, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationMint, 200, invitationReplyJSON(t, m))
	token, minted := r.MintToken()
	if err != nil || !minted || token.Encoded() != original {
		t.Fatal("ordinary carrier layout changed or was refused")
	}
	for name, encoded := range map[string]string{
		"bare":                   "aw_inv_abcdefgh_fixture_secret",
		"malformed":              "aw_inv_v1_A",
		"unsupported":            hostedToken(2, "aw_inv_abcdefgh_fixture_secret", "https://service.example/mount/api"),
		"surrounding-whitespace": " " + original + " ",
		"whole-token-too-large":  hostedToken(1, "aw_inv_abcdefgh_fixture_secret", "https://service.example/"+strings.Repeat("a", 256)),
	} {
		t.Run(name, func(t *testing.T) {
			m["token"] = encoded
			requireInvalidInvitationReply(t, awid.AgentInvitationMint, 200, invitationReplyJSON(t, m))
		})
	}
}

func TestAgentInvitationReplyAmbiguousJSONAndPrivacy(t *testing.T) {
	body := invitationReplyJSON(t, invitationReplyFixture(awid.AgentInvitationMint))
	for _, duplicate := range []string{`"for_human":null,"for_human":"other-person"`, `"for_human":null,"for_\u0068uman":"other-person"`} {
		malformed := strings.Replace(string(body), `"for_human":null`, duplicate, 1)
		requireInvalidInvitationReply(t, awid.AgentInvitationMint, 200, []byte(malformed))
	}
	requireInvalidInvitationReply(t, awid.AgentInvitationMint, 200, []byte(strings.Replace(string(body), `"actual-creator"`, `"\ud800"`, 1)))
	validEscapes := strings.Replace(string(body), `"actual-creator"`, `"\ud83d\ude00"`, 1)
	valid, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationMint, 200, []byte(validEscapes))
	if err != nil || valid.Fields().Commitment.CreatorID != "😀" {
		t.Fatal("valid surrogate pair lost by the wire decoder")
	}
	for _, malformed := range [][]byte{
		append(body, []byte(` {}`)...), []byte(`{"code":"malformed","co\u0064e":"malformed"}`),
		[]byte(`{"code":"malformed","code":null}`), []byte(`{"code":"\ud800"}`),
		[]byte(`{"code":[[]]}`), []byte(`{"code":"` + string([]byte{0xff}) + `"}`),
	} {
		requireInvalidInvitationReply(t, awid.AgentInvitationMint, 400, malformed)
	}
	r, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationMint, 200, body)
	if err != nil {
		t.Fatal(err)
	}
	container := struct{ reply awid.AgentInvitationReply }{r}
	for _, value := range []any{r, &r, container, &container} {
		for _, verb := range []string{"%s", "%q", "%v", "%+v", "%#v"} {
			out := fmt.Sprintf(verb, value)
			if strings.Contains(out, "fixture_secret") || strings.Contains(out, "original-invite") || strings.Contains(out, "aw_inv_v1_") {
				t.Fatal("ordinary formatting exposed a retained claim")
			}
		}
	}
	encoded, _ := json.Marshal(r)
	if string(encoded) != "{}" {
		t.Fatal("JSON exposed a retained claim")
	}
	_, err = awid.DecodeAgentInvitationResponse(awid.AgentInvitationMint, 401, []byte(`{"code":"aw_inv_fixture_secret"}`))
	if err == nil || strings.Contains(fmt.Sprintf("%+v", err), "fixture_secret") {
		t.Fatal("invalid-response error reflected a bearer")
	}
	var zero awid.AgentInvitationReply
	if zero.Fields() != (awid.AgentInvitationReplyFields{}) || zero.Kind() != awid.AgentInvitationReplyInvalid {
		t.Fatal("zero response retained fields")
	}
	if _, ok := zero.MintToken(); ok {
		t.Fatal("zero response became a mint")
	}
}

// A mint's outstanding-invitation refusal is not an inspection or a retained
// acceptance result. Its opaque 403 gate-code neighbour remains open.
func TestAgentInvitationReplyOutstandingCodeDisclosesNoResult(t *testing.T) {
	const code = "invitation_already_outstanding"
	for _, key := range []string{"invite_id", "admission_id", "certificate_id", "token", "token_prefix", "issuer_did_key", "status"} {
		t.Run("no-disclosure/"+key, func(t *testing.T) {
			body := invitationReplyJSON(t, map[string]any{"code": code, key: "must-not-be-disclosed"})
			requireInvalidInvitationReply(t, awid.AgentInvitationMint, 409, body)
		})
	}
	for name, c := range map[string]struct {
		status int
		fields map[string]any
	}{
		"code-only":   {409, map[string]any{"code": code}},
		"not-current": {409, map[string]any{"status": "admitted_not_current", "invite_id": "original-invite", "admission_id": "original-admission", "certificate_id": "original-certificate", "code": code}},
		"unavailable": {503, map[string]any{"status": "unavailable", "invite_id": "original-invite", "admission_id": "original-admission", "certificate_id": "original-certificate", "code": code}},
	} {
		t.Run("not-an-acceptance/"+name, func(t *testing.T) {
			result, err := awid.DecodeAgentAdmissionResponse(c.status, invitationReplyJSON(t, c.fields))
			if !errors.Is(err, awid.ErrInvalidAgentAdmissionResponse) || result.Kind() != awid.AgentAdmissionInvalid || result.Fields() != (awid.AgentAdmissionResponseFields{}) {
				t.Fatal("mint refusal became an acceptance result")
			}
			if _, ok := result.AdmittedClaim(); ok {
				t.Fatal("mint refusal became an admitted claim")
			}
		})
	}
	body := invitationReplyJSON(t, map[string]any{"status": "refused", "invite_id": "original-invite", "admission_id": "original-admission", "code": code})
	refused, err := awid.DecodeAgentAdmissionResponse(403, body)
	if err != nil || refused.Kind() != awid.AgentAdmissionRefused || refused.Fields().Code != code {
		t.Fatal("opaque gate refusal vocabulary was narrowed")
	}
	if _, ok := refused.AdmittedClaim(); ok {
		t.Fatal("opaque refusal became admitted")
	}
}

func TestAgentInvitationCustodyRefusalDisclosesNoResult(t *testing.T) {
	for _, extra := range []string{"invite_id", "admission_id", "certificate_id", "token", "token_prefix"} {
		fields := map[string]any{"code": "team_not_in_service_custody", extra: "must-not-be-disclosed"}
		requireInvalidInvitationReply(t, awid.AgentInvitationMint, 409, invitationReplyJSON(t, fields))
	}
}

// An invitation a service gave with a machine owner's act names the act and
// no seat until a seat accepts it: the three subject members are null, all
// or none, and only on an inspection that names the act.
func TestAgentInvitationInspectOfAMachineSeatsInvitation(t *testing.T) {
	const act = "0b3f4f0e-6f0f-4a3c-9d0a-2f1f6a1b9c11"
	open := invitationReplyFixture(awid.AgentInvitationInspect)
	open["act_request_id"], open["identity_scope"] = act, "local"
	open["subject_id"], open["subject_did_key"], open["subject_issuer_domain"] = nil, nil, nil
	reply, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationInspect, 200, invitationReplyJSON(t, open))
	if err != nil || reply.Kind() != awid.AgentInvitationInspectClaim {
		t.Fatalf("an open machine seat's invitation: %v", err)
	}
	if c := reply.Fields().Commitment; c.ActRequestID != act || c.SubjectID != "" || c.SubjectDIDKey != "" || c.SubjectIssuerDomain != "" {
		t.Fatalf("read %+v", c)
	}
	taken := invitationReplyFixture(awid.AgentInvitationInspect)
	taken["act_request_id"], taken["status"] = act, "accepted"
	if reply, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationInspect, 200, invitationReplyJSON(t, taken)); err != nil || reply.Fields().Commitment.SubjectID == "" {
		t.Fatalf("an accepted machine seat's invitation: %v", err)
	}
	plain, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationInspect, 200, invitationReplyJSON(t, invitationReplyFixture(awid.AgentInvitationInspect)))
	if err != nil || plain.Fields().Commitment.ActRequestID != "" {
		t.Fatalf("a person's invitation: %v", err)
	}
	for name, change := range map[string]func(map[string]any){
		"a null subject with no act":   func(m map[string]any) { delete(m, "act_request_id") },
		"one subject member set":       func(m map[string]any) { m["subject_did_key"] = "did:key:z6Mkexample" },
		"an act that is no request id": func(m map[string]any) { m["act_request_id"] = "ACT" },
		"a null act":                   func(m map[string]any) { m["act_request_id"] = nil },
		"an open one with a subject": func(m map[string]any) {
			for key, value := range invitationReplyFixture(awid.AgentInvitationInspect) {
				if strings.HasPrefix(key, "subject_") {
					m[key] = value
				}
			}
		},
	} {
		m := map[string]any{}
		for key, value := range open {
			m[key] = value
		}
		change(m)
		if _, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationInspect, 200, invitationReplyJSON(t, m)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	minted := invitationReplyFixture(awid.AgentInvitationMint)
	minted["act_request_id"] = act
	requireInvalidInvitationReply(t, awid.AgentInvitationMint, 200, invitationReplyJSON(t, minted))
}
