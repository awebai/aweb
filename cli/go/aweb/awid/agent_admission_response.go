package awid

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// AgentAdmissionResponseKind classifies a service's wire claim. Even the
// admitted kind needs independent current-certificate and original-intent checks.
type AgentAdmissionResponseKind uint8

const (
	AgentAdmissionInvalid AgentAdmissionResponseKind = iota
	AgentAdmissionAdmitted
	AgentAdmissionUnsettled
	AgentAdmissionRefused
	AgentAdmissionNotCurrent
	AgentAdmissionUnavailable
	// CodeOnly is not proof that an earlier retained attempt had no effect.
	AgentAdmissionCodeOnly
)

// AgentAdmissionResponseFields is an explicit, unverified snapshot. Identifiers,
// locator, name and certificate are preserved, not normalized or trusted. It
// contains no token field. Only the keys of the selected closed variant exist on
// the wire; the zero fields here do not mean omitted wire keys are acceptable.
type AgentAdmissionResponseFields struct {
	HTTPStatus                                                 int
	Status, InviteID, AdmissionID, CertificateID               string
	TeamID, ServerURL, SubjectID, SubjectDIDKey, IdentityScope string
	Name, Alias, TeamCert, CertificateStatus, Code             string
	RetryAfterSeconds                                          uint64
}

// AgentAdmissionResponse retains a closed structural result without putting
// untrusted field values into normal formatting or JSON, including through a
// caller's unexported container. Fields() explicitly retrieves a value copy.
type AgentAdmissionResponse struct {
	kind   AgentAdmissionResponseKind
	fields func() AgentAdmissionResponseFields
}

func (r AgentAdmissionResponse) Kind() AgentAdmissionResponseKind { return r.kind }
func (r AgentAdmissionResponse) Fields() AgentAdmissionResponseFields {
	if r.fields == nil {
		return AgentAdmissionResponseFields{}
	}
	return r.fields()
}
func (r AgentAdmissionResponse) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "agent admission wire outcome %d (fields withheld)", r.kind)
}

// AdmittedClaim never promotes a 202, error, unavailable or historical-only
// answer into an admitted claim. The true result is STILL a service claim, not
// permission to install/connect without the existing membership verifier.
func (r AgentAdmissionResponse) AdmittedClaim() (AgentAdmissionResponseFields, bool) {
	if r.kind != AgentAdmissionAdmitted || r.fields == nil {
		return AgentAdmissionResponseFields{}, false
	}
	return r.fields(), true
}

var ErrInvalidAgentAdmissionResponse = errors.New("invalid agent invitation acceptance response; retain the original attempt and check service support")

// DecodeAgentAdmissionResponse implements the closed accept response variants
// in docs/design/aweb-cli.md section 3.3. It does no I/O, authority verification,
// certificate installation, retry or journal transition. The status argument is
// the actual HTTP status, not a body's replacement for it.
func DecodeAgentAdmissionResponse(status int, body []byte) (AgentAdmissionResponse, error) {
	m, ok := admissionResponseObject(body)
	if !ok {
		return AgentAdmissionResponse{}, ErrInvalidAgentAdmissionResponse
	}
	var kind AgentAdmissionResponseKind
	var required string
	switch status {
	case 200:
		kind = AgentAdmissionAdmitted
		required = "status invite_id admission_id certificate_id team_id server_url subject_id subject_did_key identity_scope team_cert certificate_status"
		switch m["identity_scope"] {
		case "local":
			required += " alias"
		case "global":
			required += " name"
		default:
			return AgentAdmissionResponse{}, ErrInvalidAgentAdmissionResponse
		}
	case 202:
		kind, required = AgentAdmissionUnsettled, "status invite_id admission_id certificate_id retry_after_seconds"
	case 403:
		kind, required = AgentAdmissionRefused, "status invite_id admission_id code"
		// A machine seat's statement is refused before any slot is taken.
		if _, present := m["status"]; !present {
			kind, required = AgentAdmissionCodeOnly, "code"
		}
	case 409, 503:
		if _, present := m["status"]; present {
			kind = AgentAdmissionNotCurrent
			if status == 503 {
				kind = AgentAdmissionUnavailable
			}
			required = "status invite_id admission_id certificate_id code"
		} else {
			kind, required = AgentAdmissionCodeOnly, "code"
		}
	case 400, 401, 404, 410:
		kind, required = AgentAdmissionCodeOnly, "code"
	default:
		return AgentAdmissionResponse{}, ErrInvalidAgentAdmissionResponse
	}
	keys := strings.Fields(required)
	if len(m) != len(keys) {
		return AgentAdmissionResponse{}, ErrInvalidAgentAdmissionResponse
	}
	for _, key := range keys {
		if key == "retry_after_seconds" {
			continue
		}
		if value, valid := m[key].(string); !valid || value == "" {
			return AgentAdmissionResponse{}, ErrInvalidAgentAdmissionResponse
		}
	}
	str := func(key string) string { value, _ := m[key].(string); return value }
	fields := AgentAdmissionResponseFields{
		HTTPStatus: status, Status: str("status"), InviteID: str("invite_id"), AdmissionID: str("admission_id"), CertificateID: str("certificate_id"),
		TeamID: str("team_id"), ServerURL: str("server_url"), SubjectID: str("subject_id"), SubjectDIDKey: str("subject_did_key"), IdentityScope: str("identity_scope"),
		Name: str("name"), Alias: str("alias"), TeamCert: str("team_cert"), CertificateStatus: str("certificate_status"), Code: str("code"),
	}
	valid := false
	switch kind {
	case AgentAdmissionAdmitted:
		valid = fields.Status == "admitted" && fields.CertificateStatus == "active"
	case AgentAdmissionUnsettled:
		number, isNumber := m["retry_after_seconds"].(json.Number)
		var err error
		fields.RetryAfterSeconds, err = strconv.ParseUint(string(number), 10, 64)
		valid = fields.Status == "unsettled" && isNumber && err == nil
	case AgentAdmissionRefused:
		// The gate owns the refusal vocabulary. An opaque nonempty refusal
		// code never changes this final-refusal wire variant into admission.
		valid = fields.Status == "refused"
	case AgentAdmissionNotCurrent:
		valid = fields.Status == "admitted_not_current" && admissionResponseOneOf(fields.Code, "certificate_revoked", "team_key_rotated", "certificate_unregistered", "certificate_conflict")
	case AgentAdmissionUnavailable:
		valid = fields.Status == "unavailable" && fields.Code == agentAdmissionUnavailable
	case AgentAdmissionCodeOnly:
		valid = slices.Contains(agentAdmissionCodes[status], fields.Code)
	}
	if !valid {
		return AgentAdmissionResponse{}, ErrInvalidAgentAdmissionResponse
	}
	return AgentAdmissionResponse{kind: kind, fields: func() AgentAdmissionResponseFields { return fields }}, nil
}

// agentAdmissionUnavailable is the code of an answer that refuses nothing:
// the service could not read what it decides by, and the same request may
// be sent again.
const agentAdmissionUnavailable = "evidence_unavailable"

// agentAdmissionCodes are the codes a service answers an admission with
// when it gives only a code, by the HTTP status each goes with.
var agentAdmissionCodes = map[int][]string{
	400: {"malformed"},
	401: {"possession_unproved", "statement_stale"},
	403: {"not_the_bound_machine"},
	404: {"invitation_unknown"},
	409: {"commitment_mismatch", "invitation_already_accepted", "human_condition_mismatch", "team_not_in_service_custody", "name_taken", "seat_key_already_a_member"},
	410: {"invitation_expired", "invitation_revoked"},
	503: {agentAdmissionUnavailable},
}

// AgentAdmissionCodeRefuses reports whether code, of an answer that gives
// only a code, refuses the admission: any code of such an answer but the
// one that refuses nothing. A code no such answer gives refuses nothing.
func AgentAdmissionCodeRefuses(code string) bool {
	if code == agentAdmissionUnavailable {
		return false
	}
	for _, codes := range agentAdmissionCodes {
		if slices.Contains(codes, code) {
			return true
		}
	}
	return false
}

func admissionResponseOneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}

// Admission has no nullable fields. Its allowed keys and strict scalar policy
// are unchanged when using the shared flat response owner.
func admissionResponseObject(body []byte) (map[string]any, bool) {
	return flatResponseObject(body, strings.Fields("status invite_id admission_id certificate_id team_id server_url subject_id subject_did_key identity_scope name alias team_cert certificate_status retry_after_seconds code"), nil)
}
