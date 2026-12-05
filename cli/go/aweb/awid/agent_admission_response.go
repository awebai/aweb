package awid

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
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
		valid = fields.Status == "unavailable" && fields.Code == "evidence_unavailable"
	case AgentAdmissionCodeOnly:
		switch status {
		case 400:
			valid = fields.Code == "malformed"
		case 401:
			valid = fields.Code == "possession_unproved"
		case 404:
			valid = fields.Code == "invitation_unknown"
		case 409:
			valid = admissionResponseOneOf(fields.Code, "commitment_mismatch", "invitation_already_accepted", "human_condition_mismatch")
		case 410:
			valid = admissionResponseOneOf(fields.Code, "invitation_expired", "invitation_revoked")
		case 503:
			valid = fields.Code == "evidence_unavailable"
		}
	}
	if !valid {
		return AgentAdmissionResponse{}, ErrInvalidAgentAdmissionResponse
	}
	return AgentAdmissionResponse{kind: kind, fields: func() AgentAdmissionResponseFields { return fields }}, nil
}

func admissionResponseOneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}

// All response variants are flat, scalar objects. Read their tokens once so
// duplicate keys refuse, including escaped aliases, and reject nested values
// immediately. Signed-artifact JSON retains its separate canonical policy.
func admissionResponseObject(body []byte) (map[string]any, bool) {
	if len(body) > MaxResponseSize || !utf8.Valid(body) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, false
	}
	values := map[string]any{}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, false
		}
		name, ok := key.(string)
		if !ok || !admissionResponseOneOf(name, "status", "invite_id", "admission_id", "certificate_id", "team_id", "server_url", "subject_id", "subject_did_key", "identity_scope", "name", "alias", "team_cert", "certificate_status", "retry_after_seconds", "code") {
			return nil, false
		}
		if _, duplicate := values[name]; duplicate {
			return nil, false
		}
		value, err := d.Token()
		if err != nil {
			return nil, false
		}
		switch value.(type) {
		case string, json.Number:
			values[name] = value
		default:
			return nil, false
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, false
	}
	_, err = d.Token()
	if err != io.EOF {
		return nil, false
	}
	// The standard decoder replaces unpaired surrogate escapes. Validate with
	// the existing JCS dependency to refuse that loss before retaining fields.
	// The object is already flat/bounded; do not use the canonicalized output
	// or require canonical HTTP JSON formatting.
	_, err = jcs.Transform(body)
	return values, err == nil
}
