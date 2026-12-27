package awid

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// NullableInvitationString preserves explicit null separately from a string.
// A decoded non-null value is nonempty, but remains unverified service data.
type NullableInvitationString struct {
	Value string
	Null  bool
}

// AgentInvitationCommitment is an UNVERIFIED service claim, not a verified
// subject/creator/issuer relation, selected team/service or human condition.
// Every wire key is required; only the three Nullable fields permit null.
type AgentInvitationCommitment struct {
	InviteID, TeamID, ServerURL                              string
	SubjectID, SubjectDIDKey, CreatorID, SubjectIssuerDomain string
	SubjectKind, IdentityScope                               string
	IssuerKind, IssuerDIDKey, IssuerCertificateID            string
	IssuerDIDAW, AliasHint, ForHuman                         NullableInvitationString
	ExpiresAt                                                string
	// ActRequestID is set only on the inspection of an invitation a service
	// gave with a machine owner's act: the act's request_id. Such an
	// invitation names no subject until a seat accepts it.
	ActRequestID string
}

type AgentInvitationReplyKind uint8

const (
	AgentInvitationReplyInvalid AgentInvitationReplyKind = iota
	AgentInvitationMintClaim
	AgentInvitationInspectClaim
	// CodeOnly cannot establish that a previous uncertain mint had no effect.
	AgentInvitationReplyCodeOnly
)

// AgentInvitationReplyFields is an explicit value-copy of unverified fields.
// Status accepted means a held slot only. It never means current membership.
// The complete mint bearer is available only through MintToken().
type AgentInvitationReplyFields struct {
	HTTPStatus  int
	Commitment  AgentInvitationCommitment
	Status      string
	Code        string
	TokenPrefix string
}

// AgentInvitationReply withholds all fields in ordinary formatting/JSON,
// including when copied into another package's unexported container.
type AgentInvitationReply struct {
	kind   AgentInvitationReplyKind
	fields func() AgentInvitationReplyFields
	token  func() HostedInvitationToken
}

func (r AgentInvitationReply) Kind() AgentInvitationReplyKind { return r.kind }
func (r AgentInvitationReply) Fields() AgentInvitationReplyFields {
	if r.fields == nil {
		return AgentInvitationReplyFields{}
	}
	return r.fields()
}
func (r AgentInvitationReply) MintToken() (HostedInvitationToken, bool) {
	if r.kind != AgentInvitationMintClaim || r.token == nil {
		return HostedInvitationToken{}, false
	}
	return r.token(), true
}
func (r AgentInvitationReply) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "agent invitation wire claim %d (fields withheld)", r.kind)
}

var ErrInvalidAgentInvitationResponse = errors.New("invalid agent invitation response; retain the original attempt and check service support without automatically minting another invite")

const invitationCommitmentKeys = "invite_id team_id server_url subject_id subject_did_key creator_id subject_issuer_domain subject_kind identity_scope issuer_kind issuer_did_key issuer_certificate_id issuer_did_aw alias_hint for_human expires_at"

var invitationNullableKeys = []string{"issuer_did_aw", "alias_hint", "for_human"}

var machineSeatSubjectKeys = []string{"subject_id", "subject_did_key", "subject_issuer_domain"}

// DecodeAgentInvitationResponse handles only the new mint and inspect profile.
// Actual HTTP status and the selected operation determine the closed variant.
// It performs no I/O, current-authority/intent verification, local-clock expiry
// decision, publication, retry, installation or retained-attempt transition.
func DecodeAgentInvitationResponse(operation AgentInvitationOperation, status int, body []byte) (AgentInvitationReply, error) {
	invalid := func() (AgentInvitationReply, error) { return AgentInvitationReply{}, ErrInvalidAgentInvitationResponse }
	if operation != AgentInvitationMint && operation != AgentInvitationInspect {
		return invalid()
	}
	allowed := strings.Fields(invitationCommitmentKeys + " token token_prefix status code act_request_id")
	m, ok := flatResponseObject(body, allowed, append(slices.Clone(invitationNullableKeys), machineSeatSubjectKeys...))
	if !ok {
		return invalid()
	}
	// A machine seat's invitation: it names its act, on an inspection only,
	// and its subject is unnamed, whole, until it is accepted.
	act, machineSeat := m["act_request_id"].(string)
	if _, named := m["act_request_id"]; named && (!machineSeat || operation != AgentInvitationInspect || status != 200 || !ownerUUID.MatchString(act)) {
		return invalid()
	}
	unnamed := 0
	for _, key := range machineSeatSubjectKeys {
		if value, present := m[key]; present && value == nil {
			unnamed++
		}
	}
	if unnamed != 0 && (!machineSeat || unnamed != len(machineSeatSubjectKeys) || m["status"] == "accepted") || (machineSeat && unnamed == 0 && m["status"] == "open") {
		return invalid()
	}
	delete(m, "act_request_id")
	if status != 200 {
		code, stringCode := m["code"].(string)
		if len(m) != 1 || !stringCode || !invitationRefusalAllowed(operation, status, code) {
			return invalid()
		}
		fields := AgentInvitationReplyFields{HTTPStatus: status, Code: code}
		return AgentInvitationReply{kind: AgentInvitationReplyCodeOnly, fields: func() AgentInvitationReplyFields { return fields }}, nil
	}
	required := strings.Fields(invitationCommitmentKeys)
	if operation == AgentInvitationMint {
		required = append(required, "token", "token_prefix")
	} else {
		required = append(required, "status")
	}
	if len(m) != len(required) {
		return invalid()
	}
	for _, key := range required {
		value, present := m[key]
		if !present {
			return invalid()
		}
		if value == nil && (slices.Contains(invitationNullableKeys, key) || slices.Contains(machineSeatSubjectKeys, key)) {
			continue
		}
		if text, isString := value.(string); !isString || text == "" {
			return invalid()
		}
	}
	str := func(key string) string { value, _ := m[key].(string); return value }
	nullable := func(key string) NullableInvitationString {
		return NullableInvitationString{Value: str(key), Null: m[key] == nil}
	}
	c := AgentInvitationCommitment{
		InviteID: str("invite_id"), TeamID: str("team_id"), ServerURL: str("server_url"),
		SubjectID: str("subject_id"), SubjectDIDKey: str("subject_did_key"), CreatorID: str("creator_id"), SubjectIssuerDomain: str("subject_issuer_domain"),
		SubjectKind: str("subject_kind"), IdentityScope: str("identity_scope"), IssuerKind: str("issuer_kind"), IssuerDIDKey: str("issuer_did_key"), IssuerCertificateID: str("issuer_certificate_id"),
		IssuerDIDAW: nullable("issuer_did_aw"), AliasHint: nullable("alias_hint"), ForHuman: nullable("for_human"), ExpiresAt: str("expires_at"), ActRequestID: act,
	}
	if c.SubjectKind != "agent" || !slices.Contains([]string{"local", "global"}, c.IdentityScope) || !slices.Contains([]string{"agent", "person"}, c.IssuerKind) || (c.IssuerKind == "person" && c.IssuerDIDAW.Null) || !invitationUTCSpelling(c.ExpiresAt) {
		return invalid()
	}
	fields := AgentInvitationReplyFields{HTTPStatus: status, Commitment: c}
	if operation == AgentInvitationMint {
		encoded := str("token")
		token, err := ParseHostedInvitationToken(encoded)
		if err != nil || len(encoded) > 256 || token.Encoded() != encoded || !token.hasDiagnosticPrefix(str("token_prefix")) {
			return invalid()
		}
		fields.TokenPrefix = str("token_prefix")
		return AgentInvitationReply{kind: AgentInvitationMintClaim, fields: func() AgentInvitationReplyFields { return fields }, token: func() HostedInvitationToken { return token }}, nil
	}
	fields.Status = str("status")
	if !slices.Contains([]string{"open", "accepted", "revoked", "expired"}, fields.Status) {
		return invalid()
	}
	return AgentInvitationReply{kind: AgentInvitationInspectClaim, fields: func() AgentInvitationReplyFields { return fields }}, nil
}

func invitationRefusalAllowed(operation AgentInvitationOperation, status int, code string) bool {
	if status == 400 {
		return code == "malformed"
	}
	if operation == AgentInvitationInspect {
		return status == 404 && code == "invitation_unknown"
	}
	switch status {
	case 401:
		return code == "request_unauthenticated"
	case 403:
		return code == "starter_not_a_current_member"
	case 409:
		return code == "commitment_mismatch" || code == "human_condition_mismatch" || code == "invitation_already_outstanding" || code == "team_not_in_service_custody"
	case 503:
		return code == "evidence_unavailable"
	}
	return false
}

// A deliberate profile subset with known UTC spelling, not a statement that
// other RFC3339 offsets (including -00:00) are malformed. Preserve the original
// string; parsed time is used only to validate calendar fields, never a clock.
var invitationUTCWire = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|\+00:00)$`)

func invitationUTCSpelling(value string) bool {
	if !invitationUTCWire.MatchString(value) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}
