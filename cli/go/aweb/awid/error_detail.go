package awid

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// ErrorDetail is an error's stable machine description: its class code and,
// for a refusal by an aweb server or AWID registry, the HTTP status, the
// string detail of the response's JSON body and the server's own refusal
// code as Reason, never its headers or any other text. The message an error
// prints is not stable; this is.
type ErrorDetail struct {
	Code       string `json:"code"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// DescribeError classifies err. Codes: http_error, alias_conflict (a refusal
// coded alias_active or HTTP 409 alias_taken), the GrantRefusalCode of a
// grant that ended, outcome_unknown,
// encryption_key_missing, decrypt_failed, recipient_custodial_no_e2ee,
// sender_not_confirmed, sender_check_unavailable, recipient_identity_mismatch,
// recipient_registry_unavailable
// for a recipient that this client could not look up before the send, and error
// for any other error.
func DescribeError(err error) ErrorDetail {
	detail := ErrorDetail{Code: "error"}
	body, status, refused := refusalBody(err)
	if refused {
		detail.HTTPStatus = status
		serverCode, text := responseDetail(body)
		detail.Code, detail.Detail, detail.Reason = "http_error", text, serverCode
		if serverCode == "alias_active" || (status == http.StatusConflict && serverCode == "alias_taken") {
			detail.Code = "alias_conflict"
		}
		if grant := GrantRefusalCode(err); grant != "" {
			detail.Code = grant
		}
	}
	if !refused && RecipientRegistryUnavailable(err) {
		detail.Code = ErrorCodeRecipientRegistryUnavailable
	}
	var absent *CrossRegistryNotFoundError
	if errors.As(err, &absent) && absent.NotFound {
		detail.Reason = ErrorCodeRecipientIdentityNotFound
	}
	if RecipientRegistryUnavailable(err) {
		detail.Reason = ErrorCodeRecipientRegistryUnavailable
	}
	var unknown *OutcomeUnknownError
	if errors.As(err, &unknown) {
		detail.Code = "outcome_unknown"
	}
	var decryption *DecryptionError
	if errors.As(err, &decryption) {
		detail.Code = decryption.Code
	}
	var unconfirmed *SenderNotConfirmedError
	if errors.As(err, &unconfirmed) {
		detail.Code = unconfirmed.code()
	}
	var unknownKey *RecipientKeyUnknownError
	if errors.As(err, &unknownKey) {
		detail.Code = ErrorCodeRecipientIdentityMismatch
	}
	var custodial *CustodialRecipientError
	if errors.As(err, &custodial) {
		detail.Code = ErrorCodeRecipientCustodialNoE2EE
		detail.Detail = ""
		if !custodial.Unverified {
			detail.Detail = strings.Join(custodial.Recipients, ", ")
		}
	}
	return detail
}

// ErrorCodeRecipientIdentityNotFound is the reason of a send to a name that no
// current member of the team has, as the service says it, or to an address that
// nobody holds. Nothing was sent.
const ErrorCodeRecipientIdentityNotFound = "recipient_identity_not_found"

// ErrorCodeRecipientRegistryUnavailable is the reason of a send that failed
// because the registry that says who holds the recipient's address did not
// answer, the service or this client. Nothing was sent, and the same send can
// be tried again.
const ErrorCodeRecipientRegistryUnavailable = "recipient_registry_unavailable"

// UnansweredReadError is a read that a send needs first, of a teammate or of the
// conversation, that nobody answered now: the service failed or was not
// reached, or could not say. It says nothing about what it asked for. The send
// was not made, and can be tried again.
type UnansweredReadError struct{ Err error }

func (e *UnansweredReadError) Error() string { return e.Err.Error() }

func (e *UnansweredReadError) Unwrap() error { return e.Err }

// NotSent is err, a read before a send that nobody answered, as a person is
// told it: what could not be checked, that nothing was sent, and the cause.
// It classifies as err does.
func NotSent(what string, err error) error { return &notSentError{what: what, err: err} }

type notSentError struct {
	what string
	err  error
}

func (e *notSentError) Error() string {
	cause := e.err.Error()
	if body, status, refused := refusalBody(e.err); refused {
		if _, text := responseDetail(body); text != "" {
			cause = fmt.Sprintf("HTTP %d: %s", status, text)
		}
	}
	return e.what + " Nothing was sent; send it again later.\nDetail: " + cause
}

func (e *notSentError) Unwrap() error { return e.err }

// RecipientRegistryUnavailable reports whether a send failed for that reason:
// the service's refusal with that code, or a read before the send that nobody
// answered. Any other 5xx answer does not say that nothing was sent.
func RecipientRegistryUnavailable(err error) bool {
	var unknown *SendOutcomeUnknownError
	if errors.As(err, &unknown) {
		return false
	}
	var unread *UnansweredReadError
	if errors.As(err, &unread) {
		return true
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusServiceUnavailable && RefusalCode(err) == ErrorCodeRecipientRegistryUnavailable
	}
	var resolution *RecipientResolutionError
	return errors.As(err, &resolution) && RegistryUnavailable(err)
}

// RegistryUnavailable reports whether a registry read failed without an
// answer: the registry unreachable, overloaded or failing. Every other error is
// about what the registry answered, which the caller refuses. The registry
// client and its resolver give a status in two types; both count.
func RegistryUnavailable(err error) bool {
	if errors.Is(err, errHomeUnread) {
		return true
	}
	if errors.As(err, new(*earlierFailure)) || errors.Is(err, errUnreadable) || errors.Is(err, ErrResponseTooLarge) {
		return true
	}
	if status, ok := HTTPStatusCode(err); ok {
		return status >= http.StatusInternalServerError || status == http.StatusTooManyRequests
	}
	var authority *FederationAuthorityError
	if errors.As(err, &authority) {
		return federationErrorSpecs[authority.Reason].Retryable
	}
	var transport *url.Error
	var network net.Error
	return errors.As(err, &transport) || errors.As(err, &network)
}

// RefusalCode is the server's code for a refusal: the code of its coded
// detail {"code", "message"}, else its top-level reason or code, or "" when err is no
// refusal by an aweb server or AWID registry or its body carries no code.
func RefusalCode(err error) string {
	body, _, refused := refusalBody(err)
	if !refused {
		return ""
	}
	code, _ := responseDetail(body)
	return code
}

// CodedRefusal is the server's own message for a refusal whose JSON detail is
// coded, {"code", "message"}, together with the refusal's error text, which a
// caller's error may wrap. ok is false for any other error.
func CodedRefusal(err error) (refusal, message string, ok bool) {
	var registryErr *RegistryError
	var apiErr *APIError
	var body string
	switch {
	case errors.As(err, &registryErr):
		refusal, body = registryErr.Error(), registryErr.Detail
	case errors.As(err, &apiErr):
		refusal, body = apiErr.Error(), apiErr.Body
	default:
		return "", "", false
	}
	var server struct {
		Detail struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"detail"`
	}
	if json.Unmarshal([]byte(body), &server) != nil || strings.TrimSpace(server.Detail.Code) == "" || strings.TrimSpace(server.Detail.Message) == "" {
		return "", "", false
	}
	return refusal, strings.TrimSpace(server.Detail.Message), true
}

// refusalBody is the response body and HTTP status of a refusal by an aweb
// server or AWID registry.
func refusalBody(err error) (body string, status int, refused bool) {
	var apiErr *APIError
	var registryErr *RegistryError
	if errors.As(err, &registryErr) {
		return registryErr.Detail, registryErr.StatusCode, true
	}
	if errors.As(err, &apiErr) {
		return apiErr.Body, apiErr.StatusCode, true
	}
	return "", 0, false
}

// responseDetail reads a JSON error body: a string detail is its text; a coded
// detail {"code", "message"} gives its code and its message as text; without
// a coded detail, a top-level reason is the code, or else a top-level code.
func responseDetail(body string) (code, text string) {
	var server struct {
		Detail any    `json:"detail"`
		Reason string `json:"reason"`
		Code   any    `json:"code"`
	}
	if json.Unmarshal([]byte(body), &server) != nil {
		return "", ""
	}
	if code = server.Reason; code == "" {
		code, _ = server.Code.(string)
	}
	switch detail := server.Detail.(type) {
	case string:
		text = detail
	case map[string]any:
		if coded, _ := detail["code"].(string); coded != "" {
			code = coded
		}
		text, _ = detail["message"].(string)
	}
	return code, text
}

// GrantRefusalCode is the code of an aweb server's refusal of an identity
// grant that ended, or "" for any other error: grant_revoked, grant_expired,
// grant_subject_inactive, or grant_issuer_revoked for a grant whose issuing
// certificate is revoked, superseded or unregistered. These are the codes the
// server's event stream closes with (IsAuthorityTerminalEvent) and the ones a
// seat stops on. The request path says them in its 403 detail, which is
// matched exactly (server/src/aweb/identity_grant_auth.py
// _require_request_grant_validity); an AWID registry's refusal is never one.
func GrantRefusalCode(err error) string {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		return ""
	}
	_, text := responseDetail(apiErr.Body)
	switch {
	case text == "grant revoked":
		return "grant_revoked"
	case text == "grant expired":
		return "grant_expired"
	case text == "grant subject identity is not active":
		return "grant_subject_inactive"
	case strings.HasPrefix(text, "grant issuing certificate revoked. "),
		strings.HasPrefix(text, "grant issuing certificate not registered. "):
		return "grant_issuer_revoked"
	}
	return ""
}
