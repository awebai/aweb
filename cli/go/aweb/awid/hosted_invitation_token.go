package awid

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// HostedInvitationTokenInputLimit is the released stdin limit, including
// surrounding whitespace. The service's request DTO may impose a smaller bound.
const HostedInvitationTokenInputLimit = 64 * 1024

// HostedInvitationToken holds an unsigned routing envelope, not a verified
// invitation. Encoded is the explicit bearer accessor; ServiceURL is only a
// locator. Neither version 1 nor successful parsing proves fixed-subject
// issuance, membership, the selected team, or the service's authority.
type HostedInvitationToken struct {
	// Keep bearer bytes out of ordinary formatting even when this value occurs
	// in a caller's unexported container, where fmt cannot call our Formatter.
	fields func() (encoded, service, inner string)
}

func (t HostedInvitationToken) Encoded() string {
	if t.fields == nil {
		return ""
	}
	encoded, _, _ := t.fields()
	return encoded
}

func (t HostedInvitationToken) ServiceURL() string {
	if t.fields == nil {
		return ""
	}
	_, service, _ := t.fields()
	return service
}

func (t HostedInvitationToken) Format(s fmt.State, _ rune) {
	fmt.Fprint(s, "hosted invitation token (bearer and locator withheld)")
}

// MatchesService compares routing selections, preserving the released origin
// versus /api equivalence and every other mount component. It verifies no
// registry server record or authority and performs no network request.
func (t HostedInvitationToken) MatchesService(selected string) bool {
	service, err := invitationServiceURL(selected)
	return err == nil && t.ServiceURL() != "" && strings.TrimSuffix(service, "/api") == strings.TrimSuffix(t.ServiceURL(), "/api")
}

// HostedInvitationTokenError contains only fixed diagnostics. Parser and reader
// errors can contain the supplied capability and are deliberately not wrapped.
type HostedInvitationTokenError struct {
	code, message string
	exit          int
}

func (e *HostedInvitationTokenError) Error() string { return e.code + ": " + e.message }
func (e *HostedInvitationTokenError) Code() string  { return e.code }
func (e *HostedInvitationTokenError) ExitCode() int { return e.exit }

func malformedInvitationToken() *HostedInvitationTokenError {
	return &HostedInvitationTokenError{"malformed_token", "Invite token is malformed or incomplete; request a new shareable invite.", 1}
}

func unsupportedInvitationToken() *HostedInvitationTokenError {
	return &HostedInvitationTokenError{"unsupported_version", "Invite token version is not supported; upgrade the CLI or request a supported invite.", 1}
}

// ReadHostedInvitationToken ports the released inspect stdin owner at
// cli/go/cmd/aw/team_invite_inspect_token.go:35-53. It reads one token through
// EOF with a bounded read, without consulting any identity or ambient service.
func ReadHostedInvitationToken(reader io.Reader) (HostedInvitationToken, error) {
	if reader == nil {
		return HostedInvitationToken{}, &HostedInvitationTokenError{"malformed_token", "Supply one invite token on stdin, then close the pipe.", 2}
	}
	data, err := io.ReadAll(io.LimitReader(reader, HostedInvitationTokenInputLimit+1))
	if err != nil {
		return HostedInvitationToken{}, &HostedInvitationTokenError{"malformed_token", "Cannot read invite token; supply one token on stdin, then close the pipe.", 2}
	}
	return ParseHostedInvitationToken(string(data))
}

var hostedInvitationLegacyToken = regexp.MustCompile(`^aw_inv_[A-Za-z0-9_-]{43}$`)
var hostedInvitationVersionPrefix = regexp.MustCompile(`^aw_inv_v[0-9]+_`)
var hostedInvitationInnerToken = regexp.MustCompile(`^aw_inv_[A-Za-z0-9_-]+$`)

// ParseHostedInvitationToken ports the released hosted inspect envelope owner
// (team_invite_inspect_token.go:56-91), not its permissive legacy join fallback.
// It preserves the original encoded token unchanged after stdin whitespace is
// removed. Callers must forward that whole token, never its inner bearer or a
// re-encoded envelope, to the new fixed-profile paths only.
func ParseHostedInvitationToken(input string) (HostedInvitationToken, error) {
	if len(input) > HostedInvitationTokenInputLimit {
		return HostedInvitationToken{}, &HostedInvitationTokenError{"malformed_token", "Invite token input exceeds 65536 bytes; supply only one token.", 2}
	}
	token := strings.TrimSpace(input)
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return HostedInvitationToken{}, &HostedInvitationTokenError{"malformed_token", "Supply one invite token line on stdin, then close the pipe.", 2}
	}
	for _, c := range token {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return HostedInvitationToken{}, malformedInvitationToken()
		}
	}
	// A legacy random suffix can start v1_. It carries no routing locator.
	if hostedInvitationLegacyToken.MatchString(token) {
		return HostedInvitationToken{}, &HostedInvitationTokenError{"malformed_token", "A hosted invite envelope with a server URL is required; request a new shareable invite.", 1}
	}
	const prefix = "aw_inv_v1_"
	if !strings.HasPrefix(token, prefix) {
		if hostedInvitationVersionPrefix.MatchString(token) {
			return HostedInvitationToken{}, unsupportedInvitationToken()
		}
		return HostedInvitationToken{}, malformedInvitationToken()
	}
	var envelope struct {
		Version int    `json:"v"`
		Token   string `json:"t"`
		Service string `json:"a"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, prefix))
	if err != nil || json.Unmarshal(raw, &envelope) != nil {
		return HostedInvitationToken{}, malformedInvitationToken()
	}
	if envelope.Version != 1 {
		return HostedInvitationToken{}, unsupportedInvitationToken()
	}
	if len(envelope.Token) > 256 || !hostedInvitationInnerToken.MatchString(envelope.Token) {
		return HostedInvitationToken{}, malformedInvitationToken()
	}
	service, err := invitationServiceURL(envelope.Service)
	if err != nil || strings.Contains(service, envelope.Token) || strings.Contains(service, strings.TrimPrefix(envelope.Token, "aw_inv_")) {
		return HostedInvitationToken{}, malformedInvitationToken()
	}
	return HostedInvitationToken{fields: func() (string, string, string) { return token, service, envelope.Token }}, nil
}

// Port the generic released selection normalization (service_url.go:10-30),
// with inspect's credential/query/fragment guard and transport's empty-query
// guard. Keep the API mount; this is not a registry-origin normalizer. No
// operator-specific hostname remapping or service discovery is performed.
func invitationServiceURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Hostname()) == "" {
		return "", malformedInvitationToken()
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	u.RawPath = ""
	return strings.TrimSuffix(u.String(), "/"), nil
}

// DiagnosticPrefix is the serving encoder's public eight-character prefix of
// the token, which names it in listings and opens nothing.
func (t HostedInvitationToken) DiagnosticPrefix() string {
	if t.fields == nil {
		return ""
	}
	_, _, inner := t.fields()
	prefix, found := strings.CutPrefix(inner, "aw_inv_")
	if !found || len(prefix) < 8 {
		return ""
	}
	return prefix[:8]
}

// Match the serving encoder's public eight-character diagnostic prefix without
// exposing or separately forwarding the inner bearer.
func (t HostedInvitationToken) hasDiagnosticPrefix(prefix string) bool {
	if t.fields == nil || len(prefix) != 8 {
		return false
	}
	_, _, inner := t.fields()
	return strings.HasPrefix(inner, "aw_inv_"+prefix)
}
