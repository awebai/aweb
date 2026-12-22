package awid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// MemberStandingSource supplies the complete ordered statement array before
// the existing v2 request signer runs. Sources select their own trusted issuer;
// a response never selects it. The shared signer selects it by operation;
// the ordinary source is never consulted for a live authority act.
type MemberStandingSource interface {
	Statements(context.Context) ([]json.RawMessage, error)
	Renew()
}

// MemberStandingError means the selected client has no usable ordinary
// standing to present. A subscription must surface this refusal rather than
// hide it as an event-connection failure.
type MemberStandingError struct{ Err error }

func (e *MemberStandingError) Error() string { return "member standing: " + e.Err.Error() }
func (e *MemberStandingError) Unwrap() error { return e.Err }

// SetMemberStandingSource configures ordinary member evidence on a selected
// client. Its live operations still use their existing live check and acquire
// no team statement. Other auth families never consult this source.
func (c *Client) SetMemberStandingSource(source MemberStandingSource) {
	c.standingSource, c.standingOnConnect = source, false
}

// SetConnectIDStandingSource configures the separately acquired ID-only
// exception for cross-issuer connect. It uses the same v2 signer and does not
// acquire a team proof or replace connect's live authority check.
func (c *Client) SetConnectIDStandingSource(source MemberStandingSource) {
	c.standingSource, c.standingOnConnect = source, true
}

func (c *Client) standingSourceForRequest(req *http.Request) MemberStandingSource {
	if c.standingSource == nil {
		return nil
	}
	path := req.URL.Path
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return c.standingSource
	}
	path, inside := strings.CutPrefix(path, strings.TrimSuffix(base.Path, "/"))
	if !inside || !strings.HasPrefix(path, "/") {
		if c.standingOnConnect {
			return nil
		}
		return c.standingSource
	}
	connect := req.Method == http.MethodPost && path == "/v1/connect"
	if c.standingOnConnect {
		if connect {
			return c.standingSource
		}
		return nil
	}
	if liveAuthorityOperation(req.Method, path) {
		return nil
	}
	return c.standingSource
}

// Match the server's live dependency at the actual method and operation,
// relative to its configured API base (team-auth-envelope-v2, ordinary member
// standing). Reads on these resources remain ordinary. This changes only
// what evidence is carried; the server still decides authority independently.
func liveAuthorityOperation(method, path string) bool {
	if method == http.MethodPut && path == "/v1/agents/me/encryption-key" {
		return true
	}
	if method == http.MethodPatch && path == "/v1/agents/me/inbound-mode" {
		return true
	}
	if method != http.MethodPost {
		return false
	}
	switch path {
	case "/v1/connect", "/v1/identity-grants", "/v1/apps/install":
		return true
	}
	parts := strings.Split(strings.TrimPrefix(path, "/v1/"), "/")
	if len(parts) == 3 && parts[0] == "apps" && parts[1] != "" {
		return parts[2] == "reverify" || parts[2] == "uninstall"
	}
	if len(parts) == 4 && parts[0] == "apps" && parts[2] != "" {
		switch parts[1] {
		case "requests":
			return parts[3] == "approve" || parts[3] == "decline"
		case "hook-bindings":
			return parts[3] == "activate" || parts[3] == "revoke"
		}
	}
	return false
}

// StandingClaims is the shared signer's custom claims for an ordinary team
// request: the source's complete ordered statement array under "standing".
func StandingClaims(ctx context.Context, source MemberStandingSource) (map[string]any, error) {
	statements, err := source.Statements(ctx)
	if err != nil {
		return nil, &MemberStandingError{Err: err}
	}
	claims, err := standingClaims(statements)
	if err != nil {
		return nil, &MemberStandingError{Err: err}
	}
	return map[string]any{"standing": claims}, nil
}

func standingClaims(statements []json.RawMessage) ([]any, error) {
	if len(statements) < 1 || len(statements) > 2 {
		return nil, fmt.Errorf("standing source must supply one or two statements")
	}
	claims := make([]any, 0, len(statements))
	for _, raw := range statements {
		value, err := strictjson.ParseStrict(raw)
		if err != nil {
			return nil, err
		}
		if _, ok := value.(map[string]any); !ok {
			return nil, fmt.Errorf("standing source supplied a non-object")
		}
		claims = append(claims, value)
	}
	return claims, nil
}

// refreshMemberStanding retries only an explicit pre-effect standing refusal,
// once per operation. Other 401/403 responses and transport failures do not
// cause statement renewal or replay a request.
func (c *Client) refreshMemberStanding(req *http.Request, resp *http.Response) (bool, error) {
	source := c.standingSourceForRequest(req)
	if source == nil || c.teamCertificateHeader() == "" || (resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden) {
		return false, nil
	}
	data, err := ReadAllBounded(resp.Body, MaxResponseSize)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(data))
	if err != nil {
		return false, err
	}
	var refusal struct {
		Detail struct {
			Code string `json:"code"`
		} `json:"detail"`
	}
	if json.Unmarshal(data, &refusal) != nil {
		return false, nil
	}
	switch refusal.Detail.Code {
	case "standing_required", "standing_invalid":
		source.Renew()
		return true, nil
	case "standing_denied":
		source.Renew()
		if reconnector, ok := source.(MemberStandingReconnector); ok {
			reconnector.ReconnectForStanding(req.Context())
		}
		return true, nil
	}
	return false, nil
}

// MemberStandingReconnector is a source that can connect its holder to the
// service again, once, when the service refused a request standing_denied:
// a connection made without the holder's ID statement records no ID handle,
// and every later request of that connection is denied until it connects
// again (aweb-adyx.43.3.1). The source decides whether that applies and
// reports whether it connected; the request is retried once either way, as
// for any standing refusal, and the server still decides.
type MemberStandingReconnector interface {
	ReconnectForStanding(context.Context) bool
}

// IDStatementSource is shared with the cross-issuer holder. The ordinary
// source carries its result second; connect carries the same result alone.
type IDStatementSource interface {
	Statement(context.Context, string) (json.RawMessage, bool, error)
	Renew()
}

// CachedMemberStanding is evidence acquired from a selected registry. Key is
// recorded from that registry's authenticated signing-key read, never from the
// statement. Reuse verifies the original statement and exact binding again.
type CachedMemberStanding struct {
	Statement   string `yaml:"statement"`
	RegistryKey string `yaml:"registry_key"`
}

// VerifyMemberStanding ports awid.member_standing.verify_statement's wire and
// binding checks. Only the server's applied feed can decide current standing.
func VerifyMemberStanding(raw []byte, issuer, registryKey, fingerprint, memberDID string, now time.Time) (time.Time, error) {
	if _, err := strictjson.ParseStrict(raw); err != nil {
		return time.Time{}, fmt.Errorf("standing JSON: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return time.Time{}, fmt.Errorf("standing object: %w", err)
	}
	names := []string{"certificate_sha256", "member_did_key", "issuer", "cut", "handle", "expires_at", "signature"}
	if len(fields) != len(names) {
		return time.Time{}, fmt.Errorf("standing must carry exactly its six claims and signature")
	}
	values := map[string]string{}
	for _, name := range names {
		var value string
		if err := json.Unmarshal(fields[name], &value); err != nil {
			return time.Time{}, fmt.Errorf("standing %s must be a string", name)
		}
		values[name] = value
	}
	if values["issuer"] != issuer || values["certificate_sha256"] != fingerprint || values["member_did_key"] != memberDID {
		return time.Time{}, fmt.Errorf("standing does not bind the selected registry, certificate and member key")
	}
	if decoded, err := hex.DecodeString(values["certificate_sha256"]); err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != values["certificate_sha256"] {
		return time.Time{}, fmt.Errorf("standing certificate digest is not canonical")
	}
	cut := values["cut"]
	position, err := strconv.ParseInt(cut, 10, 64)
	if err != nil || position < 0 || strconv.FormatInt(position, 10) != cut {
		return time.Time{}, fmt.Errorf("standing cut is not canonical")
	}
	handle, err := signaturewire.DecodeCanonicalURL(values["handle"])
	if err != nil || len(handle) != 16 {
		return time.Time{}, fmt.Errorf("standing handle is not canonical")
	}
	expiry, err := time.Parse("2006-01-02T15:04:05Z", values["expires_at"])
	if err != nil || expiry.Format("2006-01-02T15:04:05Z") != values["expires_at"] || !now.Before(expiry) {
		return time.Time{}, fmt.Errorf("standing is expired or its expiry is malformed")
	}
	signature, err := signaturewire.DecodeCanonicalURL(values["signature"])
	if err != nil || len(signature) != ed25519.SignatureSize {
		return time.Time{}, fmt.Errorf("standing signature is not canonical")
	}
	delete(values, "signature")
	canonical, err := CanonicalJSONValue(values)
	if err != nil {
		return time.Time{}, err
	}
	key, err := ExtractPublicKey(registryKey)
	if err != nil {
		return time.Time{}, fmt.Errorf("registry signing key: %w", err)
	}
	if !signaturewire.Verify(signaturewire.Proof{PublicKey: key, Payload: []byte("aweb.member-standing/1\n" + canonical), Signature: signature}) {
		return time.Time{}, fmt.Errorf("standing registry signature does not verify")
	}
	return expiry, nil
}

// TeamCertificateFingerprint includes the complete signed certificate, as the
// Python checked-certificate fingerprint does (awid-sot, member standing).
func TeamCertificateFingerprint(cert *TeamCertificate) (string, error) {
	if cert == nil {
		return "", fmt.Errorf("team certificate is required")
	}
	raw, err := json.Marshal(cert)
	if err != nil {
		return "", err
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return "", err
	}
	canonical, err := CanonicalJSONValue(fields)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(digest[:]), nil
}

func (c *RegistryClient) RegistrySigningKey(ctx context.Context, registryURL string) (string, error) {
	var out struct {
		DIDKey string `json:"did_key"`
	}
	if err := c.requestJSON(ctx, "GET", registryURL, "/v1/registry/signing-key", nil, nil, &out); err != nil {
		return "", err
	}
	if _, err := ExtractPublicKey(out.DIDKey); err != nil {
		return "", fmt.Errorf("registry signing key: %w", err)
	}
	return out.DIDKey, nil
}
