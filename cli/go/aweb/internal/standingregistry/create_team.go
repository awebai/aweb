// Package standingregistry holds the controller writes whose claims the
// standing registry changed, for the clean client (aweb) only. The frozen aw
// keeps awid's (cli/go/awid at origin/main), which the frozen registry pairs
// with.
//
// The standing registry keeps the namespace controller's signed create_team
// act and accepts a team key only when that act names it (546950d831;
// docs/awid-sot.md, the team key act; docs/trust-model.md, the team
// controller). awid's controller write is unexported, so this package builds
// the same covering-v2 request from awid's exported parts: the canonical body,
// ControllerRequestPayload and the signed-request headers. Only the claims
// differ from awid's CreateTeam.
package standingregistry

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

type teamCreateRequest struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	TeamDIDKey  string `json:"team_did_key"`
	Visibility  string `json:"visibility,omitempty"`
}

// CreateTeam creates a private team at registryURL, the caller's pinned
// registry, whose key is teamDIDKey. Before anything is signed or sent, the
// registry is checked: the frozen registry is refused, and so is a registry
// that the domain's _awid record, read through resolver, does not allow
// (registrysel.CheckPin; docs/design/aweb-cli.md §1.2, §2.1). The namespace
// controller then signs the create_team act with claims {name, team_did_key},
// so the registry keeps the act naming the initial key. It sends once and
// never replays the write.
func CreateTeam(ctx context.Context, resolver awid.TXTResolver, registryURL, domain, name, displayName, teamDIDKey string, controllerKey ed25519.PrivateKey) (*awid.RegistryTeam, error) {
	domain = awconfig.NormalizeDomain(domain)
	name = strings.TrimSpace(name)
	teamDIDKey = strings.TrimSpace(teamDIDKey)
	if domain == "" || name == "" || teamDIDKey == "" {
		return nil, fmt.Errorf("domain, team name and team key are required")
	}
	if len(controllerKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("namespace controller key is required")
	}
	origin, err := awid.CanonicalRegistryServerOrigin(registryURL)
	if err != nil {
		return nil, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, origin); err != nil {
		return nil, err
	}
	path := "/v1/namespaces/" + url.PathEscape(domain) + "/teams"
	claims := map[string]any{"name": name, "team_did_key": teamDIDKey}
	body := teamCreateRequest{Name: name, DisplayName: strings.TrimSpace(displayName), TeamDIDKey: teamDIDKey, Visibility: "private"}
	var out awid.RegistryTeam
	if err := controllerWrite(ctx, http.MethodPost, origin, path, domain, "create_team", claims, body, controllerKey, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// controllerWrite is awid's (cli/go/awid/controller_request.go:110-172 at
// 8a93651be7) for a key held here, to an origin its caller has checked: the body is serialized once as canonical
// JSON, and those bytes are both signed and sent, under a covering-v2
// signature naming the registry's origin, the method, the escaped path, the
// body's hash and the operation's claims.
func controllerWrite(ctx context.Context, method, registryURL, path, domain, operation string, claims map[string]any, body any, key ed25519.PrivateKey, out any) error {
	aud, err := awid.CanonicalRegistryServerOrigin(registryURL)
	if err != nil {
		return err
	}
	raw, err := canonicalBody(body)
	if err != nil {
		return err
	}
	target, err := url.Parse(aud + path)
	if err != nil {
		return err
	}
	signedPath := target.EscapedPath()
	if target.RawQuery != "" {
		signedPath += "?" + target.RawQuery
	}
	timestamp := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	payload, err := awid.ControllerRequestPayload(aud, method, signedPath, raw, timestamp, domain, operation, claims)
	if err != nil {
		return err
	}
	didKey, signature, err := awid.KeySigner(key)(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, aud+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(awid.HeaderRequestTimestamp, timestamp)
	req.Header.Set(awid.HeaderSignedPayload, base64.RawURLEncoding.EncodeToString(payload))
	req.Header.Set("Authorization", "DIDKey "+didKey+" "+base64.RawStdEncoding.EncodeToString(signature))
	resp, err := awid.DoNoRedirectWithTimeout(http.DefaultClient, req, awid.APITimeout())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := awid.ReadAllBounded(resp.Body, awid.MaxResponseSize)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return registryError(resp.StatusCode, data)
	}
	return json.Unmarshal(data, out)
}

// canonicalBody is awid's sortedJSONBytes: the value as canonical JSON.
func canonicalBody(v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var generic any
	if err := decoder.Decode(&generic); err != nil {
		return nil, err
	}
	encoded, err := awid.CanonicalJSONValue(generic)
	if err != nil {
		return nil, err
	}
	return []byte(encoded), nil
}

// registryError is awid's parseRegistryError, so callers can test the
// registry's code with awid's helpers.
func registryError(status int, body []byte) error {
	regErr := &awid.RegistryError{StatusCode: status, Detail: string(body)}
	var parsed struct {
		Detail any `json:"detail"`
	}
	if err := json.Unmarshal(body, &parsed); err == nil {
		if detail, ok := parsed.Detail.(map[string]any); ok {
			if code, ok := detail["code"].(string); ok {
				regErr.Code = awid.SanitizeErrorText(code)
			}
			if message, ok := detail["message"].(string); ok {
				regErr.Message = awid.SanitizeErrorText(message)
			}
		}
	}
	return regErr
}
