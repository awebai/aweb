package awid

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
)

// Onboarding HTTP helpers for the hosted onboarding endpoints.
//
// These helpers live in the awid package alongside the other HTTP client
// code, but they speak to the hosted onboarding service, not to the awid
// registry. The split-authority rule: the CLI signs its own awid operations
// (DID registration) and its own onboarding requests; the hosted service
// signs its own controller operations (namespace / team / cert registration
// at awid). Neither side signs for the other.

// onboardingDIDKeyHeaders builds the DIDKey auth headers for an onboarding endpoint call.
// The caller provides the exact body bytes that will be transmitted; this
// function does not re-marshal anything.
//
// The signed envelope is built by the shared onboardingDIDKeySignPayload helper,
// which is also used by claim-human so both onboarding endpoints produce
// byte-identical canonical payloads.
func onboardingDIDKeyHeaders(
	method, path string,
	body []byte,
	signingKey ed25519.PrivateKey,
) map[string]string {
	timestamp := time.Now().UTC().Format(time.RFC3339)
	payload := onboardingDIDKeySignPayload(method, path, timestamp, body)
	sig := signaturewire.SignBytes(signingKey, payload)
	did := ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
	return map[string]string{
		"Authorization":    fmt.Sprintf("DIDKey %s %s", did, base64.RawStdEncoding.EncodeToString(sig)),
		"X-AWEB-Timestamp": timestamp,
	}
}

// DIDKeyProofHeaders proves the caller holds signingKey on a request whose
// Authorization header carries other authority, such as a team API key. The
// signature is the onboarding DIDKey envelope over the exact body bytes,
// carried in X-AWEB-DIDKey-Signature with the same "DIDKey <did> <sig>" form,
// and the envelope's timestamp in X-AWEB-DIDKey-Timestamp. X-AWEB-Timestamp
// is not sent: on a request whose Authorization is not DIDKey, a server's
// team-certificate auth would read it as a malformed team-certificate call.
func DIDKeyProofHeaders(method, path string, body []byte, signingKey ed25519.PrivateKey) map[string]string {
	headers := onboardingDIDKeyHeaders(method, path, body, signingKey)
	return map[string]string{
		DIDKeyProofHeader:          headers["Authorization"],
		DIDKeyProofTimestampHeader: headers["X-AWEB-Timestamp"],
	}
}

// DIDKeyProofHeader and DIDKeyProofTimestampHeader carry a DIDKey proof
// beside other authorization.
const (
	DIDKeyProofHeader          = "X-AWEB-DIDKey-Signature"
	DIDKeyProofTimestampHeader = "X-AWEB-DIDKey-Timestamp"
)

// postJSONWithHeaders sends a POST with a pre-marshaled body and a set of
// headers (e.g. a DIDKey auth envelope). It guarantees the body bytes
// after HTTP decoding are exactly the bytes the caller provided —
// critical for body_sha256-based authentication.
func postJSONWithHeaders(
	ctx context.Context,
	baseURL, path string,
	bodyBytes []byte,
	headers map[string]string,
	out any,
) error {
	requestPath := path
	if strings.HasSuffix(strings.TrimRight(baseURL, "/"), "/api") && strings.HasPrefix(requestPath, "/api/") {
		requestPath = strings.TrimPrefix(requestPath, "/api")
	}
	u := strings.TrimRight(baseURL, "/") + requestPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := DoServerRequest(&http.Client{Timeout: APITimeout(), Transport: NewAPITransport()}, req, baseURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &RegistryError{StatusCode: resp.StatusCode, Detail: ReadErrorExcerpt(resp.Body)}
	}

	data, err := ReadAllBounded(resp.Body, MaxResponseSize)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}
