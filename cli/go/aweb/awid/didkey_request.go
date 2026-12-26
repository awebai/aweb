package awid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
)

// DIDKeyRequestHeadersForAudience signs an exact request body for a particular
// service origin, so a request seen by one service cannot be replayed at
// another, on another path or with another body. The receiving endpoint must
// verify it and separately establish the signer's authority.
func DIDKeyRequestHeadersForAudience(method, path, audience string, body []byte, signingKey ed25519.PrivateKey) (map[string]string, error) {
	if len(signingKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("a native signing key is required")
	}
	audience = strings.TrimSpace(audience)
	origin, err := url.Parse(audience)
	if err != nil || (origin.Scheme != "https" && origin.Scheme != "http") || origin.Host == "" || origin.User != nil || audience != origin.Scheme+"://"+origin.Host {
		return nil, fmt.Errorf("audience must be an HTTP(S) origin")
	}
	if strings.TrimSpace(method) == "" || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\r\n?#") {
		return nil, fmt.Errorf("an HTTP method and exact URL path are required")
	}
	timestamp := time.Now().UTC().Format(time.RFC3339)
	payload := didKeyRequestPayload(audience, method, path, timestamp, body)
	did := ComputeDIDKey(signingKey.Public().(ed25519.PublicKey))
	return map[string]string{
		"Authorization":    "DIDKey " + did + " " + signaturewire.SignStd(signingKey, payload),
		"X-AWEB-Timestamp": timestamp,
	}, nil
}

// didKeyRequestPayload is the canonical JSON a DIDKey request credential signs:
//
//	{"aud":"<origin>","body_sha256":"<hex>","method":"<METHOD>","path":"<PATH>","timestamp":"<ISO8601>"}
//
// Keys are in lexicographic order with no whitespace, and <, >, & and
// non-ASCII are written as themselves, as Python's canonical_json_bytes does
// on the verifier's side. The method is written in upper case and the path
// trimmed; body is the exact bytes sent, and an empty body hashes the empty
// string.
func didKeyRequestPayload(audience, method, path, timestamp string, body []byte) []byte {
	normalizedMethod := strings.ToUpper(strings.TrimSpace(method))
	normalizedPath := strings.TrimSpace(path)

	h := sha256.Sum256(body)
	bodyHash := hex.EncodeToString(h[:])

	var b strings.Builder
	b.WriteString(`{"aud":`)
	encodeJSONString(&b, audience)
	b.WriteString(`,"body_sha256":`)
	encodeJSONString(&b, bodyHash)
	b.WriteString(`,"method":`)
	encodeJSONString(&b, normalizedMethod)
	b.WriteString(`,"path":`)
	encodeJSONString(&b, normalizedPath)
	b.WriteString(`,"timestamp":`)
	encodeJSONString(&b, timestamp)
	b.WriteByte('}')
	return []byte(b.String())
}

// encodeJSONString writes s as a JSON string literal into b, with HTML
// escaping disabled so the output matches Python's json.dumps(...,
// ensure_ascii=False). Used by didKeyRequestPayload so signed envelope
// bytes are byte-identical across the Go CLI and the Python verifier
// even if a field value contains <, >, or &.
func encodeJSONString(b *strings.Builder, s string) {
	// A string always encodes.
	encoded, _ := CanonicalJSONValue(s)
	b.WriteString(encoded)
}
