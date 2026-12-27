package awid

// Pure codecs for docs/id-certificates.md. Signature validity is not parent
// authority or current identity validity; the chain verifier checks those facts.
import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/mr-tron/base58"
)

const (
	IDCertificatePrefix   = "aweb.id-certificate/1\n"
	IDChainMaxDepth       = 8
	IDChainMaxBytes       = 6144
	IDChainHeaderMaxBytes = 8192
)

var (
	idCertificateLabel   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	idCertificateInteger = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)$`)
	idCertificateB64URL  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// IDCertificateError carries a stable refusal code, independent of prose.
type IDCertificateError struct{ Code string }

// Error returns the stable refusal code without including the rejected artifact.
func (e *IDCertificateError) Error() string     { return e.Code }
func idCertificateRefusal(code IDRefusal) error { return &IDCertificateError{Code: string(code)} }

// IDCertificateErrorCode preserves the released string-code accessor through
// wrapped errors. New typed comparisons can use IDRefusalCode.
func IDCertificateErrorCode(err error) string {
	var e *IDCertificateError
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
func idCertificateJSONValue(value any) error {
	switch v := value.(type) {
	case nil, bool, int, int64, uint64:
		return nil
	case json.Number:
		if !idCertificateInteger.MatchString(v.String()) {
			return idCertificateRefusal(IDRefusalInvalidShape)
		}
	case string:
		if !utf8.ValidString(v) {
			return idCertificateRefusal(IDRefusalInvalidJson)
		}
	case []any:
		for _, item := range v {
			if err := idCertificateJSONValue(item); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, item := range v {
			if !utf8.ValidString(k) {
				return idCertificateRefusal(IDRefusalInvalidJson)
			}
			if err := idCertificateJSONValue(item); err != nil {
				return err
			}
		}
	default:
		return idCertificateRefusal(IDRefusalInvalidShape)
	}
	return nil
}
func idCertificateCanonical(value any) ([]byte, error) {
	if err := idCertificateJSONValue(value); err != nil {
		return nil, err
	}
	raw, err := CanonicalJSONValue(value)
	if err != nil {
		return nil, idCertificateRefusal(IDRefusalInvalidJson)
	}
	return []byte(raw), nil
}

// IDCertificateSigningBytes also supports negative-shape fixtures. Computing a
// digest does not validate or confer authority on a certificate.
func IDCertificateSigningBytes(c map[string]any) ([]byte, error) {
	raw, err := idCertificateCanonical(c)
	if err != nil {
		return nil, err
	}
	return append([]byte(IDCertificatePrefix), raw...), nil
}

// IDCertificateID hashes the domain-separated signing bytes. A digest is not
// evidence of a valid signature, current registration or authorized ancestry.
func IDCertificateID(c map[string]any) (string, error) {
	raw, err := IDCertificateSigningBytes(c)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), nil
}

// IDCertificateDomain reports whether value is a domain an ID certificate
// can name: lowercase DNS labels, at most 253 characters.
func IDCertificateDomain(value any) bool {
	d, ok := value.(string)
	if !ok || len(d) > 253 {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if !idCertificateLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// A nonidentity canonical point is in the prime subgroup iff undoing its
// cofactor multiplication with 8^-1 mod L recovers the same point. The library
// performs the point arithmetic; no new curve implementation is introduced.
func idCertificatePrimePoint(raw []byte) bool { return signaturewire.PrimePoint(raw) }

// IDTreeEnrollmentResult is a parsed location claim, not verified authority.
// State is enrolled, not_enrolled, unknown (absent), or malformed (present).
type IDTreeEnrollmentResult struct {
	State  string  `json:"state"`
	Domain *string `json:"domain"`
}

// KeyResponseIDTree parses the id_tree projection of a valid key response.
// It performs no I/O. Malformed or absent evidence is never proven legacy.
func KeyResponseIDTree(response map[string]any) IDTreeEnrollmentResult {
	if response == nil {
		return IDTreeEnrollmentResult{State: "malformed"}
	}
	value, present := response["id_tree"]
	if !present {
		return IDTreeEnrollmentResult{State: "unknown"}
	}
	malformed := IDTreeEnrollmentResult{State: "malformed"}
	tree, ok := value.(map[string]any)
	if !ok {
		return malformed
	}
	enrolled, ok := tree["enrolled"].(bool)
	if !ok {
		return malformed
	}
	if !enrolled {
		if len(tree) == 1 {
			return IDTreeEnrollmentResult{State: "not_enrolled"}
		}
		return malformed
	}
	domain, ok := tree["domain"].(string)
	if len(tree) != 2 || !ok || !IDCertificateDomain(domain) {
		return malformed
	}
	return IDTreeEnrollmentResult{State: "enrolled", Domain: &domain}
}

func idCertificateIDValid(value any, keyOnly bool) bool {
	id, ok := value.(string)
	if !ok {
		return false
	}
	if strings.HasPrefix(id, "did:key:") {
		k, e := ExtractPublicKey(id)
		return e == nil && ComputeDIDKey(k) == id && idCertificatePrimePoint(k)
	}
	if !keyOnly && strings.HasPrefix(id, "did:aw:") {
		b, e := DecodeStableID(strings.TrimPrefix(id, "did:aw:"))
		return e == nil && "did:aw:"+base58.Encode(b) == id
	}
	return false
}
func idCertificateExactFields(value map[string]any, names ...string) bool {
	if len(value) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := value[name]; !ok {
			return false
		}
	}
	return true
}

var recordTimestampRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

func recordVersionIsOne(value any) bool {
	switch v := value.(type) {
	case int:
		return v == 1
	case json.Number:
		return v.String() == "1"
	default:
		return false
	}
}

func idCertificateShape(signed map[string]any) (map[string]any, error) {
	invalid := idCertificateRefusal(IDRefusalInvalidShape)
	if !idCertificateExactFields(signed, "certificate", "signature") {
		return nil, invalid
	}
	c, ok := signed["certificate"].(map[string]any)
	if !ok || !idCertificateExactFields(c, "v", "type", "id", "domain", "parent", "kind", "issuer_key", "issued_at") {
		return nil, invalid
	}
	if !recordVersionIsOne(c["v"]) || c["type"] != "aweb.id-certificate" {
		return nil, invalid
	}
	if e := idCertificateBinding(c); e != nil {
		return nil, e
	}
	if !idCertificateIDValid(c["issuer_key"], true) {
		return nil, invalid
	}
	issued, ok := c["issued_at"].(string)
	if !ok || !recordTimestampRE.MatchString(issued) {
		return nil, invalid
	}
	if instant, e := time.Parse("2006-01-02T15:04:05Z", issued); e != nil || instant.Year() < 1 {
		return nil, invalid
	}
	return c, nil
}

// idCertificateBinding checks the id/domain/parent/kind fields that a
// certificate and a child request share.
func idCertificateBinding(c map[string]any) error {
	invalid := idCertificateRefusal(IDRefusalInvalidShape)
	if c["kind"] != "human" && c["kind"] != "agent" {
		return idCertificateRefusal(IDRefusalInvalidKind)
	}
	if !idCertificateIDValid(c["id"], false) {
		return invalid
	}
	if c["kind"] == "human" && !strings.HasPrefix(c["id"].(string), "did:aw:") {
		return invalid
	}
	if !IDCertificateDomain(c["domain"]) {
		return idCertificateRefusal(IDRefusalInvalidDomain)
	}
	p, ok := c["parent"].(map[string]any)
	if !ok || !idCertificateExactFields(p, "kind", "id") {
		return invalid
	}
	switch p["kind"] {
	case "namespace":
		if !IDCertificateDomain(p["id"]) {
			return idCertificateRefusal(IDRefusalInvalidDomain)
		}
		if p["id"] != c["domain"] {
			return idCertificateRefusal(IDRefusalDomainMismatch)
		}
	case "identity":
		if !idCertificateIDValid(p["id"], false) {
			return invalid
		}
	default:
		return invalid
	}
	return nil
}
func idCertificateDecodeB64(value string) ([]byte, error) {
	if !idCertificateB64URL.MatchString(value) {
		return nil, idCertificateRefusal(IDRefusalInvalidEncoding)
	}
	b, e := signaturewire.DecodeCanonicalURL(value)
	if e != nil {
		return nil, idCertificateRefusal("invalid_encoding")
	}
	return b, nil
}

// VerifyIDCertificate checks shape before crypto and uses the caller's
// independently selected issuer key. Full-chain authority checks remain required.
func VerifyIDCertificate(signed map[string]any, issuer string) error {
	c, e := idCertificateShape(signed)
	if e != nil {
		return e
	}
	b, e := idSignatureBytes(signed["signature"])
	if e != nil {
		return e
	}
	if c["issuer_key"] != issuer {
		return idCertificateRefusal(IDRefusalInvalidSignature)
	}
	return idStrictVerify(issuer, b, func() ([]byte, error) { return IDCertificateSigningBytes(c) })
}

// idSignatureBytes decodes a strict base64url Ed25519 signature.
func idSignatureBytes(signature any) ([]byte, error) {
	sig, ok := signature.(string)
	if !ok {
		return nil, idCertificateRefusal(IDRefusalInvalidEncoding)
	}
	b, e := idCertificateDecodeB64(sig)
	if e != nil {
		return nil, e
	}
	if len(b) != ed25519.SignatureSize {
		return nil, idCertificateRefusal(IDRefusalInvalidEncoding)
	}
	return b, nil
}

// idStrictVerify applies the ID Ed25519 profile to a signature by key, whose
// own point the caller has already checked at shape time. A signature of the
// wrong length is refused here, whatever the caller checked.
func idStrictVerify(key string, b []byte, payload func() ([]byte, error)) error {
	if !signaturewire.ValidIDSignatureShape(b) {
		return idCertificateRefusal("invalid_signature")
	}
	k, e := ExtractPublicKey(key)
	if e != nil {
		return idCertificateRefusal(IDRefusalInvalidSignature)
	}
	message, e := payload()
	if e != nil {
		return e
	}
	if !signaturewire.Verify(signaturewire.Proof{PublicKey: k, Payload: message, Signature: b}) {
		return idCertificateRefusal("invalid_signature")
	}
	return nil
}
func idCertificateBundleShape(bundle map[string]any) error {
	if !idCertificateExactFields(bundle, "v", "type", "certificates") || !recordVersionIsOne(bundle["v"]) || bundle["type"] != "aweb.id-chain" {
		return idCertificateRefusal(IDRefusalInvalidShape)
	}
	certs, ok := bundle["certificates"].([]any)
	if !ok || len(certs) == 0 {
		return idCertificateRefusal(IDRefusalInvalidShape)
	}
	if len(certs) > IDChainMaxDepth {
		return idCertificateRefusal(IDRefusalDepthExceeded)
	}
	for _, v := range certs {
		signed, ok := v.(map[string]any)
		if !ok {
			return idCertificateRefusal(IDRefusalInvalidShape)
		}
		c, e := idCertificateShape(signed)
		if e != nil {
			return e
		}
		if e := VerifyIDCertificate(signed, c["issuer_key"].(string)); e != nil {
			return e
		}
	}
	return nil
}

func EncodeIDChainHeader(bundle map[string]any) (string, error) {
	b, e := idCertificateCanonical(bundle)
	if e != nil {
		return "", e
	}
	if len(b) > IDChainMaxBytes {
		return "", idCertificateRefusal("bundle_too_large")
	}
	if e := idCertificateBundleShape(bundle); e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Read each key once; the standard JSON map decoder otherwise overwrites dupes.
func idCertificateJSON(d *json.Decoder) (any, error) {
	token, e := d.Token()
	if e != nil {
		return nil, idCertificateRefusal(IDRefusalInvalidJson)
	}
	switch v := token.(type) {
	case json.Delim:
		switch v {
		case '{':
			out := map[string]any{}
			for d.More() {
				kt, e := d.Token()
				if e != nil {
					return nil, idCertificateRefusal(IDRefusalInvalidJson)
				}
				k, ok := kt.(string)
				if !ok {
					return nil, idCertificateRefusal(IDRefusalInvalidJson)
				}
				if _, exists := out[k]; exists {
					return nil, idCertificateRefusal(IDRefusalInvalidJson)
				}
				item, e := idCertificateJSON(d)
				if e != nil {
					return nil, e
				}
				out[k] = item
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return nil, idCertificateRefusal(IDRefusalInvalidJson)
			}
			return out, nil
		case '[':
			out := []any{}
			for d.More() {
				item, e := idCertificateJSON(d)
				if e != nil {
					return nil, e
				}
				out = append(out, item)
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return nil, idCertificateRefusal(IDRefusalInvalidJson)
			}
			return out, nil
		default:
			return nil, idCertificateRefusal(IDRefusalInvalidJson)
		}
	default:
		if e := idCertificateJSONValue(token); e != nil {
			return nil, e
		}
		return token, nil
	}
}

// DecodeIDChainHeader checks the encoded size, canonical JSON and bundle shape.
// Call VerifyIDChain with independently selected current evidence before using
// the decoded ancestry as authority.
func DecodeIDChainHeader(value string) (map[string]any, error) {
	if len(value) > IDChainHeaderMaxBytes {
		return nil, idCertificateRefusal(IDRefusalBundleTooLarge)
	}
	b, e := idCertificateDecodeB64(value)
	if e != nil {
		return nil, e
	}
	if len(b) > IDChainMaxBytes {
		return nil, idCertificateRefusal(IDRefusalBundleTooLarge)
	}
	bundle, e := idCertificateDecodeCanonical(b)
	if e != nil {
		return nil, e
	}
	if e := idCertificateBundleShape(bundle); e != nil {
		return nil, e
	}
	return bundle, nil
}

// idCertificateDecodeCanonical strictly decodes one canonical JSON object.
func idCertificateDecodeCanonical(b []byte) (map[string]any, error) {
	if !utf8.Valid(b) {
		return nil, idCertificateRefusal(IDRefusalInvalidJson)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	valueJSON, e := idCertificateJSON(d)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, idCertificateRefusal(IDRefusalInvalidJson)
	}
	canonical, e := idCertificateCanonical(valueJSON)
	if e != nil {
		return nil, e
	}
	if !bytes.Equal(canonical, b) {
		return nil, idCertificateRefusal(IDRefusalNoncanonicalJson)
	}
	object, ok := valueJSON.(map[string]any)
	if !ok {
		return nil, idCertificateRefusal(IDRefusalInvalidShape)
	}
	return object, nil
}

// RegisteredIDValid reports whether id is a registered ID in its canonical
// form: a did:aw that decodes and re-encodes to itself.
func RegisteredIDValid(id string) bool {
	return strings.HasPrefix(id, "did:aw:") && idCertificateIDValid(id, false)
}
