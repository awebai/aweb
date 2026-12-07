package awid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
)

// The namespace controller's act naming a team's key, as the registry keeps
// and serves it: the exact bytes the controller signed to create the team
// (create_team) or to rotate its key (rotate_team_key), with the signer and
// signature. It is the SDK's team key act (awid/team_key_acts.py), and the
// registry serves it anonymously for public and private teams
// (awid_service/routes/teams.py get_team_key_act). Nothing here trusts the
// registry beyond the bytes it returns; who the signer must be is the
// caller's DNS question (IDNamespaceController).

// maxTeamKeyActPayload is the SDK's MAX_SIGNED_PAYLOAD_BYTES.
const maxTeamKeyActPayload = 16384

// TeamKeyActRecord is the registry's answer for a team's key act
// (docs/awid-sot.md, GET .../key-act).
type TeamKeyActRecord struct {
	TeamID        string `json:"team_id"`
	TeamDIDKey    string `json:"team_did_key"`
	SignerDIDKey  string `json:"signer_did_key"`
	SignedPayload string `json:"signed_payload"`
	Signature     string `json:"signature"`
}

// TeamKeyAct is a verified act: the team and key it names, the operation
// that named it (create_team or rotate_team_key), its stated signer and when
// it was signed.
type TeamKeyAct struct {
	Domain       string
	Name         string
	TeamDIDKey   string
	Operation    string
	SignerDIDKey string
	SignedAt     time.Time
}

// TeamKeyActError is an act that does not establish the key. Reason is the
// SDK's: malformed, wrong_operation, team_mismatch, key_mismatch or
// bad_signature.
type TeamKeyActError struct {
	Reason string
	Detail string
}

func (e *TeamKeyActError) Error() string {
	if e.Detail != "" {
		return "team key act " + e.Reason + ": " + e.Detail
	}
	return "team key act " + e.Reason
}

func teamKeyActRefusal(reason, detail string) error {
	return &TeamKeyActError{Reason: reason, Detail: detail}
}

// GetTeamKeyAct reads the controller's latest act naming the team's current
// key, anonymously.
func (c *RegistryClient) GetTeamKeyAct(ctx context.Context, registryURL, domain, name string) (*TeamKeyActRecord, error) {
	var out TeamKeyActRecord
	path := "/v1/namespaces/" + urlPathEscape(canonicalizeDomain(domain)) + "/teams/" + urlPathEscape(strings.ToLower(strings.TrimSpace(name))) + "/key-act"
	if err := c.requestJSON(ctx, http.MethodGet, registryURL, path, nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyTeamKeyAct checks that record is a create or rotate act for exactly
// domain's team name and teamDIDKey, signed by its stated signer: the SDK's
// verify_team_key_act.
func VerifyTeamKeyAct(record TeamKeyActRecord, domain, name, teamDIDKey string) (*TeamKeyAct, error) {
	if record.SignerDIDKey == "" || record.Signature == "" {
		return nil, teamKeyActRefusal("malformed", "signer or signature")
	}
	raw, err := decodeTeamKeyActPayload(record.SignedPayload)
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		return nil, teamKeyActRefusal("malformed", "signed_payload")
	}
	if version, versioned := payload["v"]; versioned && (version != float64(2) || payload["type"] != controllerRequestType) {
		return nil, teamKeyActRefusal("malformed", "envelope version")
	}
	timestamp, ok := payload["timestamp"].(string)
	if !ok {
		return nil, teamKeyActRefusal("malformed", "timestamp")
	}
	signedAt, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return nil, teamKeyActRefusal("malformed", "timestamp")
	}
	operation, _ := payload["operation"].(string)
	var keyClaim string
	switch operation {
	case "create_team":
		keyClaim = "team_did_key"
	case "rotate_team_key":
		keyClaim = "new_team_did_key"
	default:
		return nil, teamKeyActRefusal("wrong_operation", "")
	}
	if payload["domain"] != domain || payload["name"] != name {
		return nil, teamKeyActRefusal("team_mismatch", "")
	}
	if payload[keyClaim] != teamDIDKey {
		return nil, teamKeyActRefusal("key_mismatch", "")
	}
	if !teamKeyActSignatureValid(record.SignerDIDKey, raw, record.Signature) {
		return nil, teamKeyActRefusal("bad_signature", "")
	}
	return &TeamKeyAct{Domain: domain, Name: name, TeamDIDKey: teamDIDKey, Operation: operation, SignerDIDKey: record.SignerDIDKey, SignedAt: signedAt}, nil
}

// decodeTeamKeyActPayload is the SDK's _decode_payload: bounded base64url,
// padding optional.
func decodeTeamKeyActPayload(value string) ([]byte, error) {
	if value == "" || len(value) > 2*maxTeamKeyActPayload {
		return nil, teamKeyActRefusal("malformed", "signed_payload")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(value, "="))
	if err != nil || len(raw) > maxTeamKeyActPayload {
		return nil, teamKeyActRefusal("malformed", "signed_payload")
	}
	return raw, nil
}

// teamKeyActSignatureValid is the SDK's verify_did_key_signature over the
// exact signed bytes, reading the signature in its released spellings
// (signature_wire.py decode_legacy_signature): either base64 alphabet,
// padding optional.
func teamKeyActSignatureValid(signer string, payload []byte, signature string) bool {
	public, err := ExtractPublicKey(signer)
	if err != nil {
		return false
	}
	unpadded := strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(signature, "="))
	decoded, err := base64.RawURLEncoding.DecodeString(unpadded)
	if err != nil {
		return false
	}
	return signaturewire.Verify(signaturewire.Proof{PublicKey: public, Payload: payload, Signature: decoded})
}
