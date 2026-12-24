package awid

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Team-key rotation on the atomic path (docs/awid-sot.md, "Team-key rotation
// and the team-server record"): the rotate request carries the team's stored
// team-server record, re-signed by the new key, and AWID swaps the key and the
// record in one transaction.

// SignedRecord is a team-key-signed record with its signature.
type SignedRecord struct {
	Record    map[string]any `json:"record"`
	Signature string         `json:"signature"`
}

// ResignedRecords is the rotate request's resigned_records object.
type ResignedRecords struct {
	TeamServer *SignedRecord `json:"team_server,omitempty"`
}

// ResignedRecordKeys names the records of AWID's 409.
type ResignedRecordKeys struct {
	TeamServer bool `json:"team_server"`
}

// ResignedRecordsIncomplete is AWID's 409 resigned_records_incomplete detail.
type ResignedRecordsIncomplete struct {
	Missing ResignedRecordKeys `json:"missing"`
	Extra   ResignedRecordKeys `json:"extra"`
	Changed ResignedRecordKeys `json:"changed"`
}

// ResignedRecordsIncompleteDetail returns the detail of a 409
// resigned_records_incomplete refusal, or false for any other error.
func ResignedRecordsIncompleteDetail(err error) (*ResignedRecordsIncomplete, bool) {
	var regErr *RegistryError
	if !errors.As(err, &regErr) || regErr.StatusCode != http.StatusConflict || !regErr.HasCode("resigned_records_incomplete") {
		return nil, false
	}
	var body struct {
		Detail ResignedRecordsIncomplete `json:"detail"`
	}
	if json.Unmarshal([]byte(regErr.Detail), &body) != nil {
		return nil, false
	}
	return &body.Detail, true
}

// MemberCertificateChange replaces a member's active certificate in a
// team-key rotation: Certificate is the encoded certificate under the new key
// for the same member, alias and identity scope.
type MemberCertificateChange struct {
	OldCertificateID string `json:"old_certificate_id"`
	Certificate      string `json:"certificate"`
}

// TeamRotateResponse is AWID's answer to a team-key rotation.
type TeamRotateResponse struct {
	RegistryTeam
	KeyChanged bool `json:"key_changed"`
}

// RotateTeamKey replaces the team key at AWID, under namespace-controller
// authority. With resigned non-nil the team-server record swaps atomically
// with the key.
func (c *RegistryClient) RotateTeamKey(
	ctx context.Context,
	registryURL, domain, name, newTeamDIDKey string,
	resigned *ResignedRecords,
	controllerKey ed25519.PrivateKey,
) (*TeamRotateResponse, error) {
	return c.RotateTeamKeyWithMembers(ctx, registryURL, domain, name, newTeamDIDKey, resigned, nil, controllerKey)
}

// RotateTeamKeyWithMembers is RotateTeamKey that also replaces members'
// certificates in the same transaction.
func (c *RegistryClient) RotateTeamKeyWithMembers(
	ctx context.Context,
	registryURL, domain, name, newTeamDIDKey string,
	resigned *ResignedRecords,
	members []MemberCertificateChange,
	controllerKey ed25519.PrivateKey,
) (*TeamRotateResponse, error) {
	domain = canonicalizeDomain(domain)
	name = strings.ToLower(strings.TrimSpace(name))
	if controllerKey == nil {
		return nil, fmt.Errorf("controller signing key is required")
	}
	// resigned_records is null when the rotation re-signs no records, as the
	// Python client sends it.
	body := map[string]any{"new_team_did_key": newTeamDIDKey, "resigned_records": nil}
	if resigned != nil {
		body["resigned_records"] = resigned
	}
	if len(members) > 0 {
		body["member_certificates"] = members
	}
	path := "/v1/namespaces/" + urlPathEscape(domain) + "/teams/" + urlPathEscape(name) + "/rotate"
	claims := map[string]any{"name": name, "new_team_did_key": newTeamDIDKey}
	var out TeamRotateResponse
	if err := c.controllerWrite(ctx, http.MethodPost, registryURL, path, domain, "rotate_team_key", claims, body, KeySigner(controllerKey), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// resignedIssuedAt is now, or one second after the stored issued_at when the
// local clock is not ahead of it: AWID accepts only newer records.
func resignedIssuedAt(stored any, now time.Time) (time.Time, error) {
	text, _ := stored.(string)
	storedAt, err := time.Parse("2006-01-02T15:04:05Z", text)
	if err != nil {
		return time.Time{}, fmt.Errorf("stored issued_at %q is not a valid time", text)
	}
	now = now.UTC().Truncate(time.Second)
	if !now.After(storedAt) {
		return storedAt.Add(time.Second), nil
	}
	return now, nil
}

// ResignTeamServerRecord returns the team's aweb.team-server/1 record for the
// new key: the same server_url, a newer issued_at, signed by the new key.
func ResignTeamServerRecord(newTeamKey ed25519.PrivateKey, record map[string]any, now time.Time) (SignedRecord, error) {
	issuedAt, err := resignedIssuedAt(record["issued_at"], now)
	if err != nil {
		return SignedRecord{}, err
	}
	teamID, _ := record["team_id"].(string)
	serverURL, _ := record["server_url"].(string)
	resigned := NewTeamServerRecord(teamID, ComputeDIDKey(newTeamKey.Public().(ed25519.PublicKey)), serverURL, issuedAt)
	signature, err := SignTeamServerRecord(newTeamKey, resigned)
	if err != nil {
		return SignedRecord{}, err
	}
	return SignedRecord{Record: resigned, Signature: signature}, nil
}
