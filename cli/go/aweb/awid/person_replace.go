package awid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// personReplaceInstruction is the form of an instruction the service names a
// replacement by. It goes into the path the old key signs, so nothing else is
// accepted: no "/", "?", "#", "." or "%" can steer the signature to another
// route.
var personReplaceInstruction = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// PersonReplacement is a pending replacement of a person's ID, as the hosted
// service answers its old key's lookup: the instruction that names it, the
// old ID and the new one, and when the move begins.
type PersonReplacement struct {
	Instruction string `json:"instruction"`
	Replaced    string `json:"replaced"`
	Replacement string `json:"replacement"`
	MovesAt     string `json:"moves_at,omitempty"`
}

// PersonReplaceEnvelope is one old-key request to the hosted service about a
// pending person replacement (Pilot, lost-key branch 0b3e212, possession.py
// cancel_signer and its lookup sibling). It has the registry controller
// envelope's shape (docs/awid-controller-requests.md) with its own type, v 1,
// the service as audience and the request's own claims, signed by the old
// key over the canonical payload bytes.
type PersonReplaceEnvelope struct {
	Type   string
	Path   string
	Claims map[string]any
}

// PersonReplaceLookup asks which replacement of replaced, the signer's own
// old ID, is pending.
func PersonReplaceLookup(replaced string) PersonReplaceEnvelope {
	return PersonReplaceEnvelope{Type: "aweb.person-replace-lookup", Path: "/api/v1/person-replacements/lookup",
		Claims: map[string]any{"replaced": replaced}}
}

// PersonReplaceCancel cancels replacement r, naming it as the lookup did.
func PersonReplaceCancel(r PersonReplacement) PersonReplaceEnvelope {
	return PersonReplaceEnvelope{Type: "aweb.person-replace-cancel", Path: "/api/v1/person-replacements/" + r.Instruction + "/cancel",
		Claims: map[string]any{"instruction": r.Instruction, "replaced": r.Replaced, "replacement": r.Replacement}}
}

// Sign returns the envelope's headers for body at aud, the service's
// canonical origin, at timestamp, and the payload they carry. The signer's
// answer is verified before it is used.
func (e PersonReplaceEnvelope) Sign(aud, timestamp string, body []byte, signer IDCertificateSigner) (map[string]string, []byte, error) {
	sum := sha256.Sum256(body)
	payload := map[string]any{}
	for k, v := range e.Claims {
		payload[k] = v
	}
	for k, v := range map[string]any{
		"v": 1, "type": e.Type, "aud": aud, "method": http.MethodPost, "path": e.Path,
		"body_sha256": hex.EncodeToString(sum[:]), "timestamp": timestamp,
	} {
		payload[k] = v
	}
	canonical, err := CanonicalJSONValue(payload)
	if err != nil {
		return nil, nil, err
	}
	raw := []byte(canonical)
	didKey, signature, err := signer(raw)
	if err != nil {
		return nil, nil, err
	}
	if err := idStrictVerify(didKey, signature, func() ([]byte, error) { return raw, nil }); err != nil {
		return nil, nil, fmt.Errorf("signer answer refused: %w", err)
	}
	return map[string]string{
		HeaderRequestTimestamp: timestamp,
		HeaderSignedPayload:    base64.RawURLEncoding.EncodeToString(raw),
		"Authorization":        "DIDKey " + didKey + " " + base64.RawStdEncoding.EncodeToString(signature),
	}, raw, nil
}

// PersonReplaceError is a hosted refusal of an old-key request: its HTTP
// status and its code ({"detail":{"code":...}}).
type PersonReplaceError struct {
	Status int
	Code   string
}

func (e *PersonReplaceError) Error() string {
	return fmt.Sprintf("the service refused: http %d %s", e.Status, e.Code)
}

// PersonReplaceClient sends old-key requests to the hosted service at
// Origin, signed by Signer at the time Now gives.
type PersonReplaceClient struct {
	HTTP   *http.Client
	Origin string
	Signer IDCertificateSigner
	Now    func() string
}

// Lookup is the pending replacement of replaced, or nil when none is
// pending (404 no_replacement_pending).
func (c PersonReplaceClient) Lookup(ctx context.Context, replaced string) (*PersonReplacement, error) {
	status, body, err := c.send(ctx, PersonReplaceLookup(replaced))
	if err != nil {
		return nil, err
	}
	switch {
	case status == http.StatusOK:
		return decodePersonReplacement(body, replaced)
	case status == http.StatusNotFound && refusalCode(body) == "no_replacement_pending":
		return nil, nil
	}
	return nil, &PersonReplaceError{Status: status, Code: refusalCode(body)}
}

// Cancel cancels r and returns the service's state: "cancelled", or, with a
// 409, "too_late" or "frozen".
func (c PersonReplaceClient) Cancel(ctx context.Context, r PersonReplacement) (string, error) {
	status, body, err := c.send(ctx, PersonReplaceCancel(r))
	if err != nil {
		return "", err
	}
	var answer struct {
		State string `json:"state"`
	}
	_ = json.Unmarshal(body, &answer)
	switch {
	case status == http.StatusOK && answer.State == "cancelled",
		status == http.StatusConflict && (answer.State == "too_late" || answer.State == "frozen"):
		return answer.State, nil
	}
	return "", &PersonReplaceError{Status: status, Code: refusalCode(body)}
}

func (c PersonReplaceClient) send(ctx context.Context, e PersonReplaceEnvelope) (int, []byte, error) {
	aud, err := CanonicalServerOrigin(c.Origin)
	if err != nil {
		return 0, nil, err
	}
	body := []byte("{}")
	headers, _, err := e.Sign(aud, c.Now(), body, c.Signer)
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, aud+e.Path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		request.Header.Set(k, v)
	}
	request.Header.Set("Content-Type", "application/json")
	client := c.HTTP
	if client == nil {
		client = NewNoRedirectClient()
	}
	response, err := DoNoRedirect(client, request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	if err != nil {
		return 0, nil, err
	}
	return response.StatusCode, answer, nil
}

// decodePersonReplacement is a lookup answer for replaced, refused unless
// every field has its form: the instruction a bounded token, replaced the ID
// asked about, and the replacement a canonical did:aw other than it. What it
// returns goes into the cancel's signed path and claims. moves_at is shown to
// the person about to answer, so it is kept only as the RFC 3339 time it
// parses to, in UTC; anything else is dropped, never printed.
func decodePersonReplacement(body []byte, replaced string) (*PersonReplacement, error) {
	var r PersonReplacement
	if err := json.Unmarshal(body, &r); err != nil || !personReplaceInstruction.MatchString(r.Instruction) ||
		r.Replaced != replaced || !ownerDIDAW.MatchString(r.Replacement) || r.Replacement == replaced {
		return nil, fmt.Errorf("the service's lookup answer is malformed; nothing was cancelled")
	}
	movesAt, err := time.Parse(time.RFC3339, r.MovesAt)
	r.MovesAt = ""
	if err == nil {
		r.MovesAt = movesAt.UTC().Format(time.RFC3339)
	}
	return &r, nil
}

// refusalCode is the code of a {"detail":{"code":...}} refusal, or empty.
func refusalCode(body []byte) string {
	var refused struct {
		Detail struct {
			Code string `json:"code"`
		} `json:"detail"`
	}
	if json.Unmarshal(body, &refused) != nil {
		return ""
	}
	return strings.TrimSpace(refused.Detail.Code)
}
