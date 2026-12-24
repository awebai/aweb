package awid

// The public applied-definition record has a signature independent of the
// covering controller request. Founding is create-only; ordinary apply may
// replace a record through its separately authorised owner.
import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/internal/signaturewire"
)

func DecodeOrganisationRecord(raw []byte) (map[string]any, error) {
	return decodeJSONObject(raw, "organisation record")
}

// DecodeJSONObject reads one complete JSON object with unique keys and exact
// numbers. It is also used by retained operator state and API answers.
func DecodeJSONObject(raw []byte) (map[string]any, error) {
	return decodeJSONObject(raw, "JSON document")
}

func decodeJSONObject(raw []byte, subject string) (map[string]any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := idCertificateJSON(d)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s has trailing JSON", subject)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an object", subject)
	}
	return m, nil
}

func organisationRecordBytes(record map[string]any, domain, registry string) ([]byte, error) {
	if len(domain) > 253 || domain == "" {
		return nil, fmt.Errorf("organisation domain is invalid")
	}
	for _, label := range strings.Split(domain, ".") {
		if !regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(label) {
			return nil, fmt.Errorf("organisation domain is invalid")
		}
	}
	fields := []string{"v", "domain", "issuer", "definition_commit", "every_agent_answers_to_a_person", "admin_team_id", "teams"}
	if len(record) != len(fields) {
		return nil, fmt.Errorf("organisation record fields differ")
	}
	for _, f := range fields {
		if _, ok := record[f]; !ok {
			return nil, fmt.Errorf("organisation record lacks %s", f)
		}
	}
	v, _ := json.Marshal(record["v"])
	if string(v) != "1" || record["domain"] != domain || record["issuer"] != registry {
		return nil, fmt.Errorf("organisation record domain, issuer or version differs")
	}
	if _, ok := record["every_agent_answers_to_a_person"].(bool); !ok {
		return nil, fmt.Errorf("organisation person rule is not boolean")
	}
	if c := record["definition_commit"]; c != nil {
		s, ok := c.(string)
		if !ok || !regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`).MatchString(s) {
			return nil, fmt.Errorf("organisation definition commit is invalid")
		}
	}
	teams, ok := record["teams"].([]any)
	if !ok {
		return nil, fmt.Errorf("organisation teams are not an array")
	}
	seen, operations, foundAdmin := map[string]bool{}, map[string]bool{}, false
	for _, item := range teams {
		t, ok := item.(map[string]any)
		if !ok || len(t) != 4 {
			return nil, fmt.Errorf("organisation team fields differ")
		}
		id, _ := t["team_id"].(string)
		name := strings.TrimSuffix(id, ":"+domain)
		if name == id || !regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$`).MatchString(name) || seen[id] {
			return nil, fmt.Errorf("organisation team is invalid or repeated")
		}
		seen[id] = true
		foundAdmin = foundAdmin || id == record["admin_team_id"]
		for _, field := range []string{"machine_ids", "permanent_agents", "operations"} {
			if _, ok := t[field].([]any); !ok {
				return nil, fmt.Errorf("organisation %s is not an array", field)
			}
		}
		machines, agents := map[string]bool{}, map[string]bool{}
		for _, item := range t["machine_ids"].([]any) {
			s, ok := item.(string)
			if !ok || !regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`).MatchString(s) || machines[s] {
				return nil, fmt.Errorf("invalid or repeated machine")
			}
			machines[s] = true
		}
		for _, item := range t["operations"].([]any) {
			s, ok := item.(string)
			if !ok || !regexp.MustCompile(`^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$`).MatchString(s) || operations[s] {
				return nil, fmt.Errorf("invalid or repeated operation")
			}
			operations[s] = true
		}
		for _, item := range t["permanent_agents"].([]any) {
			a, ok := item.(map[string]any)
			if !ok || len(a) < 1 || len(a) > 2 {
				return nil, fmt.Errorf("invalid permanent agent")
			}
			id, _ := a["did_aw"].(string)
			if !idCertificateIDValid(id, false) || !strings.HasPrefix(id, "did:aw:") || agents[id] {
				return nil, fmt.Errorf("invalid or repeated agent ID")
			}
			agents[id] = true
			if _, present := a["owner_did_aw"]; present || len(a) == 2 {
				owner, ok := a["owner_did_aw"].(string)
				if !ok || !idCertificateIDValid(owner, false) || !strings.HasPrefix(owner, "did:aw:") {
					return nil, fmt.Errorf("invalid agent owner")
				}
			}
		}
	}
	if !foundAdmin {
		return nil, fmt.Errorf("organisation admin team is missing")
	}
	origin, err := CanonicalRegistryServerOrigin(registry)
	if err != nil || origin != registry {
		return nil, fmt.Errorf("organisation registry is not canonical")
	}
	raw, err := CanonicalJSONValue(record)
	if err != nil {
		return nil, err
	}
	return []byte("aweb.organisation-record/1\n" + raw), nil
}

// OrganisationTeamHolding is the team an organisation's record gives
// operation, such as people.issue or teams.create: the team that lists it,
// else the record's admin team.
func OrganisationTeamHolding(record map[string]any, operation string) string {
	teams, _ := record["teams"].([]any)
	for _, item := range teams {
		team, _ := item.(map[string]any)
		operations, _ := team["operations"].([]any)
		if slices.Contains(operations, any(operation)) {
			id, _ := team["team_id"].(string)
			return id
		}
	}
	admin, _ := record["admin_team_id"].(string)
	return admin
}

// CheckOrganisationRecord is whether record can be signed and published for
// domain at registry.
func CheckOrganisationRecord(record map[string]any, domain, registry string) error {
	_, err := organisationRecordBytes(record, domain, registry)
	return err
}

func SignOrganisationRecord(record map[string]any, domain, registry string, key ed25519.PrivateKey) (map[string]any, error) {
	raw, err := organisationRecordBytes(record, domain, registry)
	if err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("organisation controller key is invalid")
	}
	return map[string]any{"record": record, "signature": signaturewire.SignURL(key, raw)}, nil
}

func VerifyOrganisationRecord(signed map[string]any, domain, registry, controller string) error {
	if len(signed) != 2 {
		return fmt.Errorf("signed organisation record fields differ")
	}
	record, ok := signed["record"].(map[string]any)
	if !ok {
		return fmt.Errorf("organisation record is missing")
	}
	raw, err := organisationRecordBytes(record, domain, registry)
	if err != nil {
		return err
	}
	text, ok := signed["signature"].(string)
	if !ok {
		return fmt.Errorf("organisation signature is missing")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || base64.RawURLEncoding.EncodeToString(sig) != text {
		return fmt.Errorf("organisation signature encoding is invalid")
	}
	return idStrictVerify(controller, sig, func() ([]byte, error) { return raw, nil })
}

// CreateOrganisationRecordAt refuses a pre-existing record atomically. The
// additive flag is covered by the v2 body hash. Registries predating this
// closed-field extension refuse it; there is no fallback to a replacing PATCH.
func (c *RegistryClient) CreateOrganisationRecordAt(ctx context.Context, registry, domain string, signed map[string]any, key ed25519.PrivateKey) (*RegistryNamespace, error) {
	return c.writeOrganisationRecord(ctx, registry, domain, signed, map[string]any{"organisation_record": signed, "organisation_record_create_only": true}, key)
}

// ReplaceOrganisationRecordAt publishes signed as domain's record, in place
// of any it has.
func (c *RegistryClient) ReplaceOrganisationRecordAt(ctx context.Context, registry, domain string, signed map[string]any, key ed25519.PrivateKey) (*RegistryNamespace, error) {
	return c.writeOrganisationRecord(ctx, registry, domain, signed, map[string]any{"organisation_record": signed}, key)
}

func (c *RegistryClient) writeOrganisationRecord(ctx context.Context, registry, domain string, signed, body map[string]any, key ed25519.PrivateKey) (*RegistryNamespace, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("controller key is required")
	}
	if err := VerifyOrganisationRecord(signed, domain, registry, ComputeDIDKey(key.Public().(ed25519.PublicKey))); err != nil {
		return nil, err
	}
	var out RegistryNamespace
	err := c.controllerWrite(ctx, http.MethodPatch, registry, "/v1/namespaces/"+urlPathEscape(domain), domain, "update_namespace", nil, body, KeySigner(key), nil, &out)
	return &out, err
}
