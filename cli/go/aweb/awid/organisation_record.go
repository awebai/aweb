package awid

// The signed organisation record (docs/awid-sot.md, "Organisation record
// wire"): the namespace controller's signature over the applied definition's
// public projection and its Git commit. It carries configuration only, never
// membership or people. The rules here are the Python SDK's
// awid.organisation_record, checked against its signed vector.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

const organisationRecordPrefix = "aweb.organisation-record/1\n"

// ErrOrganisationRecordInvalid marks a record or signed record that does not
// follow the wire, or does not verify.
var ErrOrganisationRecordInvalid = errors.New("invalid organisation record")

var (
	organisationDNSLabel  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	organisationTeamName  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,126}[a-z0-9])?$`)
	organisationMachineID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
	organisationOperation = regexp.MustCompile(`^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$`)
	organisationCommit    = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)
)

func organisationRecordInvalid(reason string) error {
	return fmt.Errorf("%w: %s", ErrOrganisationRecordInvalid, reason)
}

// ValidateOrganisationDomain checks the record's namespace spelling.
func ValidateOrganisationDomain(domain string) error {
	if len(domain) > 253 {
		return organisationRecordInvalid("domain")
	}
	for _, label := range strings.Split(domain, ".") {
		if !organisationDNSLabel.MatchString(label) {
			return organisationRecordInvalid("domain")
		}
	}
	return nil
}

func organisationObject(value any, required []string, optional ...string) (map[string]any, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, organisationRecordInvalid("fields")
	}
	allowed := map[string]bool{}
	for _, name := range required {
		if _, present := object[name]; !present {
			return nil, organisationRecordInvalid("fields")
		}
		allowed[name] = true
	}
	for _, name := range optional {
		allowed[name] = true
	}
	for name := range object {
		if !allowed[name] {
			return nil, organisationRecordInvalid("fields")
		}
	}
	return object, nil
}

func organisationItems(value any) ([]any, error) {
	items, ok := value.([]any)
	if !ok {
		return nil, organisationRecordInvalid("list")
	}
	return items, nil
}

func organisationIdentifier(value any, pattern *regexp.Regexp) (string, error) {
	text, ok := value.(string)
	if !ok || !pattern.MatchString(text) {
		return "", organisationRecordInvalid("identifier")
	}
	return text, nil
}

func organisationDIDAW(value any) (string, error) {
	text, ok := value.(string)
	if !ok || !RegisteredIDValid(text) {
		return "", organisationRecordInvalid("did:aw")
	}
	return text, nil
}

func organisationUnique(values []string) (map[string]bool, error) {
	unique := map[string]bool{}
	for _, value := range values {
		if unique[value] {
			return nil, organisationRecordInvalid("duplicate identifier")
		}
		unique[value] = true
	}
	return unique, nil
}

func organisationTeamID(value any, domain string) (string, error) {
	text, ok := value.(string)
	if !ok {
		return "", organisationRecordInvalid("team ID")
	}
	name, teamDomain, _ := strings.Cut(text, ":")
	if teamDomain != domain || !organisationTeamName.MatchString(name) {
		return "", organisationRecordInvalid("team ID")
	}
	return text, nil
}

// organisationVersionOne accepts the integer 1 as decoded JSON (json.Number)
// or as built in Go; Python's rule is an int equal to 1, never a bool.
func organisationVersionOne(value any) bool {
	switch v := value.(type) {
	case json.Number:
		return v.String() == "1"
	case int:
		return v == 1
	case int64:
		return v == 1
	}
	return false
}

// ValidateOrganisationRecord checks record against the wire for domain.
func ValidateOrganisationRecord(value any, domain string) (map[string]any, error) {
	record, err := organisationObject(value, []string{
		"v", "domain", "issuer", "definition_commit",
		"every_agent_answers_to_a_person", "admin_team_id", "teams",
	})
	if err != nil {
		return nil, err
	}
	if err := ValidateOrganisationDomain(domain); err != nil {
		return nil, err
	}
	if !organisationVersionOne(record["v"]) || record["domain"] != domain {
		return nil, organisationRecordInvalid("version or domain")
	}
	issuer, ok := record["issuer"].(string)
	if !ok {
		return nil, organisationRecordInvalid("issuer")
	}
	if canonical, err := CanonicalServerOrigin(issuer); err != nil || canonical != issuer {
		return nil, organisationRecordInvalid("issuer")
	}
	if record["definition_commit"] != nil {
		if _, err := organisationIdentifier(record["definition_commit"], organisationCommit); err != nil {
			return nil, err
		}
	}
	if _, ok := record["every_agent_answers_to_a_person"].(bool); !ok {
		return nil, organisationRecordInvalid("person rule")
	}
	admin, err := organisationTeamID(record["admin_team_id"], domain)
	if err != nil {
		return nil, err
	}
	teamValues, err := organisationItems(record["teams"])
	if err != nil {
		return nil, err
	}
	var teams, operations []string
	for _, value := range teamValues {
		team, err := organisationObject(value, []string{"team_id", "machine_ids", "permanent_agents", "operations"})
		if err != nil {
			return nil, err
		}
		teamID, err := organisationTeamID(team["team_id"], domain)
		if err != nil {
			return nil, err
		}
		teams = append(teams, teamID)
		teamOperations, err := organisationItems(team["operations"])
		if err != nil {
			return nil, err
		}
		for _, operation := range teamOperations {
			name, err := organisationIdentifier(operation, organisationOperation)
			if err != nil {
				return nil, err
			}
			operations = append(operations, name)
		}
		machineValues, err := organisationItems(team["machine_ids"])
		if err != nil {
			return nil, err
		}
		var machines []string
		for _, machine := range machineValues {
			id, err := organisationIdentifier(machine, organisationMachineID)
			if err != nil {
				return nil, err
			}
			machines = append(machines, id)
		}
		if _, err := organisationUnique(machines); err != nil {
			return nil, err
		}
		agentValues, err := organisationItems(team["permanent_agents"])
		if err != nil {
			return nil, err
		}
		var agents []string
		for _, value := range agentValues {
			agent, err := organisationObject(value, []string{"did_aw"}, "owner_did_aw")
			if err != nil {
				return nil, err
			}
			id, err := organisationDIDAW(agent["did_aw"])
			if err != nil {
				return nil, err
			}
			agents = append(agents, id)
			if owner, present := agent["owner_did_aw"]; present {
				if _, err := organisationDIDAW(owner); err != nil {
					return nil, err
				}
			}
		}
		if _, err := organisationUnique(agents); err != nil {
			return nil, err
		}
	}
	declared, err := organisationUnique(teams)
	if err != nil {
		return nil, err
	}
	if !declared[admin] {
		return nil, organisationRecordInvalid("admin team is missing")
	}
	if _, err := organisationUnique(operations); err != nil {
		return nil, err
	}
	return record, nil
}

// OrganisationRecordSigningBytes is the prefix, one LF and the record's
// canonical JSON.
func OrganisationRecordSigningBytes(value any, domain string) ([]byte, error) {
	record, err := ValidateOrganisationRecord(value, domain)
	if err != nil {
		return nil, err
	}
	canonical, err := CanonicalJSONValue(record)
	if err != nil {
		return nil, organisationRecordInvalid("canonical JSON")
	}
	return append([]byte(organisationRecordPrefix), canonical...), nil
}

// SignOrganisationRecord signs record with the namespace controller's key,
// as the wire's {record, signature}.
func SignOrganisationRecord(value any, domain string, controllerKey ed25519.PrivateKey) (map[string]any, error) {
	message, err := OrganisationRecordSigningBytes(value, domain)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"record":    value,
		"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(controllerKey, message)),
	}, nil
}

func organisationSignedRecord(value any) (any, []byte, error) {
	signed, err := organisationObject(value, []string{"record", "signature"})
	if err != nil {
		return nil, nil, err
	}
	encoded, ok := signed["signature"].(string)
	if !ok || len(encoded) != 86 {
		return nil, nil, organisationRecordInvalid("signature encoding")
	}
	signature, err := idCertificateDecodeB64(encoded)
	if err != nil {
		return nil, nil, organisationRecordInvalid("signature encoding")
	}
	return signed["record"], signature, nil
}

// ValidateSignedOrganisationRecord checks the signed record's shape for
// domain, without verifying the signature.
func ValidateSignedOrganisationRecord(value any, domain string) error {
	record, _, err := organisationSignedRecord(value)
	if err != nil {
		return err
	}
	_, err = ValidateOrganisationRecord(record, domain)
	return err
}

// VerifyOrganisationRecord verifies a signed record for an independently
// selected registry origin and the namespace's current controller.
func VerifyOrganisationRecord(value any, domain, registryOrigin, controllerDIDKey string) (map[string]any, error) {
	recordValue, signature, err := organisationSignedRecord(value)
	if err != nil {
		return nil, err
	}
	record, err := ValidateOrganisationRecord(recordValue, domain)
	if err != nil {
		return nil, err
	}
	origin, err := CanonicalServerOrigin(registryOrigin)
	if err != nil || origin != registryOrigin || record["issuer"] != origin {
		return nil, organisationRecordInvalid("record names another registry")
	}
	if !idCertificateIDValid(controllerDIDKey, true) {
		return nil, organisationRecordInvalid("controller key")
	}
	if err := idStrictVerify(controllerDIDKey, signature, func() ([]byte, error) {
		return OrganisationRecordSigningBytes(record, domain)
	}); err != nil {
		return nil, organisationRecordInvalid("signature")
	}
	return record, nil
}

// VerifyOrganisationRecordJSON verifies a signed record's served bytes, such
// as RegistryNamespace.OrganisationRecord. They are decoded strictly, as the
// wire requires (numbers kept exact, duplicate members and trailing data
// refused), then verified as VerifyOrganisationRecord does.
func VerifyOrganisationRecordJSON(raw []byte, domain, registryOrigin, controllerDIDKey string) (map[string]any, error) {
	signed, err := organisationDecodeObject(raw)
	if err != nil {
		return nil, err
	}
	return VerifyOrganisationRecord(signed, domain, registryOrigin, controllerDIDKey)
}

// GetOrganisationRecordAt reads the applied record from the selected registry
// origin, bypassing caches, and verifies it under controllerDIDKey, the
// namespace's independently established current controller. It returns nil
// when the registry has no namespace or no published record.
func (c *RegistryClient) GetOrganisationRecordAt(ctx context.Context, registryURL, domain, controllerDIDKey string) (map[string]any, error) {
	if err := ValidateOrganisationDomain(domain); err != nil {
		return nil, err
	}
	origin, err := CanonicalServerOrigin(registryURL)
	if err != nil {
		return nil, err
	}
	var raw json.RawMessage
	err = c.requestBytes(ctx, http.MethodGet, origin, "/v1/namespaces/"+urlPathEscape(domain),
		map[string]string{"Cache-Control": "no-cache"}, nil, &raw)
	var refused *RegistryError
	if errors.As(err, &refused) && refused.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	namespace, err := organisationDecodeObject(raw)
	if err != nil {
		return nil, organisationRecordInvalid("namespace response")
	}
	if namespace["domain"] != domain {
		return nil, organisationRecordInvalid("namespace response names another domain")
	}
	signed, present := namespace["organisation_record"]
	if !present {
		return nil, nil
	}
	if namespace["controller_did"] != controllerDIDKey {
		return nil, organisationRecordInvalid("namespace response names another controller")
	}
	return VerifyOrganisationRecord(signed, domain, origin, controllerDIDKey)
}

// organisationDecodeObject decodes one JSON object strictly: duplicate member
// names and trailing data are refused (the ID decoder's rules), whatever the
// key order or spacing.
func organisationDecodeObject(raw []byte) (map[string]any, error) {
	if !utf8.Valid(raw) {
		return nil, organisationRecordInvalid("JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := idCertificateJSON(decoder)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, organisationRecordInvalid("JSON")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, organisationRecordInvalid("JSON")
	}
	return object, nil
}

type namespaceRecordUpdateRequest struct {
	OrganisationRecord map[string]any `json:"organisation_record"`
}

// UpdateNamespaceOrganisationRecordAt publishes signed through the existing
// controller-signed covering-v2 PATCH /v1/namespaces/{domain}. The registry
// checks both signatures and current authority, and publishes the record in
// the namespace update; the delivery origin is left as it is.
func (c *RegistryClient) UpdateNamespaceOrganisationRecordAt(
	ctx context.Context,
	registryURL string,
	domain string,
	controllerSigningKey ed25519.PrivateKey,
	signed map[string]any,
) (*RegistryNamespace, error) {
	if err := ValidateSignedOrganisationRecord(signed, domain); err != nil {
		return nil, err
	}
	if controllerSigningKey == nil {
		return nil, fmt.Errorf("controller signing key is required")
	}
	var out RegistryNamespace
	if err := c.controllerWrite(
		ctx,
		http.MethodPatch,
		registryURL,
		"/v1/namespaces/"+urlPathEscape(domain),
		domain, "update_namespace", nil,
		namespaceRecordUpdateRequest{OrganisationRecord: signed},
		KeySigner(controllerSigningKey), nil,
		&out,
	); err != nil {
		return nil, err
	}
	return &out, nil
}
