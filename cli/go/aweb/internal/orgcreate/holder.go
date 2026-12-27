package orgcreate

// An organisation whose namespace key its key holder keeps
// (docs/human-approval-architecture.md, "The key holder"): the founder's
// computer makes and keeps the team keys, as in any founding, and asks the
// holder for each act of the namespace key. The holder performs the act at
// the registry itself and hands out no signature. Before the organisation's
// record is published it answers the founder its operator named; after it,
// an admin.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

const (
	holderOrganisation = "/v1/organisation"
	holderActs         = "/v1/organisation/acts"
	holderAnswerBytes  = 1 << 20
)

// HolderDescription is what a key holder says of the organisation whose
// namespace key it keeps: public, and checked against DNS before any act.
type HolderDescription struct {
	Domain     string `json:"domain"`
	Controller string `json:"controller"`
	Registry   string `json:"registry"`
}

// DescribeHolder reads the organisation the key holder at origin keeps the
// key of.
func DescribeHolder(ctx context.Context, origin string) (HolderDescription, error) {
	var out HolderDescription
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+holderOrganisation, nil)
	if err != nil {
		return out, err
	}
	status, answer, err := holderDo(request)
	if err != nil {
		return out, fmt.Errorf("read the key holder at %s: %w", origin, err)
	}
	if status != http.StatusOK || json.Unmarshal(answer, &out) != nil || out.Domain == "" || out.Controller == "" || out.Registry == "" {
		return out, &Error{Code: "holder_failed", Message: fmt.Sprintf("%s did not answer as a key holder (HTTP %d). Check --holder.", origin, status)}
	}
	return out, nil
}

func holderDo(request *http.Request) (int, []byte, error) {
	response, err := awid.DoNoRedirect(awid.NewNoRedirectClient(), request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	answer, err := awid.ReadAllBounded(response.Body, holderAnswerBytes)
	return response.StatusCode, answer, err
}

// HolderAsker is who asks the holder for an act of the namespace key: the
// founder, with their chain once they have one and their certificate of the
// admin team once the organisation's record is published.
type HolderAsker struct {
	origin, id  string
	key         ed25519.PrivateKey
	chain       map[string]any
	certificate *awid.TeamCertificate
}

// holderSays tells the founder what each of the holder's refusals means.
var holderSays = map[string]string{
	"not_the_founder":              "The key holder has not been told that you found this organisation. Ask its operator to run: aweb-key-holder found --person YOUR-ID --identity-key YOUR-KEY (aweb org prepare printed both).",
	"organisation_already_founded": "This organisation already has its founder or its record; nothing was changed.",
	"organisation_unpublished":     "The registry no longer holds this organisation's record, which it had. Ask the operator of the registry; the key holder does nothing for anybody until it is back.",
	"namespace_under_another_key":  "The domain is registered under another key than the holder's; nothing was changed.",
	"human_approval_required":      "The key holder requires an approval for adding a person, and a founding gives none.",
	"issuing_team_required":        "The key holder acts for a current member of the team the organisation's record gives this act; you are not one. Nothing was changed.",
	"identity_chain_required":      "The key holder acts for a current identity of the organisation; yours was not accepted. Nothing was changed.",
	"identity_revoked":             "The key holder's operator has ended your ID, so it does nothing more for you. Ask them why.",
	"id_not_registered":            "Your ID is not registered yet, so it has no address.",
	"id_already_registered":        "That ID is registered already or was issued to a person, so the key holder claims no address for it.",
	"name_taken":                   "That name is already held under the domain; choose another with --member-name in a new --home.",
	"status_unavailable":           "The key holder could not reach the registry; nothing is known to be done. Run the same command again.",
	"registry_refused":             "The registry refused the act the key holder asked of it; nothing else was changed.",
	"operation_not_served":         "The key holder does not perform that act.",
}

// RegisterTeam has the holder register a team under the key its creator made
// and keeps.
func (a HolderAsker) RegisterTeam(ctx context.Context, name, displayName, teamDIDKey string) error {
	_, err := a.act(ctx, map[string]any{"operation": "team_register", "name": name, "display_name": displayName, "team_did_key": teamDIDKey})
	return err
}

// ClaimAddress has the holder countersign claim, a permanent agent's claim of
// its ID and address signed with the agent's own key
// (awid.SignIdentityAddressClaimAt).
func (a HolderAsker) ClaimAddress(ctx context.Context, claim map[string]any) error {
	body := map[string]any{"operation": "address_claim"}
	for name, value := range claim {
		body[name] = value
	}
	_, err := a.act(ctx, body)
	return err
}

// PublishRecord has the holder sign record with the namespace key and
// publish it: the first one for the founder, a later one in its place.
func (a HolderAsker) PublishRecord(ctx context.Context, record map[string]any) error {
	_, err := a.act(ctx, map[string]any{"operation": "organisation_record", "record": record})
	return err
}

// SetDeliveryOrigin has the holder name the server that mail for the
// domain's addresses is delivered to.
func (a HolderAsker) SetDeliveryOrigin(ctx context.Context, origin string) error {
	_, err := a.act(ctx, map[string]any{"operation": "delivery_origin", "origin": origin})
	return err
}

// act asks the holder for one act of the namespace key, and returns what it
// answered.
func (a HolderAsker) act(ctx context.Context, body map[string]any) (map[string]any, error) {
	answer, err := a.ask(ctx, body)
	if err != nil {
		return nil, err
	}
	// Decoded as a signed document is: a certificate in it stays exact.
	out, err := awid.DecodeJSONObject(answer)
	if err != nil {
		operation, _ := body["operation"].(string)
		return nil, &Error{Code: "holder_failed", Message: fmt.Sprintf("%s answered %s with an unreadable body.", a.origin, operation)}
	}
	return out, nil
}

func (a HolderAsker) ask(ctx context.Context, body map[string]any) ([]byte, error) {
	raw, err := awid.CanonicalJSONValue(body)
	if err != nil {
		return nil, err
	}
	target, err := url.Parse(a.origin + holderActs)
	if err != nil {
		return nil, err
	}
	post := awid.SignedIdentityPost{
		DIDKey: did(a.key), StableID: a.id, Target: target,
		Timestamp: time.Now().UTC().Format(time.RFC3339), Body: []byte(raw),
		Sign: func(payload []byte, _ string) (string, []byte, error) { return awid.KeySigner(a.key)(payload) },
	}
	if a.chain != nil {
		chain, err := awid.IDChainFromBundle(a.chain)
		if err != nil {
			return nil, err
		}
		post.Chain = &chain
	}
	request, err := awid.NewSignedIdentityPostRequest(ctx, post)
	if err != nil {
		return nil, err
	}
	if a.certificate != nil {
		header, err := awid.EncodeTeamCertificateHeader(a.certificate)
		if err != nil {
			return nil, err
		}
		request.Header.Set(awid.HeaderTeamCertificate, header)
	}
	operation, _ := body["operation"].(string)
	status, answer, err := holderDo(request)
	if err != nil {
		return nil, fmt.Errorf("ask the key holder at %s for %s: %w", a.origin, operation, err)
	}
	if status != http.StatusOK {
		var refused struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
				// Registry is the registry's own refusal of the act.
				Registry *struct {
					Status int    `json:"status"`
					Code   string `json:"code"`
				} `json:"registry"`
			} `json:"error"`
		}
		if json.Unmarshal(answer, &refused) != nil || refused.Error.Code == "" {
			return nil, &Error{Code: "holder_failed", Message: fmt.Sprintf("%s answered %s with HTTP %d and no refusal code; nothing is known to be done.", a.origin, operation, status)}
		}
		says, known := holderSays[refused.Error.Code]
		if !known {
			says = "The key holder refused " + operation + "."
			if refused.Error.Message != "" {
				says += " " + refused.Error.Message
			}
		}
		out := &Error{Code: refused.Error.Code, Message: says}
		if r := refused.Error.Registry; r != nil {
			// What the registry refused is what a key at hand would be told.
			out.Cause = &awid.RegistryError{StatusCode: r.Status, Code: r.Code, Detail: says}
			out.Message = fmt.Sprintf("%s Registry: HTTP %d %s.", says, r.Status, r.Code)
		}
		return nil, out
	}
	return answer, nil
}

// Presenting is the same asker presenting certificate, the founder's of
// another team than the admin team: the one the organisation's record gives
// the act.
func (a *HolderAsker) Presenting(certificate *awid.TeamCertificate) *HolderAsker {
	with := *a
	with.certificate = certificate
	return &with
}

// AtHolder has o found the organisation whose namespace key the key holder
// at origin keeps: what the holder says of itself is read now, and checked
// against the founding and DNS before anything is asked of it.
func AtHolder(ctx context.Context, o Options, origin string) (Options, error) {
	described, err := DescribeHolder(ctx, origin)
	if err != nil {
		return o, err
	}
	o.Holder, o.holder = origin, &described
	return o, nil
}

// asker is the founder asking this founding's holder, or nil when the
// namespace key is in the founder home. admin presents the founder's
// certificate of the admin team: what the holder needs once the record is
// published.
func (op *operation) asker(founder ed25519.PrivateKey, admin bool) *HolderAsker {
	s := op.state
	if s.Holder == "" {
		return nil
	}
	a := &HolderAsker{origin: s.Holder, id: s.FounderID, key: founder, chain: s.Chain}
	if admin {
		a.certificate = s.AdminCertificate
	}
	return a
}

// publishedByHolder is the record the holder has just published, read back
// and checked to be record under the namespace key.
func (op *operation) publishedByHolder(ctx context.Context, c *awid.RegistryClient, record map[string]any) (map[string]any, error) {
	s := op.state
	ns, _, err := c.GetNamespaceAt(ctx, s.Registry, s.Domain)
	if err != nil {
		return nil, err
	}
	if err := op.namespace(ns); err != nil {
		return nil, err
	}
	signed, err := op.signedRecord(ns)
	if err != nil {
		return nil, err
	}
	if !equal(signed["record"], record) {
		return nil, refuse("organisation_record_conflict", "The registry holds another record than the one the key holder was asked to publish. Run aweb org plan to see how it differs.")
	}
	return signed, nil
}
