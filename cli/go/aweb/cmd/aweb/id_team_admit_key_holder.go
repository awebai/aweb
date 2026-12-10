package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// keyHolderLimit bounds the key holder's admission: the request and the
// team's record of it are inside an agent's start.
const keyHolderLimit = 30 * time.Second

// runKeyHolderAdmit is the guarded admit with --key-holder: the binding
// names the machine that asks, so no home and no other admitter is selected.
func runKeyHolderAdmit(cmd *cobra.Command, value string, effect seatBindingEffect) (guardedAdmitOutput, error) {
	for _, name := range []string{"founder-home", "identity-home"} {
		if flag := cmd.Flag(name); flag != nil && flag.Changed {
			return guardedAdmitOutput{}, usage("--key-holder is the admission's only authority; give no --%s beside it", name)
		}
	}
	origin, err := keyHolderOrigin(value)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	if effect.binding.Team.Admission != "handoff" {
		return guardedAdmitOutput{}, seatBindingMismatch("--key-holder answers only a hand-off; this binding's admission is %s", effect.binding.Team.Admission)
	}
	return executeKeyHolderAdmit(cmd.Context(), origin, effect, teamServiceResolver)
}

// executeKeyHolderAdmit is the hand-off's answer from the organisation's key
// holder at origin (key-holder/README.md, "Team admissions"): the binding's
// machine asks, signing with its own key, and the holder signs the seat's
// certificate once and keeps it. Asking again with the same effect answers
// the kept certificate. The answer is the guarded admission's own, and
// nothing is kept here: the certificate is checked to be this seat's, under
// the team key the person's own membership names, and answered as current only
// once the team's record of it says so.
func executeKeyHolderAdmit(ctx context.Context, origin string, effect seatBindingEffect, resolver awid.TXTResolver) (guardedAdmitOutput, error) {
	b := effect.binding
	if err := checkAdmitArguments(effect); err != nil {
		return guardedAdmitOutput{}, err
	}
	machine, err := readBoundMachine(b.Issuer, b.Person)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	chain, err := readSeatChain(b, effect.seat, effect.evidence.seatChain)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	if err := firstAdmissionRegistry(b, b.Issuer.RegistryURL, b.Team.RegistryURL); err != nil {
		return guardedAdmitOutput{}, err
	}
	member, err := readMembershipBytes(effect.evidence.membership, "the handed-off membership artifact", effect.membership.SHA256, b)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	header, err := awid.EncodeIDChainHeader(chain.bundle)
	if err != nil {
		return guardedAdmitOutput{}, seatBindingMismatch("seat %s's chain: %v", effect.seat.DIDKey, err)
	}

	ctx, cancel := context.WithTimeout(ctx, keyHolderLimit)
	defer cancel()
	name := effect.arguments["name"].(string)
	state, cert, err := askKeyHolder(ctx, machine.self, origin, b.Team.Name, map[string]string{
		"did_key": effect.seat.DIDKey, "name": name, "id_chain": header, "membership": strings.TrimSpace(member.handback.Certificate),
	})
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	encoded, err := awid.EncodeTeamCertificateFile(cert)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	sum := sha256.Sum256(encoded)
	record := &admissionRecord{
		Version: admissionRecordVersion, BindingID: b.BindingID, AttemptKey: effect.attemptKey, IntentSHA256: effect.intent,
		TeamID: b.Team.ID, RegistryURL: b.Team.RegistryURL, MemberDIDKey: effect.seat.DIDKey, Alias: name,
		TeamDIDKey: member.cert.TeamDIDKey, CertificateID: cert.CertificateID,
		Certificate: base64.RawURLEncoding.EncodeToString(encoded), CertificateSHA256: hex.EncodeToString(sum[:]),
		State: admissionSigned,
	}
	if err := record.check(b.BindingID); err != nil {
		return guardedAdmitOutput{}, seatBindingMismatch("the key holder at %s answered a certificate that is not seat %s's of team %s: %v", origin, effect.seat.DIDKey, b.Team.ID, err)
	}

	registration := registrationUnknown
	if registry, err := currentCertificateRegistry(ctx, resolver, b.Team.Namespace, record.RegistryURL); err == nil {
		registration = classifyRegistration(registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: record.RegistryURL, Certificate: cert}))
	}
	switch {
	case registration == registrationUnknown:
		return admissionAnswer(effect, record, admissionStatusPending, registration), nil
	case registration != registrationCurrent:
		return admissionAnswer(effect, record, admissionStatusNotCurent, registration), nil
	case state == "signed":
		return admissionAnswer(effect, record, admissionStatusAdmitted, registration), nil
	default:
		return admissionAnswer(effect, record, admissionStatusAlready, registration), nil
	}
}

// askKeyHolder posts the machine's admission request to the key holder at
// origin: signed with the machine's key, under its did:aw. It returns whether
// the holder signed the certificate now or had kept it, and the certificate.
func askKeyHolder(ctx context.Context, machine *standingIdentity, origin, team string, request map[string]string) (string, *awid.TeamCertificate, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return "", nil, err
	}
	target, err := url.Parse(origin + "/v1/teams/" + url.PathEscape(team) + "/admissions")
	if err != nil {
		return "", nil, err
	}
	timestamp := time.Now().UTC().Format(time.RFC3339)
	key, signature, payload, err := awid.SignRequestCredential(machine.key, http.MethodPost, target, "did_aw", machine.id, timestamp, body, nil)
	if err != nil {
		return "", nil, err
	}
	post, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return "", nil, err
	}
	post.Header.Set("Content-Type", "application/json")
	post.Header.Set("Authorization", "DIDKey "+key+" "+signature)
	post.Header.Set(awid.HeaderIdentityID, machine.id)
	post.Header.Set(awid.HeaderRequestTimestamp, timestamp)
	post.Header.Set(awid.HeaderSignedPayload, base64.RawURLEncoding.EncodeToString([]byte(payload)))
	response, err := awid.NewNoRedirectClient().Do(post)
	if err != nil {
		return "", nil, seatBindingUnavailable("the key holder at %s could not be reached; run the same request again: %v", origin, err)
	}
	defer response.Body.Close()
	answer, err := awid.ReadAllBounded(response.Body, maxResponseBytes)
	if err != nil {
		return "", nil, seatBindingUnavailable("the key holder at %s did not finish its answer; run the same request again: %v", origin, err)
	}
	if response.StatusCode != http.StatusOK {
		refused := holderRefusal(origin, response.StatusCode, answer)
		if response.StatusCode >= 500 || holderCode(answer) == "state_changed" {
			return "", nil, seatBindingUnavailable("%v; run the same request again", refused)
		}
		return "", nil, seatBindingMismatch("%v", refused)
	}
	var admitted struct {
		State       string `json:"state"`
		Certificate string `json:"certificate"`
	}
	if json.Unmarshal(answer, &admitted) != nil || (admitted.State != "signed" && admitted.State != "kept") {
		return "", nil, seatBindingUnavailable("the key holder at %s answered with an unreadable admission; run the same request again", origin)
	}
	cert, err := awid.DecodeTeamCertificateHeader(admitted.Certificate)
	if err != nil {
		return "", nil, seatBindingMismatch("the key holder at %s answered with an unreadable certificate: %v", origin, err)
	}
	return admitted.State, cert, nil
}

// keyHolderOrigin is --key-holder as a canonical origin.
func keyHolderOrigin(value string) (string, error) {
	origin, err := awid.CanonicalServerOrigin(strings.TrimSpace(value))
	if err != nil {
		return "", usage("--key-holder %q is not an origin: %v", value, err)
	}
	return origin, nil
}
