package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// before_activation (seat-binding r4 §3 and §6.1): before the seat installs
// its team certificate, the Admission must be this binding's one current O4
// admission. Read locally first: the owner's receipt is a closed admit
// answer with a current status naming exactly this Admission, and the bound
// team-key home's kept record (read without its signing key) is that same
// original attempt and commitment; a hand-off has no such home to read. Then, after the machine, team and seat
// reads, the seat's own exact fetch of the registered certificate must be
// those bytes. Nothing is written, installed or granted.

type seatBindingActivationFacts struct {
	CertificateID     string `json:"certificate_id"`
	CertificateSHA256 string `json:"certificate_sha256"`
	Verified          bool   `json:"verified"`
}

type seatBindingActivationCheckOK struct {
	Surface   seatBindingSurface         `json:"surface"`
	Mode      string                     `json:"mode"`
	Stage     string                     `json:"stage"`
	BindingID string                     `json:"binding_id"`
	Machine   seatBindingMachineFacts    `json:"machine"`
	Team      seatBindingTeamFacts       `json:"team"`
	Seat      seatBindingSeatFacts       `json:"seat"`
	Admission seatBindingActivationFacts `json:"admission"`
}

// commitment is the Admission as the admit answer names it.
func (a seatBindingAdmission) commitment() admissionCommitment {
	return admissionCommitment{TeamID: a.TeamID, RegistryURL: a.RegistryURL, MemberDIDKey: a.MemberDIDKey, CertificateID: a.CertificateID, CertificateSHA256: a.CertificateSHA256}
}

// readActivation is before_activation's local precondition: the Admission
// names this binding's team and seat, its receipt is the owner's closed
// current answer for it, and the team-key home keeps that original
// admission.
func readActivation(b seatBinding, seat seatBindingSeat, a seatBindingAdmission) error {
	if a.TeamID != b.Team.ID || !awid.SameRegistryOrigin(a.RegistryURL, b.Team.RegistryURL) || a.MemberDIDKey != seat.DIDKey {
		return seatBindingMismatch("the admission is not of the seat %s to the bound team %s at %s", seat.DIDKey, b.Team.ID, b.Team.RegistryURL)
	}
	raw, err := readRefBytes(a.OwnerReceipt, seatBindingResultMaxBytes, "admission's owner receipt")
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var receipt guardedAdmitOutput
	if err := dec.Decode(&receipt); err != nil {
		return seatBindingMismatch("the owner receipt is not an admit answer: %v", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return seatBindingMismatch("the owner receipt must hold one admit answer")
	}
	current := receipt.Status == admissionStatusAdmitted || receipt.Status == admissionStatusRecovered || receipt.Status == admissionStatusAlready
	operation := "admit"
	if b.Team.Admission == "hosted" {
		operation = "accept"
	}
	if receipt.Surface != (seatBindingSurface{Name: seatBindingSurfaceName, Version: seatBindingSurfaceVersion}) || receipt.Mode != "effect" || receipt.Operation != operation ||
		receipt.BindingID != b.BindingID || !current || receipt.Registration != registrationCurrent || receipt.Admission != a.commitment() {
		return seatBindingMismatch("the owner receipt is not binding %s's current admission %s", b.BindingID, a.CertificateID)
	}
	if b.Team.Admission == "handoff" {
		return readHandoffActivation(b, seat, a, receipt)
	}
	if a.Intent != nil {
		return seatBindingMismatch("the admission names an admit intent, which only a hand-off's admission carries")
	}
	if b.Team.Admission == "hosted" {
		return readHostedActivation(b, seat, a, receipt)
	}
	if _, err := standinghome.Resolve("", &b.Team.AdmissionHome); err != nil {
		return seatBindingMismatch("the bound team-key home %s cannot be read: %v", b.Team.AdmissionHome, err)
	}
	record, err := readAdmissionRecord(b.Team.AdmissionHome, b.BindingID)
	if err != nil {
		return err
	}
	if record == nil {
		return seatBindingMismatch("%s keeps no admission of binding %s", b.Team.AdmissionHome, b.BindingID)
	}
	kept := admissionCommitment{TeamID: record.TeamID, RegistryURL: record.RegistryURL, MemberDIDKey: record.MemberDIDKey, CertificateID: record.CertificateID, CertificateSHA256: record.CertificateSHA256}
	if record.AttemptKey != receipt.AttemptKey || record.IntentSHA256 != receipt.IntentSHA256 || kept != a.commitment() {
		return seatBindingMismatch("%s's admission of binding %s is not the receipt's original admission", b.Team.AdmissionHome, b.BindingID)
	}
	return nil
}

// checkActivationCertificate is the seat's own exact fetch, signed with its
// key, of the registered certificate at the seat's admission registry: the
// registry checks it current, and its file bytes must be the Admission's.
func checkActivationCertificate(ctx context.Context, b seatBinding, seat issuedSeat, a seatBindingAdmission, resolver awid.TXTResolver) error {
	registry, pin, err := admissionRegistry(ctx, seat.self.home, a.TeamID, resolver)
	if err != nil {
		if standinghome.CrossedRegistry(err) {
			return seatBindingMismatch("the seat's own records disagree on %s's registry: %v", a.TeamID, err)
		}
		return seatBindingUnavailable("select the seat's admission registry for %s: %v", a.TeamID, err)
	}
	if !awid.SameRegistryOrigin(pin, a.RegistryURL) {
		return seatBindingMismatch("the seat admits %s at %s, not the admission's %s", a.TeamID, pin, a.RegistryURL)
	}
	cert, err := registry.FetchTeamCertificate(ctx, pin, b.Team.Namespace, b.Team.Name, a.CertificateID, seat.self.key)
	if err != nil {
		if fetchUnavailable(err) {
			return seatBindingUnavailable("fetch certificate %s of %s: %v", a.CertificateID, a.TeamID, err)
		}
		return seatBindingMismatch("certificate %s of %s is not current for the seat: %v", a.CertificateID, a.TeamID, err)
	}
	if r := checkAdmittedCertificate(cert, a, awid.ComputeDIDKey(seat.self.key.Public().(ed25519.PublicKey))); r != nil {
		return r
	}
	return nil
}

// checkAdmittedCertificate is what the seat's fetched certificate must be,
// whichever admitter signed it: the Admission's bytes, of its team, to the
// seat's own key (compared to the key itself, not only to the Admission),
// and local-scope, naming no did:aw and no address. The seat's did:aw is
// bound by its verified chain, whose leaf is that key.
func checkAdmittedCertificate(cert *awid.TeamCertificate, a seatBindingAdmission, seatDIDKey string) *refusal {
	encoded, err := awid.EncodeTeamCertificateFile(cert)
	if err != nil {
		return seatBindingMismatch("the fetched certificate %s cannot be encoded: %v", a.CertificateID, err)
	}
	sum := sha256.Sum256(encoded)
	if hex.EncodeToString(sum[:]) != a.CertificateSHA256 || cert.CertificateID != a.CertificateID || cert.Team != a.TeamID || cert.MemberDIDKey != a.MemberDIDKey {
		return seatBindingMismatch("the registered certificate %s is not the admission's bytes", a.CertificateID)
	}
	if cert.MemberDIDKey != seatDIDKey {
		return seatBindingMismatch("the registered certificate %s is of %s, not the seat's key %s", a.CertificateID, cert.MemberDIDKey, seatDIDKey)
	}
	if cert.IdentityScope != awid.IdentityModeLocal || cert.MemberDIDAW != "" || cert.MemberAddress != "" {
		return seatBindingMismatch("the registered certificate %s is not a local-scope membership: a seat's certificate names no did:aw and no address", a.CertificateID)
	}
	return nil
}

// fetchUnavailable reports whether a fetch failed without an answer: the
// registry unreachable, overloaded or failing. Every answer the registry or
// the fetched artifact gave is a refusal of this admission.
func fetchUnavailable(err error) bool {
	var registryErr *awid.RegistryError
	if errors.As(err, &registryErr) {
		return registryErr.StatusCode >= 500 || registryErr.StatusCode == http.StatusTooManyRequests
	}
	var transport *url.Error
	var network net.Error
	return errors.As(err, &transport) || errors.As(err, &network)
}

// readHandoffActivation is before_activation's local precondition for a
// hand-off. It names no admitter, and whoever holds the team key keeps its
// record on its own computer, so nothing of that is read. The receipt is
// bound to this start's own attempt instead: the admit intent the seat
// handed off, at its digest, is this binding's admit of this seat to the
// bound team, and the receipt answers exactly that attempt and intent. The
// seat's own fetch, after the network reads, is the proof of admission.
func readHandoffActivation(b seatBinding, seat seatBindingSeat, a seatBindingAdmission, receipt guardedAdmitOutput) error {
	if a.Intent == nil {
		return seatBindingMismatch("a hand-off's admission must name the admit intent the seat handed off")
	}
	intent, err := readSeatBindingEffect(a.Intent.Path, "admit")
	if err != nil {
		return seatBindingMismatch("the handed-off admit intent cannot be read as one: %v", err)
	}
	args := intent.arguments
	registry, _ := args["registry_url"].(string)
	if intent.intent != a.Intent.SHA256 || intent.binding.BindingID != b.BindingID || intent.seat.DIDKey != seat.DIDKey ||
		args["team"] != b.Team.Name || args["namespace"] != b.Team.Namespace || args["did"] != seat.DIDKey ||
		!awid.SameRegistryOrigin(registry, b.Team.RegistryURL) {
		return seatBindingMismatch("the handed-off admit intent is not binding %s's admit of the seat %s to %s", b.BindingID, seat.DIDKey, b.Team.ID)
	}
	if receipt.AttemptKey != intent.attemptKey || receipt.IntentSHA256 != a.Intent.SHA256 {
		return seatBindingMismatch("the owner receipt does not answer the admit intent this seat handed off")
	}
	return nil
}
