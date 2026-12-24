package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func sameHostedAcceptHome(b seatBinding, seat seatBindingSeat, observed issuedSeat) error {
	current, err := readIssuedSeat(b, seat)
	if err != nil {
		return err
	}
	if current.leafID != observed.leafID || !current.self.key.Equal(observed.self.key) {
		return seatBindingMismatch("the original seat key or issued leaf changed while hosted acceptance was checked")
	}
	return nil
}

func sameHostedAcceptOriginal(a, b *hostedAcceptRecord) bool {
	ma, mb := a.meta, b.meta
	for _, m := range []*hostedAcceptMeta{&ma, &mb} {
		m.State = ""
		m.AdmissionID = ""
		m.CertificateID = ""
		m.Certificate = ""
		m.CertificateSHA256 = ""
		m.RefusalCode = ""
	}
	pa, pb := a.private(), b.private()
	return ma == mb && bytes.Equal(pa.Request, pb.Request) && bytes.Equal(pa.Stated, pb.Stated) && pa.RequestSHA256 == pb.RequestSHA256 && pa.TokenSHA256 == pb.TokenSHA256 && pa.PreparationRequestSHA256 == pb.PreparationRequestSHA256 && pa.PreparationResponseSHA256 == pb.PreparationResponseSHA256
}

// The only state update owner. The original request/selection never changes;
// learned coordinates and certificate bytes may be filled once, never cleared.
func changeHostedAcceptRecord(home standinghome.Home, e seatBindingEffect, issued issuedSeat, expected *hostedAcceptRecord, change func(*hostedAcceptMeta) error) (*hostedAcceptRecord, error) {
	var result *hostedAcceptRecord
	err := withHomeLock(home, func() error {
		if err := sameHostedAcceptHome(e.binding, e.seat, issued); err != nil {
			return err
		}
		current, err := readHostedAcceptRecord(home.Root, e.binding.BindingID)
		if err != nil {
			return err
		}
		if current == nil || !sameHostedAcceptOriginal(current, expected) {
			return seatBindingMismatch("the original hosted request changed before its result could be retained")
		}
		if err := current.boundTo(e); err != nil {
			return err
		}
		next := current.meta
		if err := change(&next); err != nil {
			return err
		}
		for _, pair := range [][2]string{{current.meta.AdmissionID, next.AdmissionID}, {current.meta.CertificateID, next.CertificateID}, {current.meta.Certificate, next.Certificate}, {current.meta.CertificateSHA256, next.CertificateSHA256}, {current.meta.RefusalCode, next.RefusalCode}} {
			if pair[0] != "" && pair[0] != pair[1] {
				return seatBindingMismatch("a later observation cannot replace the original hosted result")
			}
		}
		if current.meta.State != "prepared" && next.State != current.meta.State {
			return seatBindingMismatch("the original hosted admission cannot move backward or change its final result")
		}
		result = newHostedAcceptRecord(next, current.private())
		if !sameHostedAcceptOriginal(current, result) {
			return seatBindingMismatch("an observation cannot replace the original hosted request")
		}
		if next == current.meta {
			return nil
		}
		return writeHostedAcceptRecord(home.Root, result)
	})
	return result, err
}

func retainHostedAcceptIDs(home standinghome.Home, e seatBindingEffect, issued issuedSeat, r *hostedAcceptRecord, f awid.AgentAdmissionResponseFields) (*hostedAcceptRecord, error) {
	if !seatBindingUUIDPattern.MatchString(f.InviteID) || !seatBindingUUIDPattern.MatchString(f.AdmissionID) || (f.CertificateID != "" && !seatBindingUUIDPattern.MatchString(f.CertificateID)) {
		return nil, seatBindingMismatch("the service did not identify one supported original admission slot")
	}
	return changeHostedAcceptRecord(home, e, issued, r, func(m *hostedAcceptMeta) error {
		if m.InviteID != f.InviteID || (m.AdmissionID != "" && m.AdmissionID != f.AdmissionID) || (f.CertificateID != "" && m.CertificateID != "" && m.CertificateID != f.CertificateID) {
			return seatBindingMismatch("the service changed the original invitation, admission or certificate identifier")
		}
		m.AdmissionID = f.AdmissionID
		if f.CertificateID != "" {
			m.CertificateID = f.CertificateID
		}
		return nil
	})
}

func hostedAcceptNotCurrentAnswer(e seatBindingEffect, r *hostedAcceptRecord, reason string) hostedAcceptNotCurrent {
	registration := registrationInvalid
	switch reason {
	case "certificate_revoked":
		registration = registrationRevoked
	case "team_key_rotated":
		registration = registrationStaleKey
	case "certificate_unregistered":
		registration = "unregistered"
	}
	return hostedAcceptNotCurrent{hostedAcceptStamp: hostedAcceptOutputStamp(e), Status: admissionStatusNotCurent, Registration: registration, Reason: reason, Result: hostedAcceptResultIDs{r.meta.InviteID, r.meta.AdmissionID, r.meta.CertificateID}}
}

func hostedAcceptCurrentFailure(e seatBindingEffect, r *hostedAcceptRecord, err error) any {
	var current *awid.CurrentTeamCertificateError
	if errors.As(err, &current) {
		switch current.Code {
		case awid.CurrentCertificateUnregistered:
			return hostedAcceptNotCurrentAnswer(e, r, "certificate_unregistered")
		case awid.CurrentCertificateRevoked:
			return hostedAcceptNotCurrentAnswer(e, r, "certificate_revoked")
		case awid.CurrentCertificateKeyChanged:
			return hostedAcceptNotCurrentAnswer(e, r, "team_key_rotated")
		case awid.CurrentCertificateBadSignature, awid.CurrentCertificateInvalid:
			return hostedAcceptNotCurrentAnswer(e, r, "certificate_conflict")
		}
	}
	var registry *awid.RegistryError
	if errors.As(err, &registry) {
		if registry.StatusCode == http.StatusNotFound {
			return hostedAcceptNotCurrentAnswer(e, r, "certificate_unregistered")
		}
		return hostedAcceptPendingAnswer(e, r, "unavailable", nil)
	}
	if registryUnavailable(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return hostedAcceptPendingAnswer(e, r, "unavailable", nil)
	}
	// At this boundary the exact fetch has answered, but its artifact/selected
	// coordinates failed verification. Do not describe that as an unread fact.
	return hostedAcceptNotCurrentAnswer(e, r, "certificate_conflict")
}

func verifyHostedAcceptResult(ctx context.Context, home standinghome.Home, e seatBindingEffect, issued issuedSeat, r *hostedAcceptRecord, resolver awid.TXTResolver, status string) (any, error) {
	observed := time.Now()
	m := r.meta
	cert, err := (admissionRecord{Certificate: m.Certificate, CertificateSHA256: m.CertificateSHA256}).certificate()
	if err != nil {
		return nil, seatBindingMismatch("the original hosted certificate cannot be verified; it is kept unchanged")
	}
	registry, err := currentCertificateRegistry(ctx, resolver, e.binding.Team.Namespace, m.RegistryURL)
	if err != nil {
		return hostedAcceptPendingAnswer(e, r, "unavailable", nil), nil
	}
	if err := registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: m.RegistryURL, Certificate: cert}); err != nil {
		return hostedAcceptCurrentFailure(e, r, err), nil
	}
	fetched, err := registry.FetchTeamCertificate(ctx, m.RegistryURL, e.binding.Team.Namespace, e.binding.Team.Name, m.CertificateID, issued.self.key)
	if err != nil {
		return hostedAcceptCurrentFailure(e, r, err), nil
	}
	encoded, err := awid.EncodeTeamCertificateFile(fetched)
	if err != nil || hostedAcceptDigest(encoded) != m.CertificateSHA256 || fetched.CertificateID != m.CertificateID || fetched.Team != m.TeamID || fetched.MemberDIDKey != m.MemberDIDKey || fetched.Alias != m.Alias || fetched.IdentityScope != awid.IdentityModeLocal {
		return hostedAcceptNotCurrentAnswer(e, r, "certificate_conflict"), nil
	}
	confirmed, err := changeHostedAcceptRecord(home, e, issued, r, func(m *hostedAcceptMeta) error {
		age := time.Since(observed).Seconds()
		if awid.StatusCacheFreshness(&age) != awid.IDStatusFresh {
			return seatBindingUnavailable("the current certificate observation expired before the original receipt could be retained")
		}
		m.State = "confirmed"
		return nil
	})
	if err != nil {
		return nil, err
	}
	m = confirmed.meta
	return guardedAdmitOutput{Surface: seatBindingSurface{Name: seatBindingSurfaceName, Version: seatBindingSurfaceVersion}, Mode: "effect", Operation: "accept", BindingID: m.BindingID, AttemptKey: m.AttemptKey, IntentSHA256: m.IntentSHA256, Status: status, Admission: admissionCommitment{TeamID: m.TeamID, RegistryURL: m.RegistryURL, MemberDIDKey: m.MemberDIDKey, CertificateID: m.CertificateID, CertificateSHA256: m.CertificateSHA256}, Registration: registrationCurrent}, nil
}

func (r *hostedAcceptRecord) issuedLeaf() (string, error) {
	chain, err := hostedAcceptRequestChain(r.private().Request)
	if err != nil {
		return "", err
	}
	return chain.Leaf().CertificateID()
}

func readHostedActivation(b seatBinding, seat seatBindingSeat, a seatBindingAdmission, receipt guardedAdmitOutput) error {
	original, err := settledHostedAcceptRecord(standinghome.Home{Root: b.SeatHome}, b.BindingID)
	if err != nil {
		return err
	}
	if original == nil || original.meta.State != "confirmed" {
		return seatBindingMismatch("the seat keeps no confirmed original hosted admission for this binding")
	}
	m := original.meta
	if m.AttemptKey != receipt.AttemptKey || m.IntentSHA256 != receipt.IntentSHA256 || m.TeamID != b.Team.ID || !awid.SameRegistryOrigin(m.RegistryURL, b.Team.RegistryURL) || m.APIBase != b.Team.APIBase || m.MemberDIDKey != seat.DIDKey || m.CreatorID != b.Issuer.ID || m.SubjectDomain != b.Issuer.Domain || m.CertificateID != a.CertificateID || m.CertificateSHA256 != a.CertificateSHA256 {
		return seatBindingMismatch("the hosted receipt is not the seat's original request and exact admission")
	}
	issued, err := readIssuedSeat(b, seat)
	if err != nil {
		return err
	}
	leaf, err := original.issuedLeaf()
	if err != nil || leaf != issued.leafID {
		return seatBindingMismatch("the hosted admission belongs to another original seat leaf")
	}
	return nil
}
