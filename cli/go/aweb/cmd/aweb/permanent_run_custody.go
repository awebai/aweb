package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/custodypath"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The staged intent carries the dependency before any grant POST is allowed.
// The service owner consults it under the same serialization as attachment.
type permanentRunCustody struct {
	Socket        string `json:"socket"`
	ServiceID     string `json:"service_id"`
	CertificateID string `json:"certificate_id"`
}

func (c permanentRunCustody) valid() bool {
	return filepath.IsAbs(c.Socket) && filepath.Clean(c.Socket) == c.Socket &&
		permanentRunUUID.MatchString(c.ServiceID) && permanentRunUUID.MatchString(c.CertificateID)
}

func (i *permanentRunIntent) checkCustodyIssuer(certificateID string) error {
	if (i.IssuerCertificateID != "" && i.IssuerCertificateID != certificateID) ||
		(i.Custody != nil && i.Custody.CertificateID != certificateID) {
		return refuse("permanent_mint_certificate_changed", "The resident certificate changed since this run was prepared. Release this run before starting another.")
	}
	return nil
}

func (o permanentRunOwner) admitForegroundCustody(ctx context.Context, selection *permanentResidentSelection, signed standinghome.SignedService, intent *permanentRunIntent) error {
	if err := o.recheckActor(); err != nil {
		return err
	}
	var admitted *permanentRunCustody
	commit := func(socket, serviceID string) error {
		next := permanentRunCustody{Socket: socket, ServiceID: serviceID, CertificateID: signed.Certificate.CertificateID}
		if admitted != nil || intent.closed() || intent.Phase == "" || !next.valid() ||
			(intent.Custody != nil && intent.Custody.Socket != socket) {
			return refuse("permanent_custody_mismatch", "The custody attachment differs from this run's retained dependency.")
		}
		err := withHomeLock(selection.Home, func() error {
			if err := requireSelectedResident(selection.Home, signed, "no custody attachment was admitted"); err != nil {
				return err
			}
			return o.withRetainedActor(ctx, "the custody attachment could be recorded", func() error {
				updated := *intent
				updated.Custody = &next
				if err := updated.save(updated.Phase, updated.GrantID); err != nil {
					return err
				}
				*intent = updated
				return nil
			})
		})
		if err == nil {
			admitted = &next
		}
		return err
	}
	socket, serviceID, err := o.foregroundCustody(ctx, selection.Home, signed, intent.permanentRunRequest, commit)
	if err != nil {
		return err
	}
	if admitted == nil || socket != admitted.Socket || serviceID != admitted.ServiceID {
		return refuse("permanent_custody_unavailable", "The selected resident's custody provider did not retain this run's verified endpoint.")
	}
	selection.CustodySocket, selection.CustodyServiceID, selection.CustodyServiceURL = socket, serviceID, signed.Base
	return checkPermanentCustody(ctx, *selection, signed)
}

// checkPermanentCustody reopens the exact endpoint the protected owner
// obtained from the verified custody helper. The service ID refers to that
// startup under the selected resident, certificate and mounted service.
func checkPermanentCustody(ctx context.Context, selection permanentResidentSelection, signed standinghome.SignedService) error {
	return checkPermanentCustodyPeer(ctx, selection, signed, 0)
}

func checkPermanentCustodyPeer(ctx context.Context, selection permanentResidentSelection, signed standinghome.SignedService, expectedPID int) error {
	socket := selection.CustodySocket
	if socket == "" && selection.CustodyServiceID == "" && selection.CustodyServiceURL == "" {
		return nil
	}
	away, err := filepath.Rel(selection.Home.Root, socket)
	if err != nil || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket ||
		!strings.HasPrefix(away, ".."+string(filepath.Separator)) || selection.CustodyServiceID == "" ||
		selection.CustodyServiceURL != signed.Base {
		return refuse("permanent_custody_mismatch", "The protected owner did not supply an external endpoint for the resident’s exact mounted service.")
	}
	if err := custodypath.Check(socket); err != nil {
		return fmt.Errorf("preflight the protected resident custody socket: %w", err)
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			conn, err := dialer.DialContext(ctx, "unix", socket)
			if err != nil || expectedPID == 0 {
				return conn, err
			}
			pid, err := foregroundConnectionPeer(conn.(*net.UnixConn))
			if err != nil || pid != expectedPID {
				_ = conn.Close()
				return nil, refuse("permanent_custody_mismatch", "The custody socket belongs to another process.")
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local/status", nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("read the protected resident custody endpoint: %w", err)
	}
	defer response.Body.Close()

	var status struct {
		Status    string   `json:"status"`
		ServiceID string   `json:"service_id"`
		Socket    string   `json:"socket_path"`
		Ops       []string `json:"ops"`
		Resident  struct {
			DIDAW   string `json:"did_aw"`
			DIDKey  string `json:"did_key"`
			Address string `json:"address"`
		} `json:"resident"`
		Keys struct {
			SigningReady bool `json:"signing_ready"`
		} `json:"keys"`
		Teams []struct {
			ID    string `json:"team_id"`
			Ready bool   `json:"ready"`
		} `json:"teams"`
	}
	reader := &io.LimitedReader{R: response.Body, N: seatBindingInputMaxBytes + 1}
	decoder := json.NewDecoder(reader)
	if err := decoder.Decode(&status); err != nil {
		return fmt.Errorf("decode the protected custody readiness: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF || reader.N == 0 {
		return refuse("permanent_custody_unavailable", "The protected custody readiness did not return one bounded status.")
	}
	if response.StatusCode != http.StatusOK || status.Status != "running" || status.ServiceID != selection.CustodyServiceID ||
		status.Socket != socket || status.Resident.DIDAW != signed.Identity.StableID ||
		status.Resident.DIDKey != signed.Certificate.MemberDIDKey || status.Resident.Address != signed.Identity.Address ||
		len(status.Teams) != 1 || status.Teams[0].ID != signed.Team {
		return refuse("permanent_custody_mismatch", "The endpoint does not serve the selected resident and team from the protected startup.")
	}
	if !status.Keys.SigningReady || !status.Teams[0].Ready ||
		!slices.Contains(status.Ops, "sign_plain_message.v1") || !slices.Contains(status.Ops, "grant_never_ttl.v1") {
		return refuse("permanent_custody_unavailable", "The selected custody endpoint cannot sign structured mail for the run’s grant lifetime.")
	}
	return nil
}

// provePermanentCustody uses the same structured signing operation as
// worker mail, with this run's actual session key and grant. The probe
// addresses the resident itself and the signed envelope is never delivered.
func provePermanentCustody(ctx context.Context, selection permanentResidentSelection, signed standinghome.SignedService, intent *permanentRunIntent, key ed25519.PrivateKey, grantID string) error {
	if selection.CustodySocket == "" {
		return nil
	}
	messageID, err := awid.GenerateUUID4()
	if err != nil {
		return err
	}
	address, did, stable := signed.Identity.Address, signed.Certificate.MemberDIDKey, signed.Identity.StableID
	request := &awid.PlainMessageSignRequest{
		Version: 1, Operation: "sign_plain_message", GrantID: grantID, SessionDIDKey: intent.SessionDID,
		TeamID: signed.Team, SubjectDIDAW: stable, SubjectDIDKey: did,
		Audience: "local-resident-custody:" + selection.CustodyServiceID,
		Envelope: awid.MessageEnvelope{
			Type: "mail", To: address, ToDID: did, ToStableID: stable, MessageID: messageID,
			Subject: "Permanent run custody check",
		},
	}
	if err := awid.SignCustodyProof(key, request); err != nil {
		return err
	}
	custody := awid.UnixCustodyClient{SocketPath: selection.CustodySocket}
	response, err := custody.SignPlainMessage(ctx, request)
	if err != nil {
		return fmt.Errorf("verify the exact grant’s structured custody signing: %w", err)
	}
	env := request.Envelope
	env.From, env.FromDID, env.FromStableID = address, did, stable
	env.Timestamp = response.Timestamp
	if response.FromDID != did || response.FromStableID != stable || response.SigningKeyID != did ||
		response.MessageID != messageID || response.ToDID != did || response.ToStableID != stable ||
		response.SignedPayload != awid.CanonicalJSON(&env) {
		return refuse("permanent_custody_mismatch", "The custody endpoint signed a different message or resident.")
	}
	if verified, err := awid.VerifySignedPayload(response.SignedPayload, response.Signature, did, did); err != nil || verified != awid.Verified {
		return refuse("permanent_custody_unavailable", "The endpoint’s structured custody signature did not verify.")
	}
	return nil
}
