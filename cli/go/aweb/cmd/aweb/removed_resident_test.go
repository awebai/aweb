package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A run's messages are signed by its resident's custody helper, which holds the
// resident's key. Once the resident is removed from the team, neither the
// helper nor the service lets a run speak for it any more.
func TestARemovedResidentsRunSpeaksNoMore(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	w := newPermanentTestTeam(t)
	resident, _, _ := registeredMember(t, ctx, w, "resident", "agent")
	_, _, peer := member(t, ctx, w, "peer")
	socket := socketPath(t)
	startCustodyCompanion(t, ctx, buildCustodyCompanion(t, ctx), resident, w.teamID, socket, []string{clientZoneEnv + "=" + w.stack.zoneAddress(), "SSL_CERT_FILE=" + w.stack.RegistryCAFile})
	run := seatPath(t)
	if _, err := executeGrantMint(ctx, resident, w.teamID, grantMintRequest{Scopes: []string{"mail.read", "mail.send"}, TTL: 5 * time.Minute, Out: run, CustodySocket: socket}, w.stack.TXTResolver()); err != nil {
		t.Fatal(err)
	}
	removedResidentIsRefused(t, ctx, w, resident, run, peer)
}

// removingSigner is a run's custody helper, during whose first answer the
// resident is removed: the answer is given on once that holds.
type removingSigner struct {
	awid.UnixCustodyClient
	remove func()
	asked  *awid.PlainMessageSignRequest
}

func (s *removingSigner) SignPlainMessage(ctx context.Context, request *awid.PlainMessageSignRequest) (*awid.PlainMessageSignResponse, error) {
	signed, err := s.UnixCustodyClient.SignPlainMessage(ctx, request)
	if err == nil {
		s.asked = request
		s.remove()
	}
	return signed, err
}

// removedResidentIsRefused removes resident from its team, whose run at runHome
// speaks through the custody helper of its seat. The service keeps a member's
// standing for 60 seconds, 120 at worst (docs/trust-model.md), so that is how
// long the removal may take to hold. From then on a mail that the helper had
// signed before is not taken, the helper signs none, and its status says that
// it is not ready.
func removedResidentIsRefused(t *testing.T, ctx context.Context, w *teamWorld, resident standinghome.Home, runHome string, peer *awid.Client) {
	t.Helper()
	member, err := standinghome.LoadSignedService(resident, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	home, err := standinghome.Resolve("", &runHome)
	if err != nil {
		t.Fatal(err)
	}
	client, seat, err := grantSeat(ctx, home, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	mail := func(body string) *awid.SendMessageRequest {
		return &awid.SendMessageRequest{ToAlias: "peer", Subject: "for the removed", Body: body}
	}
	before, err := client.SendMessage(ctx, mail("while it is a member"))
	if err != nil {
		t.Fatalf("a run of a member: %v", err)
	}
	received(t, ctx, peer, before.MessageID)
	arrived := func() int {
		t.Helper()
		inbox, err := peer.Inbox(ctx, awid.InboxParams{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return len(inbox.Messages)
	}
	had := arrived()

	socket := seat.Grant.Custody.SocketPath
	helper := &removingSigner{UnixCustodyClient: awid.UnixCustodyClient{SocketPath: socket}, remove: func() {
		if err := w.registry.RevokeCertificate(ctx, member.Registry, w.domain, w.team, member.Certificate.CertificateID, w.teamKey); err != nil {
			t.Fatal(err)
		}
		for removed := time.Now(); ; time.Sleep(time.Second) {
			_, err := client.Inbox(ctx, awid.InboxParams{Limit: 1})
			var refused *awid.APIError
			if errors.As(err, &refused) && refused.StatusCode == http.StatusForbidden {
				t.Logf("the removal holds after %.0f seconds", time.Since(removed).Seconds())
				return
			}
			if time.Since(removed) > 2*time.Minute {
				t.Fatalf("a removed resident's run still reads its mail after two minutes: %v", err)
			}
		}
	}}
	client.SetPlainMessageSigner(helper)
	_, err = client.SendMessage(ctx, mail("signed before, sent after"))
	var refused *awid.APIError
	if helper.asked == nil || !errors.As(err, &refused) || refused.StatusCode != http.StatusForbidden {
		t.Fatalf("the service on a mail of a removed resident's run: %v", err)
	}
	t.Logf("the service refuses the mail: %v", err)

	// The same request again, as the run would make it now.
	helper.asked.Timestamp, helper.asked.Nonce = "", ""
	if err := awid.SignCustodyProof(seat.SessionKey, helper.asked); err != nil {
		t.Fatal(err)
	}
	var unsigned *awid.CustodyError
	if signed, err := helper.UnixCustodyClient.SignPlainMessage(ctx, helper.asked); !errors.As(err, &unsigned) || unsigned.Code != "grant_freshness_unavailable" {
		t.Fatalf("the helper of a removed resident on a mail: %+v, %v", signed, err)
	}
	if now := arrived(); now != had {
		t.Fatalf("%d mails reached the peer after the removal", now-had)
	}

	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Get("http://local/status")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var status struct {
		Teams []struct {
			ID    string `json:"team_id"`
			Ready bool   `json:"ready"`
		}
		Errors []string
	}
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil || response.StatusCode != http.StatusOK ||
		len(status.Teams) != 1 || status.Teams[0].ID != w.teamID || status.Teams[0].Ready ||
		!slices.Contains(status.Errors, "grant_status_unavailable") {
		t.Fatalf("the removed resident's helper claims to be ready: %+v (%v)", status, err)
	}
}
