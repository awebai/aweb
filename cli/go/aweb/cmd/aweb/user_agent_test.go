//go:build unix

package main

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// sentAsAweb names this process as a command of aweb does at its start (run).
func sentAsAweb(t *testing.T) {
	t.Helper()
	previous := awid.DefaultUserAgent()
	awid.SetDefaultUserAgent(userAgent("aweb"))
	t.Cleanup(func() { awid.SetDefaultUserAgent(previous) })
}

// Every request says which client and version sent it, so a service can tell
// which versions are in use: a command as aweb, and the wake service as
// itself. (The channel: TestChannelStdioRequestsCarryTheirMemberStanding. The
// wake service's worker: TestBundledHoldsInvalidSenderUntilVerified.)
func TestRequestsNameTheClientAndItsVersion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := newWakeWorld(t)
	service := newRecordingService(t)
	seat := w.boundSeat("seat", service.URL, service.URL)
	w.run("", "mail", "inbox", "--identity-home", seat)
	service.wantSentAs(t, userAgent("aweb"))

	// The broker opens the seat's stream as itself, with its stamped version.
	service = newRecordingService(t)
	seat = w.boundSeat("woken", service.URL, service.URL)
	bin, framework := releaseLayout(t, ctx, writeTerminalOATS(t, w.instance, filepath.Join(w.instance, "typed")))
	if r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", seat, "--delivery", "session"); r.exit != 0 {
		t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
	}
	broker := startWakeRun(t, ctx, bin, w.instance, []string{"HOME=" + w.home, "PATH=" + os.Getenv("PATH")}, "--framework-node", framework.Node)
	until(t, "the broker asks the seat's service", func() bool { return len(service.seen()) > 0 })
	broker.stop(t)
	stamped := version
	version = "0.1.0"
	t.Cleanup(func() { version = stamped })
	service.wantSentAs(t, userAgent("aweb-wake"))
}

// The requests of an invitation and an enrolment are built here and not by a
// client of awid's, and name aweb too. (A person's link:
// TestPersonProposesTheirIDToADashboardAccount. A person's replacement and a
// key holder: beside their code.)
func TestAnInvitationsAndAnEnrolmentsRequestsNameTheClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	sentAsAweb(t)
	key := newKey(t)

	issuer := newRecordingService(t)
	if _, err := submitIssuanceRequest(ctx, nil, idInvitation{Issuer: issuer.URL, InvitationID: "one"}, []byte("request"), nil, ""); err != nil {
		t.Fatal(err)
	}
	issuer.wantSentAs(t, userAgent("aweb"))

	verifier := newRecordingService(t)
	bob := &requester{didKey: didOf(key), signer: func(string) awid.IDCertificateSigner { return awid.KeySigner(key) }}
	if _, err := (&interfaceVerifier{}).call(ctx, bob, verifier.URL+"/v1/challenges", map[string]any{}, "a challenge"); err != nil {
		t.Fatal(err)
	}
	verifier.wantSentAs(t, userAgent("aweb"))

	w := newPersonWorld(t, ctx)
	person, _ := w.linkingAt(&linkTerminal{confirm: true})
	request, err := openPersonRequest(ctx, person, "invite")
	if err != nil {
		t.Fatal(err)
	}
	defer request.close()
	holder := newRecordingService(t)
	target, err := url.Parse(holder.URL + "/invitations")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := request.do(ctx, http.MethodGet, target, nil); err != nil {
		t.Fatal(err)
	}
	holder.wantSentAs(t, userAgent("aweb"))
}
