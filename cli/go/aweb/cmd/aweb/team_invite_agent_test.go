package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A member person mints the hosted invitation for their machine's seat: the
// seat's kept request and the machine's response prepare the subject, the
// mint is signed once through the person's selected custody with their
// membership of the team, at the service the team's server record names,
// and the token is written to the output file at 0600 and never printed.
func TestPersonMintsTheirSeatsAgentInvitation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	resolver := w.stack.TXTResolver()
	selection, _ := selectedFounder(t, w)
	adminID := awid.BuildTeamID(w.domain, "admin")

	// The person's machine, and a local seat it issues.
	machine, machineID := selectedPersonsMachine(t, ctx, resolver, w.pin, selection.ID, selection.Domain)
	seat, seatKey := localSeat(t, ctx)
	invitation, err := executeIDChildInvite(ctx, issuerSelection{Home: machine}, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: resolver})
	if err != nil {
		t.Fatalf("the machine invites its seat: %v", err)
	}
	requested, request, err := executeIDParentRequest(seat, idParentRequestInput{InvitationID: invitation.InvitationID, Parent: machineID, Domain: selection.Domain})
	if err != nil {
		t.Fatalf("the seat requests: %v", err)
	}
	if _, err := executeIDChildReceive(ctx, issuerSelection{Home: machine}, request, resolver); err != nil {
		t.Fatalf("the machine receives: %v", err)
	}
	response, err := executeIDChildApprove(ctx, issuerSelection{Home: machine}, requested.RequestID, resolver)
	if err != nil {
		t.Fatalf("the machine approves its seat: %v", err)
	}
	if _, err := executeIDParentImport(ctx, seat, response, idParentImportInput{Domain: selection.Domain, Registry: w.pin, Resolver: resolver}); err != nil {
		t.Fatalf("the seat imports: %v", err)
	}
	kept := canonicalDir(t)
	requestFile, responseFile := filepath.Join(kept, "seat-request.json"), filepath.Join(kept, "seat-response.json")
	for path, raw := range map[string][]byte{requestFile: request, responseFile: response} {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The person's admin membership is the one that signs.
	dir, err := awconfig.HumanRecordDir(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(dir, adminID)
	if err != nil {
		t.Fatal(err)
	}
	wantCert, err := awid.EncodeTeamCertificateHeader(cert)
	if err != nil {
		t.Fatal(err)
	}

	var base string
	mints := 0
	var token string
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method+" "+r.URL.Path != "POST /api/v1/spawn/agent-invitations" {
			t.Errorf("unexpected service operation %s %s", r.Method, r.URL.Path)
			rw.WriteHeader(500)
			return
		}
		mints++
		if r.Header.Get(awid.HeaderTeamCertificate) != wantCert || r.Header.Get(awid.HeaderIDChain) == "" || r.Header.Get(awid.HeaderSignedPayload) == "" {
			t.Error("the mint was not signed with the person's membership and chain")
		}
		var asked map[string]any
		json.Unmarshal(body, &asked)
		if asked["subject_id"] != seatKey || asked["subject_did_key"] != seatKey || asked["subject_id_chain"] == nil {
			t.Errorf("the mint asked %v", asked)
		}
		rw.Header().Set("Content-Type", "application/json")
		json.NewEncoder(rw).Encode(map[string]any{
			"invite_id": "7d3c8a50-0000-4000-8000-000000000005", "team_id": adminID, "server_url": base,
			"subject_id": seatKey, "subject_did_key": seatKey, "creator_id": machineID, "subject_issuer_domain": selection.Domain,
			"subject_kind": "agent", "identity_scope": "local", "issuer_kind": "agent", "issuer_did_key": "did:key:z6MkIssuer",
			"issuer_certificate_id": "issuer-certificate", "issuer_did_aw": nil, "alias_hint": nil, "for_human": nil,
			"expires_at": "2026-12-10T00:00:00Z", "token": token, "token_prefix": "seatMint",
		})
	}))
	peer.Start()
	defer peer.Close()
	base = "http://localhost:" + strconv.Itoa(peer.Listener.Addr().(*net.TCPAddr).Port) + "/api"
	envelope, _ := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_seatMintBearerSecret", "a": base})
	token = "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(envelope)

	if _, err := setTeamServer(ctx, "admin", w.domain, base, resolver, founderTeamAuthority(w.home, resolver)); err != nil {
		t.Fatalf("publish the admin team's service: %v", err)
	}
	previous := teamServiceResolver
	teamServiceResolver = resolver
	t.Cleanup(func() { teamServiceResolver = previous })
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")

	var stdout, stderr bytes.Buffer
	inviteTo := func(out string) error {
		stdout.Reset()
		stderr.Reset()
		root := newRootCommand(&stdout, &stderr)
		root.SetArgs([]string{"team", "invite-agent", "--service", base, "--team", adminID,
			"--request", requestFile, "--response", responseFile, "--out", out,
			"--human", selection.ID, "--human-domain", selection.Domain, "--json"})
		return root.Execute()
	}

	// The token can be given only once, so a file it cannot be written to
	// refuses before anything is minted.
	if err := inviteTo(filepath.Join(kept, "missing", "invitation")); err == nil || mints != 0 {
		t.Fatalf("an --out in a missing directory: %v, after %d mints; want a refusal before any mint", err, mints)
	}

	out := filepath.Join(kept, "invitation")
	if err := inviteTo(out); err != nil {
		t.Fatalf("the person's seat invitation: %v\n%s%s", err, stdout.String(), stderr.String())
	}
	if mints != 1 {
		t.Fatalf("the service was asked to mint %d times", mints)
	}
	var got map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
		t.Fatalf("the answer: %v: %s", err, stdout.String())
	}
	if got["status"] != "invited" || got["team_id"] != adminID || got["subject_id"] != seatKey || got["invitation_file"] != out || got["invite_id"] != "7d3c8a50-0000-4000-8000-000000000005" {
		t.Fatalf("the seat invitation answered %v", got)
	}
	if strings.Contains(stdout.String()+stderr.String(), "seatMintBearerSecret") || strings.Contains(stdout.String()+stderr.String(), token) {
		t.Fatal("the token was printed")
	}
	written, err := os.ReadFile(out)
	if err != nil || strings.TrimSpace(string(written)) != token {
		t.Fatalf("the invitation file holds %q, %v", written, err)
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the invitation file's mode: %v, %v", info.Mode(), err)
	}
	// The seat's accept reads exactly this file.
	if read, err := readHostedSeatInvitation(out); err != nil || read.Encoded() != token {
		t.Fatalf("the seat's accept reads the invitation file as %v", err)
	}
}
