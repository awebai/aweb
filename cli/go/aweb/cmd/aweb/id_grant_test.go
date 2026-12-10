package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The receipt's decisions are aw's (d89f2c5e0e release_receipt_test.go),
// over aweb's own revoke reply.

const testGrantID = "6f1c2b9e-1d2a-4c3b-9e8f-0a1b2c3d4e5f"

func TestGrantRevocationPrecondition(t *testing.T) {
	for _, tc := range []struct {
		name    string
		subject releaseSubject
		expect  string
		refused bool
	}{
		{"no expectation", releaseSubject{Alias: "resident"}, "", false},
		{"expected alias", releaseSubject{Alias: "resident"}, "resident", false},
		{"expected alias case", releaseSubject{Alias: "resident"}, " Resident ", false},
		{"another alias", releaseSubject{Alias: "resident"}, "other", true},
		{"alias not provable", releaseSubject{DID: "did:key:z6MkResident"}, "resident", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := grantRevocationPrecondition(tc.subject, tc.expect)
			if (err != nil) != tc.refused {
				t.Fatalf("err=%v, want refused=%t", err, tc.refused)
			}
			var typed *refusal
			if err != nil && (!errors.As(err, &typed) || typed.code != codeSubjectMismatch || typed.exit != 2) {
				t.Fatalf("refusal %#v, want %s with exit 2", err, codeSubjectMismatch)
			}
		})
	}
}

func TestGrantRevocationAttemptClassification(t *testing.T) {
	reply := func(id, status, at string) *grantRevocation {
		return &grantRevocation{GrantID: id, Status: status, RevokedAt: at}
	}
	const at = "2026-11-26T22:00:00+00:00"
	httpErr := func(status int, body string) error { return &awid.APIError{StatusCode: status, Body: body} }
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	for _, tc := range []struct {
		name      string
		reply     *grantRevocation
		err       error
		kind      revocationAttemptKind
		revokedAt string
	}{
		{"exact reply", reply(testGrantID, "revoked", at), nil, revocationConfirmed, at},
		{"reply in another case", reply("6F1C2B9E-1D2A-4C3B-9E8F-0A1B2C3D4E5F", "revoked", at), nil, revocationConfirmed, at},
		{"reply for another grant", reply("00000000-0000-4000-8000-000000000001", "revoked", at), nil, revocationAmbiguous, ""},
		{"reply without status", reply(testGrantID, "", at), nil, revocationAmbiguous, ""},
		{"reply without revocation time", reply(testGrantID, "revoked", ""), nil, revocationAmbiguous, ""},
		{"empty reply", nil, nil, revocationAmbiguous, ""},
		{"definitive not found", nil, httpErr(http.StatusNotFound, `{"detail":"grant not found"}`), revocationRefused, ""},
		{"definitive forbidden", nil, httpErr(http.StatusForbidden, `{"detail":"forbidden"}`), revocationRefused, ""},
		{"server failure", nil, httpErr(http.StatusInternalServerError, `{"detail":"boom"}`), revocationAmbiguous, ""},
		{"never connected", nil, fmt.Errorf("post: %w", dial), revocationNotSent, ""},
		{"connection lost", nil, fmt.Errorf("post: %w", io.ErrUnexpectedEOF), revocationAmbiguous, ""},
		{"timed out", nil, &awid.OutcomeUnknownError{}, revocationAmbiguous, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kind, revokedAt := classifyGrantRevocation(testGrantID, tc.reply, tc.err)
			if kind != tc.kind || revokedAt != tc.revokedAt {
				t.Fatalf("kind=%v revoked_at=%q, want %v %q", kind, revokedAt, tc.kind, tc.revokedAt)
			}
		})
	}
}

func TestGrantRevocationReadBack(t *testing.T) {
	const at = "2026-11-26T22:00:00+00:00"
	const team = "backend:example.com"
	grant := func(id, teamID, revokedAt string) aweb.IdentityGrantView {
		return aweb.IdentityGrantView{GrantID: id, TeamID: teamID, RevokedAt: revokedAt}
	}
	other := "00000000-0000-4000-8000-000000000001"
	for _, tc := range []struct {
		name      string
		grants    []aweb.IdentityGrantView
		err       error
		revokedAt string
		confirmed bool
	}{
		{"recorded revocation", []aweb.IdentityGrantView{grant(other, team, ""), grant(testGrantID, team, at)}, nil, at, true},
		{"still active", []aweb.IdentityGrantView{grant(testGrantID, team, "")}, nil, "", false},
		{"not listed", []aweb.IdentityGrantView{grant(other, team, at)}, nil, "", false},
		{"listed under another team", []aweb.IdentityGrantView{grant(testGrantID, "ops:example.com", at)}, nil, "", false},
		{"read failed", nil, errors.New("unavailable"), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			revokedAt, confirmed := confirmRevocationByReadBack(testGrantID, team, tc.grants, tc.err)
			if confirmed != tc.confirmed || revokedAt != tc.revokedAt {
				t.Fatalf("confirmed=%t revoked_at=%q, want %t %q", confirmed, revokedAt, tc.confirmed, tc.revokedAt)
			}
		})
	}
}

// The revoke's codes, effect and outcomes are the standing contract's
// published vocabulary.
func TestGrantReleaseVocabularyIsPublished(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..", "docs", "vectors", "standing-integration-codes-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Codes   []string `json:"cli_error_codes"`
		Release struct {
			Effects  []string `json:"effects"`
			Outcomes []string `json:"outcomes"`
		} `json:"release"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{codeSubjectMismatch, codeOutcomeUnknown, codeGrantNotFound} {
		if !slices.Contains(vector.Codes, code) {
			t.Fatalf("code %s is not published", code)
		}
	}
	if !slices.Contains(vector.Release.Effects, releaseRevokeGrant) {
		t.Fatalf("effect %s is not published: %v", releaseRevokeGrant, vector.Release.Effects)
	}
	for _, outcome := range []string{releaseConfirmed, releaseUnknown, releaseRefused} {
		if !slices.Contains(vector.Release.Outcomes, outcome) {
			t.Fatalf("outcome %s is not published: %v", outcome, vector.Release.Outcomes)
		}
	}
}

// mintGrant mints a grant for the member client signs as, through the real
// server's mint route, and returns its id.
func mintGrant(t *testing.T, ctx context.Context, client *awid.Client) string {
	t.Helper()
	var minted aweb.IdentityGrantView
	err := client.Post(ctx, "/v1/identity-grants", map[string]any{
		"grant_did_key": didOf(newKey(t)), "scopes": []string{"coord.read"}, "ttl_seconds": 300, "label": "test",
	}, &minted)
	if err != nil || minted.GrantID == "" {
		t.Fatalf("mint a grant: %v (%+v)", err, minted)
	}
	return minted.GrantID
}

// grantWorld is one resident on the real stack, bound to the real service,
// with the built aweb.
type grantWorld struct {
	ctx      context.Context
	w        *teamWorld
	bin      string
	resident standinghome.Home
	key      ed25519.PrivateKey
	client   *awid.Client
}

func newGrantWorld(t *testing.T, env ...string) *grantWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx, env...)
	home, key, client := member(t, ctx, w, "resident")
	return &grantWorld{ctx: ctx, w: w, bin: bin, resident: home, key: key, client: client}
}

func (g *grantWorld) run(t *testing.T, home standinghome.Home, args ...string) awebRun {
	t.Helper()
	argv := append([]string{"--identity-home", home.Root, "--team", g.w.teamID, "id", "grant"}, args...)
	return runAweb(t, g.ctx, g.bin, canonicalDir(t), "http://127.0.0.1:9", nil, append(argv, "--json")...)
}

// shown is the grant as the resident's own show reads it.
func (g *grantWorld) shown(t *testing.T, grantID string) aweb.IdentityGrantView {
	t.Helper()
	run := g.run(t, g.resident, "show", grantID)
	var grant aweb.IdentityGrantView
	if run.exit != 0 || json.Unmarshal(run.stdout, &grant) != nil {
		t.Fatalf("show %s exit %d\nstdout: %s\nstderr: %s", grantID, run.exit, run.stdout, run.stderr)
	}
	return grant
}

type grantRevokeAnswer struct {
	Status    string        `json:"status"`
	GrantID   string        `json:"grant_id"`
	RevokedAt string        `json:"revoked_at"`
	Release   *grantRelease `json:"release"`
	Error     *cliErrorBody `json:"error"`
}

func decodeGrantRevoke(t *testing.T, run awebRun) grantRevokeAnswer {
	t.Helper()
	var answer grantRevokeAnswer
	if err := json.Unmarshal(run.stdout, &answer); err != nil {
		t.Fatalf("revoke answer is not one JSON document: %v\nstdout: %s\nstderr: %s", err, run.stdout, run.stderr)
	}
	if answer.Release == nil {
		t.Fatalf("revoke answer has no release:\n%s", run.stdout)
	}
	return answer
}

// The resident lists and shows its own grants in the selected team, from the
// real service; a grant it does not hold is grant_not_found.
func TestIDGrantListAndShowReadTheResidentsGrants(t *testing.T) {
	g := newGrantWorld(t)
	first, second := mintGrant(t, g.ctx, g.client), mintGrant(t, g.ctx, g.client)

	run := g.run(t, g.resident, "list")
	var listed aweb.IdentityGrantListResponse
	if run.exit != 0 || json.Unmarshal(run.stdout, &listed) != nil {
		t.Fatalf("list exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
	ids := []string{}
	for _, grant := range listed.Grants {
		ids = append(ids, grant.GrantID)
	}
	if len(ids) != 2 || !slices.Contains(ids, first) || !slices.Contains(ids, second) {
		t.Fatalf("listed %v, want %s and %s", ids, first, second)
	}

	grant := g.shown(t, first)
	if grant.GrantID != first || grant.TeamID != g.w.teamID || grant.SubjectAlias != "resident" ||
		grant.Status != "active" || !slices.Equal(grant.Scopes, []string{"coord.read"}) || grant.GrantDIDKey == "" || grant.IssuedAt == "" || grant.ExpiresAt == "" {
		t.Fatalf("shown %+v", grant)
	}

	const missing = "00000000-0000-4000-8000-000000000002"
	run = g.run(t, g.resident, "show", missing)
	var refused cliErrorEnvelope
	if run.exit != 1 || json.Unmarshal(run.stdout, &refused) != nil || refused.Error.Code != codeGrantNotFound ||
		!strings.Contains(refused.Error.Message, "aweb --team "+g.w.teamID+" id grant list") {
		t.Fatalf("show of a grant not held: exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
}

// A confirmed revoke reports its one effect on the selected team, resident
// and grant; a repeat confirms the original revocation.
func TestIDGrantRevokeConfirmsAndRepeats(t *testing.T) {
	g := newGrantWorld(t)
	grantID := mintGrant(t, g.ctx, g.client)

	run := g.run(t, g.resident, "revoke", grantID, "--expect-subject", "resident")
	if run.exit != 0 {
		t.Fatalf("revoke exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
	first := decodeGrantRevoke(t, run)
	want := grantRelease{
		Effect: releaseRevokeGrant, TeamID: g.w.teamID,
		Subject: releaseSubject{Alias: "resident", DID: didOf(g.key)},
		Target:  grantTarget{GrantID: grantID}, Outcome: releaseConfirmed,
	}
	if first.Status != "revoked" || first.GrantID != grantID || *first.Release != want {
		t.Fatalf("revoke %+v release %+v, want %+v", first, *first.Release, want)
	}
	if _, err := time.Parse(time.RFC3339, first.RevokedAt); err != nil {
		t.Fatalf("revoked_at %q: %v", first.RevokedAt, err)
	}
	if shown := g.shown(t, grantID); shown.Status != "revoked" {
		t.Fatalf("grant status %q after the revoke", shown.Status)
	}

	again := decodeGrantRevoke(t, g.run(t, g.resident, "revoke", grantID))
	if again.RevokedAt != first.RevokedAt || again.Release.Outcome != releaseConfirmed {
		t.Fatalf("repeat %+v, want the original revocation confirmed", again)
	}
}

// A resident with a stable ID names it in the release subject.
func TestIDGrantRevokeNamesARegisteredResidentsStableID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	home, key, _ := registeredMember(t, ctx, w, "resident", "agent")
	cert, err := standinghome.LoadSignedService(home, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	client, err := awid.NewWithCertificate(w.stack.ServerURL, key, cert.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	g := &grantWorld{ctx: ctx, w: w, bin: bin, resident: home, key: key, client: client}
	grantID := mintGrant(t, ctx, client)

	answer := decodeGrantRevoke(t, g.run(t, home, "revoke", grantID))
	stableID := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
	if answer.Release.Outcome != releaseConfirmed || answer.Release.Subject != (releaseSubject{Alias: "resident", DID: didOf(key), StableID: stableID}) {
		t.Fatalf("release %+v, want the resident with stable ID %s", *answer.Release, stableID)
	}
}

// --expect-subject naming another identity refuses before anything is sent:
// exit 2, the refusal carried in the release, the grant untouched.
func TestIDGrantRevokeRefusesAnotherSubjectBeforeSending(t *testing.T) {
	g := newGrantWorld(t)
	grantID := mintGrant(t, g.ctx, g.client)

	run := g.run(t, g.resident, "revoke", grantID, "--expect-subject", "someone-else")
	answer := decodeGrantRevoke(t, run)
	if run.exit != 2 || answer.Error == nil || answer.Error.Code != codeSubjectMismatch ||
		answer.Release.Outcome != releaseRefused || answer.Release.Code != codeSubjectMismatch ||
		answer.Release.Target.GrantID != grantID || answer.Release.TeamID != g.w.teamID || answer.Release.Subject.Alias != "resident" {
		t.Fatalf("exit %d answer %+v release %+v", run.exit, answer.Error, *answer.Release)
	}
	if shown := g.shown(t, grantID); shown.Status != "active" {
		t.Fatalf("grant status %q after a refused revoke", shown.Status)
	}
}

// A grant the resident does not hold in the team is a definitive refusal.
func TestIDGrantRevokeRefusesAGrantNotInTheTeam(t *testing.T) {
	g := newGrantWorld(t)
	const missing = "00000000-0000-4000-8000-000000000002"

	run := g.run(t, g.resident, "revoke", missing)
	answer := decodeGrantRevoke(t, run)
	if run.exit != 1 || answer.Error == nil || answer.Error.Code != codeGrantNotFound ||
		answer.Release.Outcome != releaseRefused || answer.Release.Code != codeGrantNotFound || answer.Release.Target.GrantID != missing {
		t.Fatalf("exit %d error %+v release %+v", run.exit, answer.Error, *answer.Release)
	}
}

// revocationDroppingProxy forwards every request to the real server except
// revokes, whose connection it closes after reading the request: the request
// was sent and never reached the server.
func revocationDroppingProxy(t *testing.T, serverURL string) *httptest.Server {
	t.Helper()
	target, err := url.Parse(serverURL)
	if err != nil {
		t.Fatal(err)
	}
	forward := httputil.NewSingleHostReverseProxy(target)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/revoke") {
			forward.ServeHTTP(w, r)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		conn.Close()
	}))
	t.Cleanup(proxy.Close)
	return proxy
}

// A revoke whose request was lost after sending is unknown: exit 1, the
// exact retry as the next step, and the grant untouched.
func TestIDGrantRevokeLeavesALostRequestUnknown(t *testing.T) {
	g := newGrantWorld(t)
	grantID := mintGrant(t, g.ctx, g.client)
	cert, err := standinghome.LoadSignedService(g.resident, g.w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	proxy := revocationDroppingProxy(t, g.w.stack.ServerURL)
	proxied := boundMember(t, g.w, "resident", g.key, cert.Certificate, proxy.URL)

	run := g.run(t, proxied, "revoke", grantID, "--expect-subject", "resident")
	answer := decodeGrantRevoke(t, run)
	wantRetry := grantRevokeRetry(proxied.Root, grantID, g.w.teamID, "resident")
	if run.exit != 1 || answer.Error == nil || answer.Error.Code != codeOutcomeUnknown ||
		answer.Release.Outcome != releaseUnknown || answer.Release.Code != codeOutcomeUnknown || answer.Release.NextStep != wantRetry {
		t.Fatalf("exit %d error %+v release %+v, want unknown with retry %q", run.exit, answer.Error, *answer.Release, wantRetry)
	}
	if shown := g.shown(t, grantID); shown.Status != "active" {
		t.Fatalf("grant status %q, want the grant untouched", shown.Status)
	}
}

// The real server commits the revoke and the fixture drops its reply: only
// the read-back of that grant's recorded revocation confirms it.
func TestIDGrantRevokeConfirmsALostReplyByReadBack(t *testing.T) {
	g := newGrantWorld(t, "AW_COMMAND_GRANT_REVOKE_RESPONSE_LOSS=true")
	grantID := mintGrant(t, g.ctx, g.client)

	run := g.run(t, g.resident, "revoke", grantID)
	if run.exit != 0 {
		t.Fatalf("lost reply with a recorded revocation: exit %d\nstdout: %s\nstderr: %s", run.exit, run.stdout, run.stderr)
	}
	answer := decodeGrantRevoke(t, run)
	if answer.Status != "revoked" || answer.RevokedAt == "" || answer.Release.Outcome != releaseConfirmed || answer.Release.Code != "" {
		t.Fatalf("answer %+v release %+v", answer, *answer.Release)
	}
	if shown := g.shown(t, grantID); shown.Status != "revoked" {
		t.Fatalf("grant status %q", shown.Status)
	}
}
