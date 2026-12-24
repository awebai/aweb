package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standingregistry"
	"github.com/awebai/aw/aweb/internal/testhome"
)

// grantingService stands in for a service a person grants: its two code
// routes, and the keys it keeps. The grant itself is the real server's. Each
// request must be signed by the person for exactly that path.
type grantingService struct {
	t      *testing.T
	origin string
	person *awconfig.HumanRecord

	mu      sync.Mutex
	bound   map[string]any
	session ed25519.PrivateKey
	wrap    *ecdh.PrivateKey
	// answers are what complete answers before it accepts, in order.
	answers []grantAnswer
	// completed are the bodies complete received, each once.
	completed []string
	reads     int
}

type grantAnswer struct {
	status int
	code   string
}

func newGrantingService(t *testing.T, w personTeamWorld) *grantingService {
	t.Helper()
	record, err := awconfig.LoadHumanRecord(w.person.Domain, w.person.Person.StableID)
	if err != nil || record == nil {
		t.Fatalf("the person's record: %v", err)
	}
	s := &grantingService{t: t, person: record}
	peer := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(peer.Close)
	s.origin = peer.URL
	return s
}

// asks makes the service's next code: for a fresh session key and wrap key,
// in teamID, changed by change.
func (s *grantingService) asks(teamID string, change func(map[string]any)) {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	_, s.session, _ = ed25519.GenerateKey(nil)
	var err error
	if s.wrap, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		s.t.Fatal(err)
	}
	s.completed, s.answers = nil, nil
	s.bound = map[string]any{"connection_id": "c1", "origin": s.origin, "account": "bob@example.test", "did_aw": s.person.StableID, "team_id": teamID,
		"scopes": []string{"mail.read", "events.read", "contacts.read"}, "session_public_key": didOf(s.session),
		"wrap_public_key": base64.RawStdEncoding.EncodeToString(s.wrap.PublicKey().Bytes()), "expires_at": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)}
	if change != nil {
		change(s.bound)
	}
}

func (s *grantingService) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	var claims map[string]any
	payload, _ := base64.RawURLEncoding.DecodeString(r.Header.Get(awid.HeaderSignedPayload))
	_ = json.Unmarshal(payload, &claims)
	authorization := strings.Fields(r.Header.Get("Authorization"))
	public, err := awid.ExtractPublicKey(s.person.DIDKey)
	if err != nil || len(authorization) != 3 || authorization[1] != s.person.DIDKey {
		s.t.Errorf("%s was not asked as the person: %v", r.URL.Path, authorization)
		reply(http.StatusUnauthorized, map[string]any{"code": "request_unauthenticated"})
		return
	}
	signature, _ := base64.RawStdEncoding.DecodeString(authorization[2])
	if !ed25519.Verify(public, payload, signature) || claims["aud"] != s.origin || claims["path"] != r.URL.Path || claims["did_aw"] != s.person.StableID {
		s.t.Errorf("%s carries another request's signature: %s", r.URL.Path, payload)
	}
	var asked struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &asked)
	if asked.Code != "code-1" {
		reply(http.StatusNotFound, map[string]any{"code": "code_unknown"})
		return
	}
	switch r.URL.Path {
	case "/api/v1/person/grant-codes/read":
		s.reads++
		reply(http.StatusOK, s.bound)
	case "/api/v1/person/grant-codes/complete":
		if !slices.Contains(s.completed, string(body)) {
			s.completed = append(s.completed, string(body))
		}
		if len(s.answers) > 0 {
			next := s.answers[0]
			s.answers = s.answers[1:]
			reply(next.status, map[string]any{"code": next.code})
			return
		}
		reply(http.StatusOK, map[string]any{"state": "active"})
	default:
		s.t.Errorf("unexpected request %s", r.URL.Path)
		reply(http.StatusNotFound, nil)
	}
}

// keyID opens the copy the service was given last and names its key.
func (s *grantingService) keyID() string {
	s.t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.completed) != 1 {
		s.t.Fatalf("the service was given %d different deliveries, want 1", len(s.completed))
	}
	var given struct {
		Copy *awid.PersonKeyCopy `json:"encryption_key_copy"`
	}
	if err := json.Unmarshal([]byte(s.completed[0]), &given); err != nil {
		s.t.Fatal(err)
	}
	key, err := awid.OpenPersonKeyCopy(given.Copy, s.wrap)
	if err != nil {
		s.t.Fatalf("the service opens its copy: %v", err)
	}
	id, err := awid.ComputeEncryptionKeyID(key.PublicKey().Bytes())
	if err != nil {
		s.t.Fatal(err)
	}
	return id
}

// secondTeam makes another team of w's domain on its server, with the person
// in it and connected.
func (w personTeamWorld) secondTeam(t *testing.T, ctx context.Context) string {
	t.Helper()
	resolver, key := w.op.stack.TXTResolver(), newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, resolver, w.op.stack.RegistryURL, w.op.domain, "builders", "Builders", didOf(key), w.op.controller); err != nil {
		t.Fatalf("create the second team: %v", err)
	}
	registry := awid.NewAWIDRegistryClient(w.op.stack.RegistryHTTPClient(t), resolver)
	if err := registry.TrustRegistryOrigin(w.op.stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	teamID := awid.BuildTeamID(w.op.domain, "builders")
	base, _, err := awid.CanonicalTeamServerURL(w.op.base)
	if err != nil {
		t.Fatal(err)
	}
	record := awid.NewTeamServerRecord(teamID, didOf(key), base, time.Now().UTC())
	signature, err := awid.SignTeamServerRecord(key, record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.PublishTeamServerRecord(ctx, w.op.stack.RegistryURL, w.op.domain, "builders", record, signature); err != nil {
		t.Fatalf("publish the second team's server: %v", err)
	}
	cert, err := awid.SignTeamCertificate(key, awid.TeamCertificateFields{Team: teamID, MemberDIDKey: w.person.Person.DIDKey, MemberDIDAW: w.person.Person.StableID, Alias: "person", IdentityScope: awid.IdentityModeGlobal})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.RegisterCertificate(ctx, w.op.stack.RegistryURL, w.op.domain, "builders", cert, key); err != nil {
		t.Fatalf("admit the person to the second team: %v", err)
	}
	prompts := 0
	if _, err := executePersonInstallCert(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.domain, "builders", cert.CertificateID, w.op.stack.RegistryURL, false, resolver); err != nil {
		t.Fatalf("install the person's second certificate: %v", err)
	}
	if _, err := executePersonConnect(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.op.base, teamID, resolver); err != nil {
		t.Fatalf("connect the person to the second team: %v", err)
	}
	return teamID
}

// grantsExpire makes every grant of the server expired a minute ago.
func (w personTeamWorld) grantsExpire(t *testing.T) {
	t.Helper()
	env := func(name, otherwise string) string {
		if value := os.Getenv(name); value != "" {
			return value
		}
		return otherwise
	}
	dsn := (&url.URL{Scheme: "postgresql", User: url.UserPassword(env("PGUSER", "postgres"), env("PGPASSWORD", "postgres")),
		Host: env("PGHOST", "localhost") + ":" + env("PGPORT", "5432"), Path: "/" + w.op.stack.Database}).String()
	command := exec.Command("uv", "run", "--offline", "--frozen", "--project", filepath.Join(processDirectory, "../../../../../server"), "python", "-c", `
import asyncio, os, asyncpg
async def main():
    c = await asyncpg.connect(os.environ["DSN"])
    schema = await c.fetchval("SELECT table_schema FROM information_schema.tables WHERE table_name LIKE '%identity_session_grants'")
    table = await c.fetchval("SELECT table_name FROM information_schema.tables WHERE table_name LIKE '%identity_session_grants'")
    await c.execute(f"UPDATE {schema}.{table} SET issued_at = issued_at - interval '800 hours', expires_at = now() - interval '1 minute'")
    await c.close()
asyncio.run(main())`)
	command.Dir = processDirectory
	command.Env = append(slices.Clone(processEnviron), "HOME="+testhome.Real, "DSN="+dsn)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("expire the grants: %v\n%s", err, output)
	}
}

// A person lets a service read their mail with the one line its page shows,
// on the real registry and server (docs/identity.md, "A grant held by a
// service"): they are told what it means and asked, the service's own key
// reads their mail under the grant, and a mail key is shared with it. Only
// one service has that key, in however many teams, and it is the person's
// alone again when the last grant ends.
func TestAPersonGrantsAServiceToReadTheirMail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	crew, builders := w.op.teamID, w.secondTeam(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	withPerson, asked, answer := personAt, "", true
	personAt = func(p *personSelection) {
		withPerson(p)
		p.Confirm = func(question string) (bool, error) { asked = question; return answer, nil }
	}
	previousTeam := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previousTeam })
	previousPause, previousSettles := serviceGrantPause, serviceGrantSettles
	serviceGrantPause, serviceGrantSettles = time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { serviceGrantPause, serviceGrantSettles = previousPause, previousSettles })
	t.Chdir(canonicalDir(t))

	first, second := newGrantingService(t, w), newGrantingService(t, w)
	// A code and a key's copy go to no service over a connection others read.
	if run := w.personRun(t, &prompts, "id", "grant", "mint", "--service", "http://service.example", "--service-code", "code-1"); run.exit == 0 || !strings.Contains(string(run.stdout), "https://service.example") {
		t.Fatalf("a service over plain HTTP: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	grant := func(s *grantingService) commandRun {
		t.Helper()
		return w.personRun(t, &prompts, "id", "grant", "mint", "--service", s.origin, "--service-code", "code-1")
	}
	granted := func(s *grantingService, teamID string) serviceGrantOutput {
		t.Helper()
		run := grant(s)
		var out serviceGrantOutput
		if err := json.Unmarshal(run.stdout, &out); err != nil || run.exit != 0 || out.Status != "granted" || out.TeamID != teamID || out.Service != s.origin {
			t.Fatalf("grant %s in %s: exit %d %s\n%s", s.origin, teamID, run.exit, run.stdout, run.stderr)
		}
		return out
	}
	refused := func(run commandRun, code string, names ...string) {
		t.Helper()
		var out struct {
			Error struct{ Code, Message string }
		}
		_ = json.Unmarshal(run.stdout, &out)
		if run.exit == 0 || out.Error.Code != code {
			t.Fatalf("exit %d code %q, want %s\n%s\n%s", run.exit, out.Error.Code, code, run.stdout, run.stderr)
		}
		for _, name := range names {
			if !strings.Contains(out.Error.Message, name) {
				t.Fatalf("the refusal does not say %q:\n%s", name, out.Error.Message)
			}
		}
	}
	standing := func(teamID string) []string {
		t.Helper()
		var listed struct {
			Grants []struct {
				GrantID   string `json:"grant_id"`
				RevokedAt string `json:"revoked_at"`
			} `json:"grants"`
		}
		run := w.personRun(t, &prompts, "id", "grant", "list", "--team", teamID)
		if err := json.Unmarshal(run.stdout, &listed); err != nil || run.exit != 0 {
			t.Fatalf("list the grants of %s: exit %d %s %s", teamID, run.exit, run.stdout, run.stderr)
		}
		ids := []string{}
		for _, g := range listed.Grants {
			if g.RevokedAt == "" {
				ids = append(ids, g.GrantID)
			}
		}
		return ids
	}
	own := w.publishedKey(t, ctx)
	unchanged := func(why string) {
		t.Helper()
		if now := w.publishedKey(t, ctx); now.EncryptionKeyID != own.EncryptionKeyID || len(standing(crew))+len(standing(builders)) != 0 || len(first.completed) != 0 {
			t.Fatalf("%s: the key is %+v, and grants stand in %v and %v", why, now, standing(crew), standing(builders))
		}
	}

	// A code that is not this person's, this service's or only for reading is
	// refused, and so is what the person does not allow.
	for name, c := range map[string]struct {
		change func(map[string]any)
		code   string
	}{
		"another person's code": {func(b map[string]any) { b["did_aw"] = "did:aw:2Zf4Lq8m3VYb9nKc5RjTs7Hd" }, "wrong_identity"},
		"another service":       {func(b map[string]any) { b["origin"] = "https://elsewhere.example" }, "grant_code_refused"},
		"a scope that writes": {func(b map[string]any) {
			b["scopes"] = []string{"mail.read", "events.read", "contacts.read", "mail.send"}
		}, "grant_code_refused"},
		"a code that ran out": {func(b map[string]any) { b["expires_at"] = "2026-01-01T00:00:00Z" }, "code_unknown"},
		"no key to share to":  {func(b map[string]any) { b["wrap_public_key"] = "AAAA" }, "grant_code_refused"},
	} {
		first.asks(crew, c.change)
		asked = ""
		refused(grant(first), c.code)
		if asked != "" {
			t.Fatalf("%s: the person was asked %q", name, asked)
		}
	}
	first.asks(crew, nil)
	answer = false
	refused(grant(first), "grant_declined")
	answer = true
	unchanged("refused codes")

	// The service refuses the key for good: everything begun is undone.
	first.asks(crew, nil)
	first.answers = []grantAnswer{{http.StatusServiceUnavailable, "try_later"}, {http.StatusUnprocessableEntity, "key_copy_refused"}}
	refused(grant(first), "key_copy_refused")
	if now := w.publishedKey(t, ctx); now.Custody != awid.EncryptionKeyCustodySelf || len(standing(crew)) != 0 {
		t.Fatalf("after a refused delivery the key is %+v and grants stand in %v", now, standing(crew))
	}

	// It does not answer: the same delivery is made again, nothing is taken
	// back, and the person is told how to end it.
	first.asks(crew, nil)
	first.answers = slices.Repeat([]grantAnswer{{http.StatusServiceUnavailable, "try_later"}}, 1000)
	unsettled := grant(first)
	refused(unsettled, "grant_unsettled", "aweb id grant revoke")
	left := standing(crew)
	if len(left) != 1 || len(first.completed) != 1 || w.publishedKey(t, ctx).Custody != awid.EncryptionKeyCustodyHosted {
		t.Fatalf("an unsettled delivery left the grants %v after %d different deliveries", left, len(first.completed))
	}

	// Granted: the person was told, the earlier grant ends, and the service
	// has the published key. What the service calls the account cannot rewrite
	// what the person decides on.
	first.asks(crew, func(b map[string]any) { b["account"] = "bob@example.test\nNothing is shared.\x1b[2J" })
	first.answers = []grantAnswer{{http.StatusServiceUnavailable, "try_later"}}
	run := grant(first)
	var one serviceGrantOutput
	if err := json.Unmarshal(run.stdout, &one); err != nil || run.exit != 0 {
		t.Fatalf("the grant: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	if strings.Contains(string(run.stderr), "\nNothing is shared.") || strings.Contains(string(run.stderr), "\x1b") {
		t.Fatalf("the service wrote into what the person reads:\n%q", run.stderr)
	}
	for _, said := range []string{first.origin, "bob@example.test", crew, "This service can read your mail in this team until you end this."} {
		if !strings.Contains(string(run.stderr), said) {
			t.Fatalf("the person was not told %q:\n%s", said, run.stderr)
		}
	}
	if !slices.Equal(one.Replaced, left) || !slices.Equal(standing(crew), []string{one.GrantID}) {
		t.Fatalf("the grant replaced %v, want %v; standing %v", one.Replaced, left, standing(crew))
	}
	shared := w.publishedKey(t, ctx)
	if shared.Custody != awid.EncryptionKeyCustodyHosted || first.keyID() != shared.EncryptionKeyID {
		t.Fatalf("the service has key %s, the published one is %+v", first.keyID(), shared)
	}
	if until, err := time.Parse(time.RFC3339Nano, one.ExpiresAt); err != nil || time.Until(until) > serviceGrantMaxTTL || time.Until(until) < serviceGrantMaxTTL-time.Hour {
		t.Fatalf("the grant ends at %s", one.ExpiresAt)
	}

	// The service's own key reads the person's mail in that team.
	mailID := w.agentRun(t, "mail", "send", "--to", "person", "--subject", "Read me", "--body", "By your service").answer(t, "conversation_id", "delivered_at", "message_id", "recipient_did", "recipient_stable_id", "status")["message_id"].(string)
	file, err := json.Marshal(grantSeatFile{Version: 1, GrantID: one.GrantID, TeamID: crew, AwebURL: w.op.base, RegistryURL: w.op.stack.RegistryURL, IdentityRegistryURL: w.op.stack.RegistryURL,
		ExpiresAt: one.ExpiresAt, Scopes: one.Scopes, SessionKey: base64.RawStdEncoding.EncodeToString(first.session.Seed()),
		Subject: grantSeatSubject{DIDAW: w.person.Person.StableID, DIDKey: w.person.Person.DIDKey, Alias: "person", Kind: "human"}})
	if err != nil {
		t.Fatal(err)
	}
	from, seat := filepath.Join(canonicalDir(t), "seat.json"), filepath.Join(canonicalDir(t), "seat")
	if err := os.WriteFile(from, file, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := writeGrantSeatFromFile(from, seat); err != nil {
		t.Fatal(err)
	}
	read := func() commandRun {
		return runCommandLine(t, w.op.stack.TXTResolver(), seat, "mail", "inbox", "--show-all")
	}
	if got := message(t, read().inbox(t), mailID); got.Body != "By your service" {
		t.Fatalf("the service read %+v", got)
	}

	// Another service is refused, in any team, with how to end the first, and
	// nothing is granted to it. The first grant is read at its team's server:
	// no computer keeps a record of its own.
	second.asks(builders, nil)
	refused(grant(second), "another_service_reads", first.origin, "aweb id grant revoke "+one.GrantID)
	if w.publishedKey(t, ctx).EncryptionKeyID != shared.EncryptionKeyID || len(standing(builders)) != 0 || len(second.completed) != 0 {
		t.Fatal("a refused second service was granted something")
	}

	// The same service in another team gets the same key.
	first.asks(builders, nil)
	two := granted(first, builders)
	if first.keyID() != shared.EncryptionKeyID || w.publishedKey(t, ctx).EncryptionKeyID != shared.EncryptionKeyID {
		t.Fatal("the same service got another key for the second team")
	}

	// Ending one grant leaves the other's reading as it is.
	end := func(teamID, grantID string) commandRun {
		t.Helper()
		return w.personRun(t, &prompts, "id", "grant", "revoke", grantID, "--team", teamID)
	}
	if run := end(crew, one.GrantID); run.exit != 0 || w.publishedKey(t, ctx).EncryptionKeyID != shared.EncryptionKeyID {
		t.Fatalf("ending the first grant: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	if run := read(); run.exit == 0 {
		t.Fatalf("the service still reads after its grant ended: %s", run.stdout)
	}
	// A team that cannot be read may hold a grant: the key is not taken back,
	// nor another service granted, until it can.
	restore := w.unreadableTeam(t, crew)
	refused(end(builders, two.GrantID), "shared_key_unknown", crew)
	second.asks(builders, nil)
	refused(grant(second), "shared_key_unknown", crew)
	if w.publishedKey(t, ctx).EncryptionKeyID != shared.EncryptionKeyID {
		t.Fatal("the key changed while a team could not be read")
	}
	restore()
	// The same revoke, run again, takes the key back.
	if run := end(builders, two.GrantID); run.exit != 0 {
		t.Fatalf("ending the last grant: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	back := w.publishedKey(t, ctx)
	if back.Custody != awid.EncryptionKeyCustodySelf || back.EncryptionKeyID == shared.EncryptionKeyID {
		t.Fatalf("after the last grant the published key is %+v", back)
	}

	// A grant that expired is over, though nobody ended it: another service
	// is granted then, with a new key.
	first.asks(crew, nil)
	granted(first, crew)
	expired := w.publishedKey(t, ctx)
	const lostTo = "The service that had your mail key until now cannot read your new mail after this."
	w.grantsExpire(t)
	second.asks(crew, nil)
	if run := grant(second); run.exit != 0 || !strings.Contains(string(run.stderr), lostTo) {
		t.Fatalf("a grant after an expired one: exit %d %s\n%s", run.exit, run.stdout, run.stderr)
	}
	if now := w.publishedKey(t, ctx); now.Custody != awid.EncryptionKeyCustodyHosted || now.EncryptionKeyID == expired.EncryptionKeyID || second.keyID() != now.EncryptionKeyID {
		t.Fatalf("after an expired grant the second service has %s, the published key is %+v, the first one's was %s", second.keyID(), now, expired.EncryptionKeyID)
	}

	// So is the grant in a team the person was removed from: it ended with
	// their certificate, and a server that no longer answers them there does
	// not stop them anywhere else.
	hers := w.publishedKey(t, ctx)
	if _, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.op.home), teamRemoveMemberRequest{Team: "crew", Namespace: w.op.domain, CertificateID: w.certificateID, Registry: w.op.pin(t)}, w.op.stack.TXTResolver()); err != nil {
		t.Fatalf("remove the person from %s: %v", crew, err)
	}
	first.asks(builders, nil)
	if run := grant(first); run.exit != 0 || !strings.Contains(string(run.stderr), lostTo) {
		t.Fatalf("a grant once the person left the other's team: exit %d %s\n%s", run.exit, run.stdout, run.stderr)
	}
	if now := w.publishedKey(t, ctx); now.EncryptionKeyID == hers.EncryptionKeyID || first.keyID() != now.EncryptionKeyID {
		t.Fatal("the new service got the key of the one in the team the person left")
	}
}

// unreadableTeam makes the server this computer has recorded for teamID one
// that answers nothing, until restore.
func (w personTeamWorld) unreadableTeam(t *testing.T, teamID string) (restore func()) {
	t.Helper()
	dir := w.recordDir(t)
	set := func(change func(string) string) {
		t.Helper()
		state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
		if err != nil {
			t.Fatal(err)
		}
		membership := state.Membership(teamID)
		membership.AwebURL = change(membership.AwebURL)
		if err := awconfig.SaveTeamStateToIdentityHome(dir, state); err != nil {
			t.Fatal(err)
		}
	}
	was := ""
	set(func(url string) string { was = url; return "http://127.0.0.1:9/api" })
	return func() { set(func(string) string { return was }) }
}
