package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// confirmationClass is the code a hosted create refused with, "" when it
// succeeded.
func confirmationClass(err error) string {
	if err == nil {
		return ""
	}
	var classified *classifiedError
	if errors.As(err, &classified) {
		return classified.classification
	}
	var refused *refusal
	if errors.As(err, &refused) {
		return refused.code
	}
	return "unclassified: " + err.Error()
}

// A registered team is confirmed by the registry's two anonymous reads at
// the selected pin, private teams included: the namespace controller's
// create_team act naming the claimed key, signed by the controller the
// namespace's _awid establishes, and the team's server record signed under
// that key naming exactly the selected service. Evidence that is absent
// leaves the team unconfirmed; evidence that names anything else contradicts
// the claim. The world's teams are private (standingregistry.CreateTeam).
func TestHostedTeamIsConfirmedByTheRegistrysAnonymousReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	op.register(t, op.base).answer(t, registerKeys...)
	op.setServer(t, op.base).answer(t, serverKeys...)
	resolver := op.stack.TXTResolver()
	crewKey := didOf(op.teamKey(t))
	bare, err := op.teamCreate(t, ctx, "bare", resolver)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other := awid.ComputeDIDKey(otherPub)
	if crew, err := op.registry(t).GetTeam(ctx, op.pin(t), op.domain, "crew", nil); err == nil {
		t.Fatalf("crew answered an anonymous read (%+v): the world's team is not private", crew)
	}

	for _, tc := range []struct {
		name, team, key, base, want string
	}{
		{"the private team, its key and its service", "crew", crewKey, op.base, ""},
		{"another service than the record names", "crew", crewKey, strings.Replace(op.base, "/api", "/other", 1), "team_create_contradicted"},
		{"another key than the act names", "crew", other, op.base, "team_create_contradicted"},
		{"a team with no server record", "bare", bare.TeamDIDKey, op.base, "team_create_unconfirmed"},
		{"a team the registry does not have", "absent", other, op.base, "team_create_unconfirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := confirmHostedTeam(ctx, resolver, op.pin(t), op.domain, tc.team, tc.key, tc.base)
			if got := confirmationClass(err); got != tc.want {
				t.Fatalf("got %q (%v), want %q", got, err, tc.want)
			}
		})
	}

	t.Run("a registry the namespace does not allow is not read", func(t *testing.T) {
		err := confirmHostedTeam(ctx, resolver, "https://registry.elsewhere.example", op.domain, "crew", crewKey, op.base)
		if err == nil || confirmationClass(err) == "" {
			t.Fatalf("another registry: %v", err)
		}
	})
}

// The registry keeps the controller's create_team act with the timestamp
// exactly as the controller signed it, in each zoned form the released
// profile reads (test-vectors/trust/team-key-act-timestamp-v1.json), and the
// team is confirmed from those original bytes. The client's own writes sign
// T and Z; another controller may sign a space or a numeric offset.
func TestHostedTeamIsConfirmedWhicheverZonedFormTheControllerSigned(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	op := newServiceOperator(t, ctx)
	op.register(t, op.base).answer(t, registerKeys...)
	resolver := op.stack.TXTResolver()
	pin := op.pin(t)
	registry := op.registry(t)
	client := op.stack.RegistryHTTPClient(t)
	if client == nil {
		client = http.DefaultClient
	}
	for i, layout := range []string{"2006-01-02T15:04:05Z", "2006-01-02 15:04:05+00:00", "2006-01-02T15:04:05+0000"} {
		t.Run(layout, func(t *testing.T) {
			name := fmt.Sprintf("signed-%d", i)
			teamPub, teamKey, err := awid.GenerateKeypair()
			if err != nil {
				t.Fatal(err)
			}
			teamDIDKey := awid.ComputeDIDKey(teamPub)
			body, err := awid.CanonicalJSONValue(map[string]any{"name": name, "team_did_key": teamDIDKey, "visibility": "private"})
			if err != nil {
				t.Fatal(err)
			}
			path := "/v1/namespaces/" + op.domain + "/teams"
			timestamp := time.Now().UTC().Format(layout)
			payload, err := awid.ControllerRequestPayload(pin, http.MethodPost, path, []byte(body), timestamp, op.domain, "create_team", map[string]any{"name": name, "team_did_key": teamDIDKey})
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, pin+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(awid.HeaderRequestTimestamp, timestamp)
			req.Header.Set(awid.HeaderSignedPayload, base64.RawURLEncoding.EncodeToString(payload))
			req.Header.Set("Authorization", "DIDKey "+didOf(op.controller)+" "+base64.RawStdEncoding.EncodeToString(ed25519.Sign(op.controller, payload)))
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			answer, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode/100 != 2 {
				t.Fatalf("the registry refused the controller's create signed at %q: %d %s", timestamp, resp.StatusCode, answer)
			}
			act, err := registry.GetTeamKeyAct(ctx, pin, op.domain, name)
			if err != nil {
				t.Fatal(err)
			}
			if kept, err := base64.RawURLEncoding.DecodeString(act.SignedPayload); err != nil || !bytes.Equal(kept, payload) {
				t.Fatalf("the registry served other bytes than the controller signed: %s (%v)", kept, err)
			}
			teamID := awid.BuildTeamID(op.domain, name)
			record := awid.NewTeamServerRecord(teamID, teamDIDKey, op.base, time.Now().UTC())
			signature, err := awid.SignTeamServerRecord(teamKey, record)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := registry.PublishTeamServerRecord(ctx, pin, op.domain, name, record, signature); err != nil {
				t.Fatal(err)
			}
			if err := confirmHostedTeam(ctx, resolver, pin, op.domain, name, teamDIDKey, op.base); err != nil {
				t.Fatalf("a team created with an act signed at %q: %v", timestamp, err)
			}
		})
	}
}

// createdTeamAct is decided from the act alone, so each act the registry
// cannot be made to serve is refused here: an act that did not create the
// team, one signed by another than the controller, and one served for
// another team.
func TestCreatedTeamActIsTheControllersCreateForTheTeam(t *testing.T) {
	_, controller, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	controllerDID := awid.ComputeDIDKey(controller.Public().(ed25519.PublicKey))
	teamPub, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	teamDID := awid.ComputeDIDKey(teamPub)
	act := func(operation, keyClaim, teamID string) awid.TeamKeyActRecord {
		payload, err := awid.ControllerRequestPayload("https://registry.example", "POST", "/v1/namespaces/acme.example/teams", []byte("{}"), "2026-12-06T12:00:00Z", "acme.example", operation, map[string]any{"name": "builders", keyClaim: teamDID})
		if err != nil {
			t.Fatal(err)
		}
		return awid.TeamKeyActRecord{
			TeamID: teamID, TeamDIDKey: teamDID, SignerDIDKey: controllerDID,
			SignedPayload: base64.RawURLEncoding.EncodeToString(payload),
			Signature:     base64.RawStdEncoding.EncodeToString(ed25519.Sign(controller, payload)),
		}
	}
	if err := createdTeamAct(act("create_team", "team_did_key", "builders:acme.example"), "acme.example", "builders", teamDID, controllerDID); err != nil {
		t.Fatalf("the controller's create act: %v", err)
	}
	_, stranger, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	// The registry serves the act behind its CURRENT key: an act naming the
	// claimed key beside another current key is an old act, not this team's.
	rotatedSince := act("create_team", "team_did_key", "builders:acme.example")
	rotatedSince.TeamDIDKey = awid.ComputeDIDKey(stranger.Public().(ed25519.PublicKey))
	for name, tc := range map[string]struct {
		act        awid.TeamKeyActRecord
		controller string
	}{
		"a rotation act":                     {act("rotate_team_key", "new_team_did_key", "builders:acme.example"), controllerDID},
		"another signer than the controller": {act("create_team", "team_did_key", "builders:acme.example"), awid.ComputeDIDKey(stranger.Public().(ed25519.PublicKey))},
		"an act served for another team":     {act("create_team", "team_did_key", "other:acme.example"), controllerDID},
		"a current key other than the act's": {rotatedSince, controllerDID},
	} {
		t.Run(name, func(t *testing.T) {
			if got := confirmationClass(createdTeamAct(tc.act, "acme.example", "builders", teamDID, tc.controller)); got != "team_create_contradicted" {
				t.Fatalf("got %q", got)
			}
		})
	}
}

// hostedService stands in for the hosted service's team create, answering
// each POST with the next of its answers, in Pilot's closed table
// (aweb-cloud 568e766a, POST /api/v1/organisations/teams). It records what
// it was sent. It does not model the organisation: what it answers is the
// test's, and the registry the client confirms against is the real one.
type hostedService struct {
	base    string
	mu      sync.Mutex
	bodies  [][]byte
	headers []http.Header
	answers []hostedAnswer
	// meanwhile, when set, runs once after the next request is received and
	// before it is answered: what happens elsewhere in the meantime.
	meanwhile func()
}

type hostedAnswer struct {
	status int
	body   map[string]any
}

// lostAnswer is a request the service received whose answer never reaches
// the person: the connection closes after the request was read.
const lostAnswer = 0

func (s *hostedService) answer(status int, body map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers = append(s.answers, hostedAnswer{status, body})
}

func (s *hostedService) sent() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.bodies)
}

// newHostedService starts the stand-in service, named by host (localhost),
// as a team's server must be.
func newHostedService(t *testing.T) *hostedService {
	t.Helper()
	service := &hostedService{}
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/organisations/teams" {
			http.NotFound(rw, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		service.mu.Lock()
		defer service.mu.Unlock()
		service.bodies = append(service.bodies, body)
		service.headers = append(service.headers, r.Header.Clone())
		if len(service.answers) == 0 {
			t.Errorf("the service was sent a request it has no answer for")
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		next := service.answers[0]
		service.answers = service.answers[1:]
		if service.meanwhile != nil {
			meanwhile := service.meanwhile
			service.meanwhile = nil
			meanwhile()
		}
		if next.status == lostAnswer {
			if conn, _, err := rw.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(next.status)
		_ = json.NewEncoder(rw).Encode(next.body)
	}))
	t.Cleanup(server.Close)
	service.base = strings.Replace(server.URL, "127.0.0.1", "localhost", 1) + "/api"
	return service
}

// hostedWorld is the person's world with their membership of crew installed,
// and crew's server record naming the stand-in service.
func hostedWorld(t *testing.T, ctx context.Context) (personTeamWorld, *hostedService) {
	t.Helper()
	w := newPersonTeamWorld(t, ctx).installed(t, ctx)
	service := newHostedService(t)
	// The registry keeps a server record only for a later issued_at, to the
	// second, than the one the world published.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
	w.op.setServer(t, service.base).answer(t, serverKeys...)
	return w, service
}

func (w personTeamWorld) builders(service *hostedService) hostedTeamCreateRequest {
	return hostedTeamCreateRequest{Name: "builders", DisplayName: "Builders", Visibility: "private", Service: service.base, Team: w.op.teamID}
}

func (w personTeamWorld) hostedCreate(ctx context.Context, req hostedTeamCreateRequest, prompts *int) (hostedTeamCreateOutput, error) {
	return executeHostedTeamCreate(ctx, w.atTerminal(prompts, &bytes.Buffer{}), req, w.op.stack.TXTResolver())
}

// admitPerson puts the person in the team name under the name they have in
// crew, as the service that creates the team does.
func (w personTeamWorld) admitPerson(t *testing.T, ctx context.Context, name string) {
	t.Helper()
	if _, err := executeTeamAddMember(ctx, resolvedHome(t, w.op.home), teamAddMemberRequest{
		Team: name, Namespace: w.op.domain, DID: w.person.Person.DIDKey, DIDAW: w.person.Person.StableID, Name: "person", Global: true, Registry: w.op.pin(t),
	}, w.op.stack.TXTResolver()); err != nil {
		t.Fatalf("admit the person to %s: %v", name, err)
	}
}

// Nothing is sent and the person's record is unchanged when the request is
// not one the service's table admits, names the acting team itself, or names
// a service the acting team's verified server record does not name.
func TestHostedTeamCreateRefusesBeforeSending(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, service := hostedWorld(t, ctx)
	dir := w.recordDir(t)
	before := treeOf(t, dir)
	for name, change := range map[string]func(*hostedTeamCreateRequest){
		"no name":                      func(r *hostedTeamCreateRequest) { r.Name = "" },
		"a name outside the rule":      func(r *hostedTeamCreateRequest) { r.Name = "Builders" },
		"a name ending in a hyphen":    func(r *hostedTeamCreateRequest) { r.Name = "builders-" },
		"a name over 128 characters":   func(r *hostedTeamCreateRequest) { r.Name = strings.Repeat("b", 129) },
		"no display name":              func(r *hostedTeamCreateRequest) { r.DisplayName = "" },
		"a display name over 256":      func(r *hostedTeamCreateRequest) { r.DisplayName = strings.Repeat("B", 257) },
		"another visibility":           func(r *hostedTeamCreateRequest) { r.Visibility = "secret" },
		"no acting team":               func(r *hostedTeamCreateRequest) { r.Team = "" },
		"the acting team's own name":   func(r *hostedTeamCreateRequest) { r.Name = "crew" },
		"a service crew does not name": func(r *hostedTeamCreateRequest) { r.Service = w.op.base },
	} {
		t.Run(name, func(t *testing.T) {
			req := w.builders(service)
			change(&req)
			prompts := 0
			if _, err := w.hostedCreate(ctx, req, &prompts); err == nil {
				t.Fatal("refused nothing")
			}
			if service.sent() != 0 || !reflect.DeepEqual(treeOf(t, dir), before) {
				t.Fatalf("sent %d; the person's record changed", service.sent())
			}
		})
	}
}

// The first answer is pending: the person's original request is kept with
// the instruction and team the service named, and only the identical request
// follows it up. A changed request is refused before anything is sent, and
// an answer naming another instruction or team is a contradiction that keeps
// the original.
func TestHostedTeamCreatePendingIsRetainedAndFollowedUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, service := hostedWorld(t, ctx)
	teamID := awid.BuildTeamID(w.op.domain, "builders")
	pending := map[string]any{"status": "unsettled", "instruction_id": "instruction-1", "team_id": teamID}
	service.answer(http.StatusAccepted, pending)
	prompts := 0
	out, err := w.hostedCreate(ctx, w.builders(service), &prompts)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if out.Status != "pending" || out.InstructionID != "instruction-1" || out.TeamID != teamID || out.TeamDIDKey != "" || prompts != 1 {
		t.Fatalf("answered %+v (prompts %d)", out, prompts)
	}
	if string(service.bodies[0]) != `{"display_name":"Builders","name":"builders","visibility":"private"}` {
		t.Fatalf("sent %s", service.bodies[0])
	}
	sent := service.headers[0]
	if auth := strings.Fields(sent.Get("Authorization")); len(auth) != 3 || auth[1] != w.person.Person.DIDKey {
		t.Fatalf("not signed by the person: %q", sent.Get("Authorization"))
	}
	if cert, err := awid.DecodeTeamCertificateHeader(sent.Get(awid.HeaderTeamCertificate)); err != nil || cert.Team != w.op.teamID {
		t.Fatalf("not the person's certificate in the acting team: %+v, %v", cert, err)
	}
	kept := hostedTeamCreateRecord(w.recordDir(t), w.op.domain, "builders")
	// keptOriginal is the kept request and its instruction, and how many sends
	// were started for it.
	keptOriginal := func() (hostedTeamCreateAttempt, int) {
		attempt, err := readHostedTeamCreate(kept)
		if err != nil || attempt == nil {
			t.Fatalf("no kept original: %+v, %v", attempt, err)
		}
		sends := attempt.Sends
		attempt.Sends = 0
		return *attempt, sends
	}
	retained, sends := keptOriginal()
	if retained.InstructionID != "instruction-1" || sends != 1 {
		t.Fatalf("kept %+v after %d sends", retained, sends)
	}

	t.Run("the identical request follows the original up", func(t *testing.T) {
		service.answer(http.StatusAccepted, pending)
		out, err := w.hostedCreate(ctx, w.builders(service), &prompts)
		if err != nil || out.Status != "pending" || out.InstructionID != "instruction-1" {
			t.Fatalf("follow-up: %+v, %v", out, err)
		}
		if !bytes.Equal(service.bodies[1], service.bodies[0]) {
			t.Fatalf("the follow-up sent %s, not the original %s", service.bodies[1], service.bodies[0])
		}
		if original, sends := keptOriginal(); original != retained || sends != 2 {
			t.Fatalf("kept %+v after %d sends", original, sends)
		}
	})
	t.Run("a changed request is refused before it is sent", func(t *testing.T) {
		req := w.builders(service)
		req.DisplayName = "The Builders"
		sent := service.sent()
		if _, err := w.hostedCreate(ctx, req, &prompts); confirmationClass(err) != "team_create_changed" || service.sent() != sent {
			t.Fatalf("changed request: %v (sent %d more)", err, service.sent()-sent)
		}
	})
	for name, answer := range map[string]map[string]any{
		"another instruction": {"status": "unsettled", "instruction_id": "instruction-2", "team_id": teamID},
		"another team":        {"status": "unsettled", "instruction_id": "instruction-1", "team_id": awid.BuildTeamID(w.op.domain, "other")},
	} {
		t.Run("an answer naming "+name+" contradicts the original", func(t *testing.T) {
			service.answer(http.StatusAccepted, answer)
			if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != "team_create_contradicted" {
				t.Fatalf("got %v", err)
			}
			if original, _ := keptOriginal(); original != retained {
				t.Fatalf("the original attempt was changed: %+v", original)
			}
		})
	}
}

// A registered answer is success only once the registry confirms the team,
// its key and its service; until then the instruction and team stay with the
// original request, and a registered answer naming another service is a
// contradiction.
func TestHostedTeamCreateRegisteredIsConfirmedAtTheRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, service := hostedWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	teamID := awid.BuildTeamID(w.op.domain, "builders")
	// The team the service would create: at the registry under its key, its
	// server record not yet published.
	created, err := w.op.teamCreate(t, ctx, "builders", resolver)
	if err != nil {
		t.Fatal(err)
	}
	registered := func(serverURL string) map[string]any {
		return map[string]any{"status": "registered", "instruction_id": "instruction-1", "team_id": teamID, "team_did_key": created.TeamDIDKey, "server_url": serverURL}
	}
	prompts := 0

	kept := hostedTeamCreateRecord(w.recordDir(t), w.op.domain, "builders")
	service.answer(http.StatusOK, registered(service.base))
	if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != "team_create_unconfirmed" {
		t.Fatalf("a team with no server record: %v", err)
	}
	if attempt, err := readHostedTeamCreate(kept); err != nil || attempt == nil || attempt.InstructionID != "instruction-1" {
		t.Fatalf("an unconfirmed team's instruction was not kept: %+v, %v", attempt, err)
	}
	service.answer(http.StatusOK, registered(w.op.base))
	if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != "team_create_contradicted" {
		t.Fatalf("a registered answer naming another service: %v", err)
	}

	w.op.run(t, w.op.home, "id", "team", "set-server", "--team", "builders", "--namespace", w.op.domain, "--url", service.base).answer(t, serverKeys...)
	// The service admits the person before it says the team is registered.
	service.answer(http.StatusOK, registered(service.base))
	if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != "team_create_unconfirmed" {
		t.Fatalf("a team the person is not in: %v", err)
	}
	w.admitPerson(t, ctx, "builders")
	service.answer(http.StatusOK, registered(service.base))
	out, err := w.hostedCreate(ctx, w.builders(service), &prompts)
	if err != nil {
		t.Fatalf("confirmed create: %v", err)
	}
	if out.Status != "registered" || out.TeamID != teamID || out.InstructionID != "instruction-1" || out.TeamDIDKey != created.TeamDIDKey || out.ServerURL != service.base || out.RegistryURL != w.op.pin(t) {
		t.Fatalf("answered %+v", out)
	}
	teams, err := awconfig.LoadTeamStateFromIdentityHome(w.recordDir(t))
	if err != nil || teams.Membership(teamID) == nil || teams.Membership(teamID).Alias != "person" || teams.ActiveTeam != w.op.teamID {
		t.Fatalf("the person's teams: %+v, %v", teams, err)
	}
	if attempt, err := readHostedTeamCreate(kept); err != nil || attempt != nil {
		t.Fatalf("the confirmed create was not released: %+v, %v", attempt, err)
	}
}

// Each refusal in the service's table is the person's to act on, under its
// own code. A refusal that recorded nothing for a request never acknowledged
// releases it, so a corrected request can be made; an unknown state keeps it.
func TestHostedTeamCreateServiceRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, service := hostedWorld(t, ctx)
	kept, err := hostedTeamCreateRecord(w.recordDir(t), w.op.domain, "builders").Path()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		status   int
		code     string
		released bool
	}{
		{http.StatusBadRequest, "malformed", true},
		{http.StatusUnauthorized, "request_unauthenticated", true},
		{http.StatusForbidden, "not_a_current_holder", true},
		{http.StatusConflict, "team_exists", true},
		{http.StatusConflict, "organisation_not_active", true},
		{http.StatusServiceUnavailable, "evidence_unavailable", false},
	} {
		t.Run(tc.code, func(t *testing.T) {
			service.answer(tc.status, map[string]any{"code": tc.code})
			prompts := 0
			if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != tc.code {
				t.Fatalf("got %v", err)
			}
			_, statErr := os.Stat(kept)
			if released := errors.Is(statErr, os.ErrNotExist); released != tc.released {
				t.Fatalf("released %v (%v), want %v", released, statErr, tc.released)
			}
		})
	}
	teamID := awid.BuildTeamID(w.op.domain, "builders")
	for name, answer := range map[string]hostedAnswer{
		"a status outside the table":            {http.StatusBadGateway, map[string]any{"detail": "proxy"}},
		"a refusal's code under another status": {http.StatusForbidden, map[string]any{"code": "team_exists"}},
		"a refusal with another member":         {http.StatusForbidden, map[string]any{"code": "not_a_current_holder", "detail": "x"}},
		"a pending answer with another member":  {http.StatusAccepted, map[string]any{"status": "unsettled", "instruction_id": "instruction-1", "team_id": teamID, "extra": true}},
		"a pending answer of another type":      {http.StatusAccepted, map[string]any{"status": "unsettled", "instruction_id": 1, "team_id": teamID}},
		"a pending answer of another status":    {http.StatusAccepted, map[string]any{"status": "registered", "instruction_id": "instruction-1", "team_id": teamID}},
	} {
		t.Run(name+" leaves the state unknown and the request kept", func(t *testing.T) {
			service.answer(answer.status, answer.body)
			prompts := 0
			if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != "team_create_unknown" {
				t.Fatalf("got %v", err)
			}
			if _, err := os.Stat(kept); err != nil {
				t.Fatalf("the request was not kept: %v", err)
			}
		})
	}
}

// An original whose earlier send has an unknown outcome is kept through a
// later refusal that recorded nothing: that refusal proves nothing about the
// earlier send, so a changed request is still refused before it is sent. A
// refusal answering the original's only send releases it, as above.
func TestHostedTeamCreateAnUncertainOriginalOutlivesALaterRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, service := hostedWorld(t, ctx)
	kept := hostedTeamCreateRecord(w.recordDir(t), w.op.domain, "builders")
	for name, uncertain := range map[string]hostedAnswer{
		"a status outside the table": {http.StatusBadGateway, map[string]any{"detail": "proxy"}},
		"a lost answer":              {lostAnswer, nil},
	} {
		t.Run(name, func(t *testing.T) {
			prompts := 0
			service.answer(uncertain.status, uncertain.body)
			if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != "team_create_unknown" {
				t.Fatalf("first send: %v", err)
			}
			service.answer(http.StatusForbidden, map[string]any{"code": "not_a_current_holder"})
			if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != "not_a_current_holder" {
				t.Fatalf("later refusal: %v", err)
			}
			if attempt, err := readHostedTeamCreate(kept); err != nil || attempt == nil {
				t.Fatalf("the uncertain original was released: %+v, %v", attempt, err)
			}
			changed := w.builders(service)
			changed.DisplayName = "The Builders"
			sent := service.sent()
			if _, err := w.hostedCreate(ctx, changed, &prompts); confirmationClass(err) != "team_create_changed" || service.sent() != sent {
				t.Fatalf("a changed request replaced the uncertain original: %v (sent %d more)", err, service.sent()-sent)
			}
			if err := kept.Remove(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A kept original whose send history is not a positive count names no
// history the release can rely on: it is refused before anything is sent and
// kept as it is, never released by a refusal that recorded nothing.
func TestHostedTeamCreateRefusesAKeptOriginalWithoutItsSendHistory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, service := hostedWorld(t, ctx)
	kept := hostedTeamCreateRecord(w.recordDir(t), w.op.domain, "builders")
	service.answer(lostAnswer, nil)
	prompts := 0
	if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != "team_create_unknown" {
		t.Fatalf("first send: %v", err)
	}
	original, err := readHostedTeamCreate(kept)
	if err != nil || original == nil {
		t.Fatalf("no kept original: %+v, %v", original, err)
	}
	var fields map[string]any
	raw, _ := json.Marshal(original)
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for name, history := range map[string]func(map[string]any){
		"no sends member":  func(f map[string]any) { delete(f, "sends") },
		"a null count":     func(f map[string]any) { f["sends"] = nil },
		"no sends counted": func(f map[string]any) { f["sends"] = 0 },
		"a negative count": func(f map[string]any) { f["sends"] = -1 },
		"a fractional one": func(f map[string]any) { f["sends"] = 1.5 },
		"no original":      func(f map[string]any) { delete(f, "original") },
	} {
		t.Run(name, func(t *testing.T) {
			changed := map[string]any{}
			for k, v := range fields {
				changed[k] = v
			}
			history(changed)
			body, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if err := kept.Write(body); err != nil {
				t.Fatal(err)
			}
			service.answer(http.StatusForbidden, map[string]any{"code": "not_a_current_holder"})
			sent := service.sent()
			if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); err == nil || service.sent() != sent {
				t.Fatalf("a kept original without its send history was used: %v (sent %d more)", err, service.sent()-sent)
			}
			if path, _ := kept.Path(); !bytes.Equal(mustRead(t, path), body) {
				t.Fatal("the kept original was changed or released")
			}
			service.mu.Lock()
			service.answers = nil
			service.mu.Unlock()
		})
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A refusal that recorded nothing releases only the original its own run
// kept. While an earlier run's refusal is delayed, another run may confirm
// the team and release that original, and a later run keep the identical
// request again, unanswered: that original is the later run's, and stays.
func TestHostedTeamCreateANoEffectRefusalReleasesOnlyItsOwnOriginal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, service := hostedWorld(t, ctx)
	kept := hostedTeamCreateRecord(w.recordDir(t), w.op.domain, "builders")
	var later []byte
	service.answer(http.StatusForbidden, map[string]any{"code": "not_a_current_holder"})
	service.mu.Lock()
	service.meanwhile = func() {
		earlier, err := readHostedTeamCreate(kept)
		if err != nil || earlier == nil {
			t.Errorf("no kept original while the request was answered: %+v, %v", earlier, err)
			return
		}
		successor := *earlier
		successor.Original, successor.Sends, successor.InstructionID = "a later run's original", 1, ""
		if err := kept.Remove(); err != nil {
			t.Error(err)
		}
		if err := writeHostedTeamCreate(kept, successor); err != nil {
			t.Error(err)
		}
		path, _ := kept.Path()
		later = mustRead(t, path)
	}
	service.mu.Unlock()
	prompts := 0
	if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != "not_a_current_holder" {
		t.Fatalf("delayed refusal: %v", err)
	}
	path, err := kept.Path()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, later) {
		t.Fatalf("the later run's original was released or changed: %s (%v)", got, err)
	}
}

// An answer is kept only with the original its own run kept. While an earlier
// run's pending answer is delayed, another run may confirm the team and
// release that original, and a later run keep the identical request again,
// unanswered: the delayed answer contradicts and leaves the later original
// as it is.
func TestHostedTeamCreateALateAnswerIsKeptOnlyWithItsOwnOriginal(t *testing.T) {
	teamID := func(domain string) string { return awid.BuildTeamID(domain, "builders") }
	cases := map[string]struct {
		status int
		answer func(domain, base string) map[string]any
	}{
		"pending": {http.StatusAccepted, func(domain, _ string) map[string]any {
			return map[string]any{"status": "unsettled", "instruction_id": "instruction-1", "team_id": teamID(domain)}
		}},
		"registered": {http.StatusOK, func(domain, base string) map[string]any {
			return map[string]any{"status": "registered", "instruction_id": "instruction-1", "team_id": teamID(domain), "team_did_key": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", "server_url": base}
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			w, service := hostedWorld(t, ctx)
			kept := hostedTeamCreateRecord(w.recordDir(t), w.op.domain, "builders")
			var later []byte
			service.answer(tc.status, tc.answer(w.op.domain, service.base))
			service.mu.Lock()
			service.meanwhile = func() {
				earlier, err := readHostedTeamCreate(kept)
				if err != nil || earlier == nil {
					t.Errorf("no kept original while the request was answered: %+v, %v", earlier, err)
					return
				}
				successor := *earlier
				successor.Original, successor.Sends, successor.InstructionID = "a later run's original", 1, ""
				if err := kept.Remove(); err != nil {
					t.Error(err)
				}
				if err := writeHostedTeamCreate(kept, successor); err != nil {
					t.Error(err)
				}
				path, _ := kept.Path()
				later = mustRead(t, path)
			}
			service.mu.Unlock()
			prompts := 0
			if _, err := w.hostedCreate(ctx, w.builders(service), &prompts); confirmationClass(err) != "team_create_contradicted" {
				t.Fatalf("a late answer for a replaced original: %v", err)
			}
			path, err := kept.Path()
			if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, later) {
				t.Fatalf("the late answer was written into the later run's original: %s (%v)", got, err)
			}
		})
	}
}

// actingResolver answers as the stack does, and runs act once, at its first
// lookup after the service has received the request numbered after: inside the
// registry confirmation, before the confirmed create is released.
type actingResolver struct {
	awid.TXTResolver
	service *hostedService
	after   int
	act     func()
	once    sync.Once
}

func (r *actingResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if r.service.sent() > r.after {
		r.once.Do(r.act)
	}
	return r.TXTResolver.LookupTXT(ctx, name)
}

// A confirmed create releases only its own original: the same request with
// the instruction it was answered under. A record that another completion
// released and a later run kept again, changed or identical, stays.
func TestHostedTeamCreateReleasesOnlyItsOwnOriginal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, service := hostedWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	teamID := awid.BuildTeamID(w.op.domain, "builders")
	created, err := w.op.teamCreate(t, ctx, "builders", resolver)
	if err != nil {
		t.Fatal(err)
	}
	w.op.run(t, w.op.home, "id", "team", "set-server", "--team", "builders", "--namespace", w.op.domain, "--url", service.base).answer(t, serverKeys...)
	w.admitPerson(t, ctx, "builders")
	kept := hostedTeamCreateRecord(w.recordDir(t), w.op.domain, "builders")
	original := func() hostedTeamCreateAttempt {
		attempt, err := readHostedTeamCreate(kept)
		if err != nil || attempt == nil {
			t.Fatalf("no kept original: %+v, %v", attempt, err)
		}
		return *attempt
	}
	for name, later := range map[string]func(hostedTeamCreateAttempt) *hostedTeamCreateAttempt{
		"nothing, another completion having released it": func(hostedTeamCreateAttempt) *hostedTeamCreateAttempt { return nil },
		"a changed request": func(a hostedTeamCreateAttempt) *hostedTeamCreateAttempt {
			a.Request = `{"display_name":"The Builders","name":"builders","visibility":"private"}`
			a.InstructionID, a.Sends = "", 1
			return &a
		},
		"a changed request the service answered under the same instruction": func(a hostedTeamCreateAttempt) *hostedTeamCreateAttempt {
			a.Request = `{"display_name":"The Builders","name":"builders","visibility":"private"}`
			a.Sends = 1
			return &a
		},
		"the identical request kept again and answered under the same instruction": func(a hostedTeamCreateAttempt) *hostedTeamCreateAttempt {
			a.Original, a.Sends = "a later run's original", 1
			return &a
		},
		"the identical request, not yet answered": func(a hostedTeamCreateAttempt) *hostedTeamCreateAttempt {
			a.InstructionID, a.Sends = "", 1
			return &a
		},
	} {
		t.Run(name, func(t *testing.T) {
			var want *hostedTeamCreateAttempt
			sentBefore := service.sent()
			acting := &actingResolver{TXTResolver: resolver, service: service, after: sentBefore, act: func() {
				want = later(original())
				if err := kept.Remove(); err != nil {
					t.Error(err)
				}
				if want != nil {
					if err := writeHostedTeamCreate(kept, *want); err != nil {
						t.Error(err)
					}
				}
			}}
			service.answer(http.StatusOK, map[string]any{"status": "registered", "instruction_id": "instruction-1", "team_id": teamID, "team_did_key": created.TeamDIDKey, "server_url": service.base})
			prompts := 0
			out, err := executeHostedTeamCreate(ctx, w.atTerminal(&prompts, &bytes.Buffer{}), w.builders(service), acting)
			if err != nil || out.Status != "registered" {
				t.Fatalf("confirmed create: %+v, %v", out, err)
			}
			got, err := readHostedTeamCreate(kept)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("kept %+v (%v), want %+v", got, err, want)
			}
			if err := kept.Remove(); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		})
	}
}

// hostedRun runs the command line as the world's person, its DNS reads
// answered by the stack.
func (w personTeamWorld) hostedRun(t *testing.T, args ...string) commandRun {
	t.Helper()
	previous := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	defer func() { teamServiceResolver = previous }()
	var stdout, stderr bytes.Buffer
	exit := runCLI(append(args, "--json"), &stdout, &stderr)
	return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
}

// waitForHostedTeam makes the command ask times more while a team is being
// made.
func waitForHostedTeam(t *testing.T, times int) {
	wait, poll := hostedTeamCreateWait, hostedTeamCreatePoll
	hostedTeamCreateWait, hostedTeamCreatePoll = time.Duration(times)*time.Millisecond, time.Millisecond
	t.Cleanup(func() { hostedTeamCreateWait, hostedTeamCreatePoll = wait, poll })
}

// `aweb id team create` takes the hosted lane only with a nonempty --service,
// and then only as a person: the local create's namespace and registry, a
// standing home, and the hosted lane's operands without --service are each
// refused before anything is sent.
func TestHostedTeamCreateOnTheCommandLine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w, service := hostedWorld(t, ctx)
	prompts := 0
	w.asPerson(t, &prompts)
	person := []string{"--human", w.person.Person.StableID, "--human-domain", w.person.Domain}
	create := append([]string{"id", "team", "create", "--name", "builders", "--display-name", "Builders", "--visibility", "private", "--team", w.op.teamID}, person...)

	for name, args := range map[string][]string{
		"an empty --service":                append(append([]string{}, create...), "--service", ""),
		"--namespace beside --service":      append(append([]string{}, create...), "--service", service.base, "--namespace", w.op.domain),
		"--registry beside --service":       append(append([]string{}, create...), "--service", service.base, "--registry", w.op.pin(t)),
		"--service without a person":        {"id", "team", "create", "--name", "builders", "--display-name", "Builders", "--visibility", "private", "--team", w.op.teamID, "--service", service.base},
		"a standing home beside the person": append(append([]string{}, create...), "--service", service.base, "--identity-home", w.agent),
	} {
		t.Run(name, func(t *testing.T) {
			if run := w.hostedRun(t, args...); run.exit == 0 || service.sent() != 0 || strings.Contains(string(run.stderr), "unknown flag") {
				t.Fatalf("exit %d, sent %d: %s %s", run.exit, service.sent(), run.stdout, run.stderr)
			}
		})
	}

	// A person says only the name: the service is the acting team's own.
	service.answer(http.StatusForbidden, map[string]any{"code": "not_a_current_holder"})
	short := append([]string{"id", "team", "create", "--name", "builders", "--team", w.op.teamID}, person...)
	if run := w.hostedRun(t, short...); run.exit == 0 || service.sent() != 1 || string(service.bodies[0]) != `{"display_name":"builders","name":"builders","visibility":"private"}` {
		t.Fatalf("exit %d, sent %q: %s", run.exit, service.bodies, run.stdout)
	}

	// The command waits for the team to be made, asking again, with one
	// passphrase.
	waitForHostedTeam(t, 2)
	for range 3 {
		service.answer(http.StatusAccepted, map[string]any{"status": "unsettled", "instruction_id": "instruction-1", "team_id": awid.BuildTeamID(w.op.domain, "builders")})
	}
	prompts = 0
	run := w.hostedRun(t, append(create, "--service", service.base)...)
	if sent := service.sent(); sent != 4 {
		t.Fatalf("sent %d, after one refused: %s", sent, run.stdout)
	}
	if run.exit != 0 {
		t.Fatalf("exit %d: %s %s", run.exit, run.stdout, run.stderr)
	}
	answer := run.answer(t, "status", "team_id", "instruction_id", "registry_url")
	if answer["status"] != "pending" || answer["instruction_id"] != "instruction-1" || prompts != 1 {
		t.Fatalf("answered %v (prompts %d)", answer, prompts)
	}
}

// A person the retained selection names exactly creates a hosted team
// through that selected custody, the founder's protected original here,
// with no terminal and no keychain: the service receives the ordinary
// signed request, under her key and her acting team's certificate. A
// selected custody that cannot open refuses through its owner, and a
// selection naming another person never lends its signer; neither sends.
func TestHostedTeamCreateSignsThroughTheSelectedCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)
	record, err := awconfig.LoadHumanRecord(selection.Domain, selection.ID)
	if err != nil {
		t.Fatal(err)
	}
	service := newHostedService(t)
	resolver := w.stack.TXTResolver()
	if _, err := setTeamServer(ctx, "admin", w.domain, service.base, resolver, founderTeamAuthority(w.home, resolver)); err != nil {
		t.Fatalf("publish the admin team's service: %v", err)
	}
	adminID := awid.BuildTeamID(w.domain, "admin")
	teamID := awid.BuildTeamID(w.domain, "builders")
	req := hostedTeamCreateRequest{Name: "builders", DisplayName: "Builders", Visibility: "private", Service: service.base, Team: adminID}

	service.answer(http.StatusAccepted, map[string]any{"status": "unsettled", "instruction_id": "instruction-1", "team_id": teamID})
	show := &bytes.Buffer{}
	out, err := executeHostedTeamCreate(ctx, noKeychain(t, selection.ID, selection.Domain, show), req, resolver)
	if err != nil || out.Status != "pending" || out.TeamID != teamID {
		t.Fatalf("the selected founder's hosted create: %+v, %v", out, err)
	}
	sent := service.headers[0]
	if auth := strings.Fields(sent.Get("Authorization")); len(auth) != 3 || auth[1] != record.DIDKey {
		t.Fatalf("not signed by the founder: %q", sent.Get("Authorization"))
	}
	if cert, err := awid.DecodeTeamCertificateHeader(sent.Get(awid.HeaderTeamCertificate)); err != nil || cert.Team != adminID {
		t.Fatalf("not the founder's acting-team certificate: %+v, %v", cert, err)
	}
	if !strings.Contains(show.String(), "Signing as "+selection.ID+": ") {
		t.Fatalf("the founder was not told what they sign: %q", show.String())
	}

	// A selection naming another person: that person is a keychain person
	// here, who needs a terminal; the founder's custody is not lent.
	if _, err := executeHostedTeamCreate(ctx, noKeychain(t, "did:aw:someoneElseEntirely", selection.Domain, &bytes.Buffer{}), hostedTeamCreateRequest{Name: "others", DisplayName: "Others", Visibility: "private", Service: service.base, Team: adminID}, resolver); err == nil {
		t.Fatal("a person the selection does not name created a team")
	}
	// The selected custody cannot open: its own refusal, no keychain attempt.
	if err := os.Chmod(w.home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(w.home, 0o700) })
	if _, err := executeHostedTeamCreate(ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), hostedTeamCreateRequest{Name: "third", DisplayName: "Third", Visibility: "private", Service: service.base, Team: adminID}, resolver); err == nil || strings.Contains(err.Error(), "no terminal here") {
		t.Fatalf("an unopenable selected custody: %v; want its refusal, not a keychain attempt", err)
	}
	if service.sent() != 1 {
		t.Fatalf("the service was sent %d requests; only the selected founder's should reach it", service.sent())
	}
}
