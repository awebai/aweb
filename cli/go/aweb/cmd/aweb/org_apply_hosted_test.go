//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// applyService stands in for the hosted service's apply: each request gets
// the next of its answers, after what that answer does. It models no
// organization; the registry that the client reads is the real one.
type applyService struct {
	base string
	mu   sync.Mutex
	// asked are the requests received, with their headers.
	asked   []map[string]any
	headers []http.Header
	answers []applyAnswer
}

type applyAnswer struct {
	status int
	body   string
	// does, when set, runs before the answer, with the request.
	does func(asked map[string]any)
}

func newApplyService(t *testing.T) *applyService {
	t.Helper()
	service := &applyService{}
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		service.mu.Lock()
		defer service.mu.Unlock()
		var asked map[string]any
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/organisations/record" || json.Unmarshal(body, &asked) != nil || len(service.answers) == 0 {
			t.Errorf("a request with no answer: %s %s %s", r.Method, r.URL.Path, body)
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		service.asked, service.headers = append(service.asked, asked), append(service.headers, r.Header.Clone())
		next := service.answers[0]
		// The last answer is given again for as long as it is asked.
		if len(service.answers) > 1 {
			service.answers = service.answers[1:]
		}
		if next.does != nil {
			next.does(asked)
		}
		if next.status == lostAnswer {
			if conn, _, err := rw.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
			return
		}
		rw.WriteHeader(next.status)
		_, _ = io.WriteString(rw, next.body)
	}))
	t.Cleanup(server.Close)
	service.base = strings.Replace(server.URL, "127.0.0.1", "localhost", 1) + "/api"
	return service
}

func (s *applyService) answer(answers ...applyAnswer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked, s.headers, s.answers = nil, nil, answers
}

// admit makes o's person a member of its admin team, whose server is base.
func (o hostedOrganization) admit(t *testing.T, base string) {
	t.Helper()
	ctx, resolver := t.Context(), o.stack.TXTResolver()
	registry, err := registrysel.Client(resolver, o.pin)
	if err != nil {
		t.Fatal(err)
	}
	teamID := awid.BuildTeamID(o.domain, "admin")
	record := awid.NewTeamServerRecord(teamID, didOf(o.teamKey), base, time.Now().UTC())
	signature, err := awid.SignTeamServerRecord(o.teamKey, record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.PublishTeamServerRecord(ctx, o.pin, o.domain, "admin", record, signature); err != nil {
		t.Fatal(err)
	}
	invited, err := inviteToTeam(ctx, teamInviteRequest{Recipient: o.person.Person.StableID, HumanDomain: o.person.Domain, Team: teamID, Name: "ana"}, resolver,
		func(context.Context, string, string) (teamController, ed25519.PrivateKey, func(), error) {
			return teamController{key: o.teamKey, pin: o.pin, registry: registry}, nil, func() {}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if joined, err := executeTeamJoin(ctx, personTerminal(o.person), invited.Invitation, resolver); err != nil || joined.Membership != "active" {
		t.Fatalf("join the admin team: %+v, %v", joined, err)
	}
}

// publish signs record as the hosted service does and puts it in the
// registry.
func (o hostedOrganization) publish(t *testing.T, record map[string]any) {
	t.Helper()
	client, err := registrysel.Client(o.stack.TXTResolver(), o.pin)
	if err != nil {
		t.Error(err)
		return
	}
	signed, err := awid.SignOrganisationRecord(record, o.domain, o.pin, o.key)
	if err == nil {
		_, err = client.ReplaceOrganisationRecordAt(context.Background(), o.pin, o.domain, signed, o.key)
	}
	if err != nil {
		t.Error(err)
	}
}

func checkHostedOrgApply(t *testing.T, o hostedOrganization) {
	service := newApplyService(t)
	asPerson := func() (*personSelection, error) { return personTerminal(o.person), nil }
	apply := func(t *testing.T, request orgApply) (string, error) {
		t.Helper()
		var out bytes.Buffer
		err := runOrgApply(t.Context(), &out, o.stack.TXTResolver(), request, false)
		return out.String(), err
	}
	before := o.published(t)
	unchanged := func(t *testing.T) {
		t.Helper()
		if after := o.published(t); !reflect.DeepEqual(before, after) {
			t.Fatalf("the record changed: %v", after)
		}
	}
	o.define(t, "  admin: { machines: { build-1: {} } }\n")

	if _, err := apply(t, orgApply{person: asPerson}); err == nil || len(service.asked) != 0 {
		t.Fatalf("a person who is not in the admin team applied: %v, %d requests", err, len(service.asked))
	}
	o.admit(t, service.base)
	if _, err := apply(t, orgApply{home: canonicalDir(t), person: asPerson}); err == nil || !strings.Contains(err.Error(), "--home") || len(service.asked) != 0 {
		t.Fatalf("a founder home for a key the hosted service holds: %v", err)
	}

	t.Setenv(agentRuntimeMarkers[0], "1")
	if _, err := apply(t, orgApply{person: asPerson}); refusalCode(err) != "definition_not_applied" || len(service.asked) != 0 {
		t.Fatalf("in an agent's session: %v, %d requests", err, len(service.asked))
	}
	t.Setenv(agentRuntimeMarkers[0], "")

	const unsettled = `{"status":"unsettled","instruction_id":"i-1"}`
	for name, c := range map[string]struct {
		answers []applyAnswer
		code    string
		says    string
	}{
		"another admin's apply came first":          {[]applyAnswer{{status: 409, body: `{"code":"base_changed"}`}}, "base_changed", "aweb org plan"},
		"another apply is unfinished":               {[]applyAnswer{{status: 409, body: `{"code":"apply_in_progress"}`}}, "apply_in_progress", "not finished yet"},
		"a refusal this command has no words for":   {[]applyAnswer{{status: 409, body: `{"code":"something_new"}`}}, "something_new", "aweb org plan to see how the organization stands.\nFor support: something_new"},
		"refused once recorded":                     {[]applyAnswer{{status: 202, body: unsettled}, {status: 409, body: `{"code":"apply_refused","reason":"registry_422","instruction_id":"i-1"}`}}, "apply_refused", "the registry declined the change. Run aweb org plan to see how the organization stands.\nFor support: apply_refused (registry_422)"},
		"applied, and the registry did not show it": {[]applyAnswer{{status: 409, body: `{"code":"apply_not_shown","instruction_id":"i-1"}`}}, "apply_not_shown", applyUnconfirmed},
		"said to be applied when it is not":         {[]applyAnswer{{status: 200, body: `{"status":"applied","instruction_id":"i-1"}`}}, "apply_unconfirmed", "registry"},
		"another instruction's answer":              {[]applyAnswer{{status: 202, body: unsettled}, {status: 202, body: `{"status":"unsettled","instruction_id":"i-2"}`}}, "apply_unknown", applyUnconfirmed},
		"an answer with more in it":                 {[]applyAnswer{{status: 202, body: `{"status":"unsettled","instruction_id":"i-1","note":"x"}`}}, "apply_unknown", applyUnconfirmed},
		"a refusal that is not a code":              {[]applyAnswer{{status: 409, body: `{"code":"\u001b[2J"}`}}, "apply_unknown", applyUnconfirmed},
		"no answer":                                 {[]applyAnswer{{status: lostAnswer}}, "apply_unknown", applyUnconfirmed},
	} {
		t.Run(name, func(t *testing.T) {
			service.answer(c.answers...)
			out, err := apply(t, orgApply{person: asPerson, wait: time.Minute})
			if confirmationClass(err) != c.code || !strings.Contains(err.Error(), c.says) || strings.Contains(out, "Applied") {
				t.Fatalf("got %q, %v", out, err)
			}
			unchanged(t)
		})
	}

	// Not settled within the wait: said, and no more.
	service.answer(applyAnswer{status: 202, body: unsettled})
	out, err := apply(t, orgApply{person: asPerson})
	var pending *retainedResult
	if !errors.As(err, &pending) || !strings.HasPrefix(out, "add machine build-1 to team admin\n"+applyUnconfirmed) {
		t.Fatalf("an apply the service has not settled: %q, %v", out, err)
	}
	unchanged(t)

	// Said to be applied, and the registry does not answer: the way to see it
	// is a read, and the cause stays.
	service.answer(applyAnswer{status: 200, body: `{"status":"applied","instruction_id":"i-1"}`, does: func(map[string]any) { networkDown.Store(true) }})
	_, err = apply(t, orgApply{person: asPerson, wait: time.Minute})
	networkDown.Store(false)
	if confirmationClass(err) != "apply_unconfirmed" || !strings.Contains(err.Error(), "Once the registry answers, run aweb org plan to see whether the change is in.\nDetail: ") || errors.Unwrap(errors.Unwrap(err)) == nil {
		t.Fatalf("applied, with no answer from the registry: %v", err)
	}
	unchanged(t)

	// Applied by the time the service is asked again.
	service.answer(applyAnswer{status: 202, body: unsettled}, applyAnswer{status: 200, body: `{"status":"applied","instruction_id":"i-1"}`, does: func(asked map[string]any) {
		o.publish(t, asked["record"].(map[string]any))
	}})
	out, err = apply(t, orgApply{person: asPerson, wait: time.Minute})
	if err != nil || out != "add machine build-1 to team admin\nApplied.\n" {
		t.Fatalf("apply: %q, %v", out, err)
	}
	if machines := recordTeams(o.published(t))["admin:"+o.domain]["machine_ids"].([]any); len(machines) != 1 || machines[0] != "build-1" {
		t.Fatalf("the published machines: %v", machines)
	}
	if len(service.asked) != 2 {
		t.Fatalf("%d requests", len(service.asked))
	}
	first, second := service.asked[0], service.asked[1]
	if len(first) != 2 || canonicalJSON(t, first["base"]) != canonicalJSON(t, before) || len(second) != 3 || second["instruction_id"] != "i-1" {
		t.Fatalf("the requests: %v, then %v", first, second)
	}
	if cert, err := awid.DecodeTeamCertificateHeader(service.headers[0].Get(awid.HeaderTeamCertificate)); err != nil || cert.Team != "admin:"+o.domain || service.headers[0].Get(awid.HeaderIDChain) == "" {
		t.Fatalf("not asked as the admin team's member: %+v, %v", cert, err)
	}

	service.answer()
	nobody := func() (*personSelection, error) {
		t.Error("nothing to apply, yet a person was asked for")
		return nil, errors.New("x")
	}
	if out, err := apply(t, orgApply{person: nobody}); err != nil || out != nothingToApply+"\n" {
		t.Fatalf("apply again: %q, %v", out, err)
	}

	// A removal is confirmed before the person's key is used. Who the person
	// is decides where they are asked, so they are looked up before it.
	o.define(t, "  admin: {}\n")
	asks := "remove machine build-1 from team admin\nApply these changes to " + o.domain + "? [y/N] "
	looked := 0
	lookedUp := func() (*personSelection, error) { looked++; return asPerson() }
	out, err = apply(t, orgApply{person: lookedUp, confirm: func(question string) (bool, error) {
		if question != asks {
			t.Errorf("asked %q, want %q", question, asks)
		}
		return false, nil
	}})
	if confirmationClass(err) != "apply_not_confirmed" || out != "remove machine build-1 from team admin\n" || len(service.asked) != 0 || looked != 1 {
		t.Fatalf("a no: %q, %v, %d requests, looked up %d times", out, err, len(service.asked), looked)
	}
	service.answer(applyAnswer{status: 200, body: `{"status":"applied","instruction_id":"i-2"}`, does: func(asked map[string]any) {
		o.publish(t, asked["record"].(map[string]any))
	}})
	out, err = apply(t, orgApply{person: asPerson, wait: time.Minute, confirm: func(string) (bool, error) { return true, nil }})
	if err != nil || out != "remove machine build-1 from team admin\nApplied.\n" {
		t.Fatalf("a yes: %q, %v", out, err)
	}

	// An apply whose result is not known finishes, and somebody adds another
	// line to the file meanwhile. What the person was told to run shows the
	// line, and submits nothing.
	o.define(t, "  admin: { machines: { build-2: {} } }\n")
	service.answer(applyAnswer{status: 202, body: unsettled})
	if out, err = apply(t, orgApply{person: asPerson}); !errors.As(err, &pending) || !strings.Contains(out, "Run aweb org plan to see whether it is in.") {
		t.Fatalf("an apply the service has not settled: %q, %v", out, err)
	}
	o.publish(t, service.asked[0]["record"].(map[string]any))
	o.define(t, "  admin: { machines: { build-2: {}, build-3: {} } }\n")
	service.answer()
	var shown bytes.Buffer
	if err := runOrgPlan(t.Context(), &shown, o.stack.TXTResolver(), false); err != nil || strings.Contains(shown.String(), "build-2") || !strings.Contains(shown.String(), "add machine build-3 to team admin") {
		t.Fatalf("plan: %q, %v", shown.String(), err)
	}
	if machines := recordTeams(o.published(t))["admin:"+o.domain]["machine_ids"].([]any); len(service.asked) != 0 || len(machines) != 1 || machines[0] != "build-2" {
		t.Fatalf("the advice submitted something: %d requests, machines %v", len(service.asked), machines)
	}
}

func canonicalJSON(t *testing.T, v any) string {
	t.Helper()
	text, err := awid.CanonicalJSONValue(v)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func TestHostedOrgPermanentAgentRefusesReassignedAddressAfterConfirmation(t *testing.T) {
	org := hostedOrg(t, foundOrg(t))
	ctx, resolver, registry := t.Context(), org.stack.TXTResolver(), org.client(t)
	service := newApplyService(t)
	org.admit(t, service.base)
	issuer := seatBindingMembershipWorld{person: org.person, binding: seatBinding{
		Issuer: seatBindingIssuer{RegistryURL: org.pin, Domain: org.person.Domain},
	}}
	owner := issuer.personHolder(t)
	original := issuer.registeredUnder(t, ctx, owner)
	replacement := issuer.registeredUnder(t, ctx, owner)
	const name = "librarian"
	if _, err := registry.RegisterAddressAt(ctx, org.pin, org.domain, name, original.id, original.didKey, org.key); err != nil {
		t.Fatal(err)
	}
	teamID := awid.BuildTeamID(org.domain, "admin")
	member, err := loadHumanParent(org.person.Domain, owner.id)
	if err != nil {
		t.Fatal(err)
	}
	ownerMembership, err := readPersonMembership(member, teamID)
	if err != nil {
		t.Fatal(err)
	}
	team := teamMembershipIssuer{TeamID: teamID, Key: org.teamKey, Registry: registry, RegistryURL: org.pin}
	agentCert, err := team.issue(ctx, awid.TeamCertificateFields{
		MemberDIDAW: original.id, MemberDIDKey: original.didKey, MemberAddress: org.domain + "/" + name,
		Alias: name, IdentityScope: awid.IdentityModeGlobal,
	})
	if err != nil {
		t.Fatal(err)
	}
	before := org.published(t)
	recordTeams(before)[teamID]["machine_ids"] = []any{"build-1"}
	org.publish(t, before)
	org.define(t, "  admin: {souls: [s], permanent-agents: {librarian: {soul: s, owner: "+owner.id+"}}}\n")
	service.answer(applyAnswer{status: http.StatusOK, body: `{"status":"applied","instruction_id":"i-1"}`, does: func(asked map[string]any) {
		org.publish(t, asked["record"].(map[string]any))
	}})
	confirmed := false
	var out bytes.Buffer
	err = runOrgApply(ctx, &out, resolver, orgApply{
		person: func() (*personSelection, error) { return personTerminal(org.person), nil },
		confirm: func(question string) (bool, error) {
			if !strings.Contains(question, "remove machine build-1 from team admin") {
				t.Fatalf("expected an actual removal confirmation: %s", question)
			}
			confirmed = true
			reassignHostedOrgAddress(t, org, name, replacement)
			for _, cert := range []*awid.TeamCertificate{agentCert, ownerMembership.cert} {
				if err := registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: org.pin, Certificate: cert}); err != nil {
					t.Fatalf("the originally planned subject %s lost standing: %v", cert.MemberDIDAW, err)
				}
			}
			return true, nil
		},
	}, false)
	if !confirmed || confirmationClass(err) != "agent_identity_conflict" || strings.Contains(out.String(), "Applied") || len(service.asked) != 0 {
		t.Errorf("reassigned address: confirmed %v, %d POSTs, output %q, err %v", confirmed, len(service.asked), out.String(), err)
	}
	if after := org.published(t); !reflect.DeepEqual(before, after) {
		t.Errorf("a reassignment during confirmation changed the signed record: %v", after)
	}
}

func reassignHostedOrgAddress(t *testing.T, org hostedOrganization, name string, replacement idHolder) {
	t.Helper()
	path := "/v1/namespaces/" + org.domain + "/addresses/" + name + "/reassign"
	body := canonicalJSON(t, map[string]any{"did_aw": replacement.id, "current_did_key": replacement.didKey})
	timestamp := time.Now().UTC().Format(time.RFC3339)
	payload, err := awid.ControllerRequestPayload(org.pin, http.MethodPost, path, []byte(body), timestamp, org.domain, "reassign_address", map[string]any{"name": name})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, org.pin+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(awid.HeaderRequestTimestamp, timestamp)
	request.Header.Set(awid.HeaderSignedPayload, base64.RawURLEncoding.EncodeToString(payload))
	request.Header.Set("Authorization", "DIDKey "+didOf(org.key)+" "+base64.RawStdEncoding.EncodeToString(ed25519.Sign(org.key, payload)))
	response, err := org.stack.RegistryHTTPClient(t).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("reassign the exact address: %d %s", response.StatusCode, body)
	}
}
