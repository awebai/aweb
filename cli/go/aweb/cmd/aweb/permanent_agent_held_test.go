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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// A person whose key the service holds makes a permanent agent by a yes in the
// browser: its own key and ID are made here, the terminal shows the page, the
// key and the whole commit, and the certificate and the address that the
// service has registered are the agent's, read back from the real registry. A
// no leaves no agent, and the same command again goes on with the same ID,
// without a second yes. The service is a stand-in by its contract (aweb-cloud
// docs/design/held-apply.md). The agent's place in its team is not shown here:
// only the hosted service takes such an invitation.
func TestAHeldPersonMakesAPermanentAgentByAYesInTheBrowser(t *testing.T) {
	o := hostedOrg(t, foundOrg(t))
	ctx, resolver := t.Context(), o.stack.TXTResolver()
	h := &heldPersonService{t: t, person: o.person, resolver: resolver}
	selection := signInHeld(t, ctx, h)
	if _, err := executeHeldMachineAdd(ctx, selection, resolver, io.Discard, 10*time.Millisecond); err != nil {
		t.Fatalf("add the computer: %v", err)
	}
	machineRoot, err := machineHomePath()
	if err != nil {
		t.Fatal(err)
	}
	machine, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(machineRoot, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	const name = "keeper"
	commit := strings.Repeat("c", 40)
	teamID, address := awid.BuildTeamID(o.domain, "crew"), o.domain+"/"+name
	registry, err := registrysel.Client(resolver, o.pin)
	if err != nil {
		t.Fatal(err)
	}
	// The service: one invitation for the agent, a yes after the first read,
	// and the address a read after the certificate.
	var agentID, agentKey, refused string
	var requests []string
	reads, signed := 0, map[string]any(nil)
	h.invitation, h.request, h.key, h.approvals = "", "", "", 0
	h.door = func(what string, raw []byte, reply func(int, any)) bool {
		var asked map[string]any
		_ = json.Unmarshal(raw, &asked)
		answer := func() {
			fingerprint, _ := awid.IDKeyFingerprint(agentKey)
			switch reads++; {
			case refused != "":
				reply(http.StatusOK, map[string]any{"state": "refused", "code": refused})
			case signed == nil && reads < 3:
				reply(http.StatusAccepted, map[string]any{"state": "pending", "approve_url": heldApproveURL, "key_fingerprint": fingerprint,
					"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "apply": map[string]any{"state": "waiting"}})
			case signed == nil:
				response, err := h.approve(ctx)
				if err != nil {
					t.Errorf("the service signs the agent: %v", err)
				}
				h.approvals++
				signed = map[string]any{"state": "issued", "response_b64url": base64.RawURLEncoding.EncodeToString(response), "address": nil, "apply": map[string]any{"state": "applying"}}
				reply(http.StatusOK, signed)
			default:
				if signed["address"] == nil {
					if _, err := registry.RegisterAddressAt(ctx, o.pin, o.domain, name, agentID, agentKey, o.key); err != nil {
						t.Errorf("the service registers the address: %v", err)
					}
					signed["address"] = address
				}
				reply(http.StatusOK, signed)
			}
		}
		issue := "/permanent-agents/" + h.invitation + "/issue"
		switch what {
		case "POST /teams/" + teamID + "/permanent-agents":
			if len(asked) != 4 || asked["name"] != name || asked["machine_did_aw"] != machine.StableID {
				t.Errorf("the service was asked for %s", raw)
			}
			agentID, agentKey = asked["subject_did_aw"].(string), asked["subject_did_key"].(string)
			invitation, _ := h.invite(agentID, agentKey)
			invitation["address"] = address
			reply(http.StatusOK, invitation)
		case "POST " + issue:
			request, err := base64.RawURLEncoding.DecodeString(asked["request_b64url"].(string))
			if err != nil || len(asked) != 2 || asked["definition_commit"] != commit || !h.receive(request) {
				t.Errorf("the agent's request: %v, %s", err, raw)
			}
			requests = append(requests, string(request))
			answer()
		case "GET " + issue:
			answer()
		default:
			return false
		}
		return true
	}

	root, err := awconfig.PathInUserState("permanent-agents", "homes", o.domain, name)
	if err != nil {
		t.Fatal(err)
	}
	run := func() (string, error) {
		t.Helper()
		held, err := founderauth.OpenHeld(selection, resolver)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		var shown bytes.Buffer
		maker := heldAgentMaker{held: held, person: selection, resolver: resolver, show: &shown, poll: 10 * time.Millisecond, commit: commit}
		err = maker.make(ctx, teamID, orgPermanentAgent{Name: name, Address: address, Soul: "aweb-agent", Owner: &selection.ID}, root)
		return shown.String(), err
	}
	identity := func() *awconfig.WorktreeIdentity {
		t.Helper()
		identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return identity
	}

	refused = "declined"
	if _, err := run(); refusalCode(err) != "declined" || !strings.Contains(err.Error(), "Cancelled in the browser") {
		t.Fatalf("after a no: %v", err)
	}
	first := identity()
	if first.Address != "" {
		t.Fatalf("after a no the agent has the address %s", first.Address)
	}

	// The service gives a new invitation after a no, for the same ID.
	refused, reads, h.invitation, h.request = "", 0, "", ""
	shown, err := run()
	// No server is recorded for the team here, so it stops there.
	var missing *teamServerRecordMissing
	if !errors.As(err, &missing) && !strings.Contains(err.Error(), "server record") {
		t.Fatalf("the agent, up to its team: %v\n%s", err, shown)
	}
	fingerprint, err := awid.IDKeyFingerprint(first.DID)
	if err != nil {
		t.Fatal(err)
	}
	for _, says := range []string{address, commit, heldApproveURL, fingerprint} {
		if strings.Count(shown, says) != 1 {
			t.Errorf("the terminal doesn't show %q once:\n%s", says, shown)
		}
	}
	made := identity()
	if made.StableID != first.StableID || made.Address != address || h.approvals != 1 {
		t.Fatalf("the agent is %s at %q after %d yeses, and began as %s", made.StableID, made.Address, h.approvals, first.StableID)
	}
	who, err := executeWho(ctx, resolvedHome(t, root), "", resolver)
	if err != nil || who.ID != made.StableID || who.HumanID == nil || *who.HumanID != selection.ID {
		t.Fatalf("the agent answers to %+v, %v", who, err)
	}

	// A file that says more of the record than this agent is not asked for: the
	// service would put the agent alone into effect, at a commit that says more.
	o.define(t, "  admin: {}\n")
	record, err := readOrgRecord(ctx, resolver, o.domain)
	if err != nil {
		t.Fatal(err)
	}
	waits := func(crew string) (string, error) {
		t.Helper()
		o.define(t, "  admin: {}\n  crew: {souls: [aweb-agent], permanent-agents: {keeper: {soul: aweb-agent, owner: "+selection.ID+"}}"+crew+"}\n")
		definition, problems, err := readOrgDefinition(ctx)
		if err != nil || len(problems) > 0 {
			t.Fatalf("read the file: %v, %v", problems, err)
		}
		// The team stands in the applied record already.
		with := map[string]any{"every_agent_answers_to_a_person": definition.EveryAgentAnswersToAPerson, "definition_commit": nil, "teams": append(slices.Clone(record.current["teams"].([]any)),
			map[string]any{"team_id": teamID, "machine_ids": []any{}, "operations": []any{}, "permanent_agents": []any{}})}
		var said bytes.Buffer
		err = permanentAgentMaker{resolver: resolver, out: &said}.heldWaiting(ctx, definition, &orgPlan{current: with}, definition.Teams[1], definition.Teams[1].PermanentAgents[0])
		return said.String(), err
	}
	if said, err := waits(""); err != nil || said != onlyTheAgent+"\n" {
		t.Fatalf("a file with this agent alone: %q, %v", said, err)
	}
	if _, err := waits(", machines: {build-1: {}}"); refusalCode(err) != "definition_not_applied" || !strings.Contains(err.Error(), "add machine build-1 to team crew") {
		t.Fatalf("a file with a computer more: %v", err)
	}
	if _, err := waits(", operations: [agents.create]"); refusalCode(err) != "definition_not_applied" {
		t.Fatalf("a file with an operation more: %v", err)
	}

	// The yes is given in the browser, so nobody has to be at a terminal: it goes
	// on to the file here, which is in no commit.
	o.define(t, "  admin: {}\n  crew: {souls: [aweb-agent]}\n")
	unnamed, problems, err := readOrgDefinition(ctx)
	if err != nil || len(problems) > 0 {
		t.Fatalf("read the file: %v, %v", problems, err)
	}
	alone := permanentAgentMaker{resolver: resolver, out: io.Discard, person: func() *personSelection { return nil }}
	if err := alone.start(ctx, unnamed, "crew", orgPermanentAgent{Name: "scribe", Address: o.domain + "/scribe", Soul: "aweb-agent", Owner: &selection.ID}); refusalCode(err) != "permanent_agent_not_declared" || !strings.Contains(err.Error(), "the file isn't in Git") {
		t.Fatalf("without a terminal: %v", err)
	}

	// The same command again: no page and no second yes.
	before := len(requests)
	if again, err := run(); err == nil || strings.Contains(again, heldApproveURL) || h.approvals != 1 || len(requests) != before || identity().StableID != made.StableID {
		t.Fatalf("again: %q, %v, after %d yeses", again, err, h.approvals)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatal(err)
	}
	checkHeldAgentJoins(t, o, h, selection, resolvedHome(t, root), orgPermanentAgent{Name: name, Address: address})
}

// checkHeldAgentJoins has the agent in home accept its invitation to team crew,
// at a stand-in of the hosted service's acceptance: a run that stopped after it
// kept the request, and whose invitation is over since, is gone on with by a new
// one. Before the service says that it is over, the first attempt stands.
func checkHeldAgentJoins(t *testing.T, o hostedOrganization, h *heldPersonService, selection personlocal.Selection, home standinghome.Home, agent orgPermanentAgent) {
	t.Helper()
	ctx, resolver, teamID := t.Context(), o.stack.TXTResolver(), awid.BuildTeamID(o.domain, "crew")
	registry, err := registrysel.Client(resolver, o.pin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := standingregistry.CreateTeam(ctx, resolver, o.pin, o.domain, "crew", "", didOf(o.teamKey), o.key); err != nil {
		t.Fatal(err)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}

	// The service's answers to an accept, in turn; "admits" registers the
	// agent's certificate first.
	var base string
	var answers, accepted []string
	invites := []string{"41000000-0000-4000-8000-000000000001", "42000000-0000-4000-8000-000000000002"}
	const admission = "43000000-0000-4000-8000-000000000003"
	claim := func(asked map[string]any) map[string]any {
		return map[string]any{
			"invite_id": invites[len(h.mints)-1], "team_id": teamID, "server_url": base, "subject_id": identity.StableID, "subject_did_key": identity.DID,
			"creator_id": selection.ID, "subject_issuer_domain": selection.Domain, "subject_kind": "agent", "identity_scope": "global",
			"issuer_kind": "person", "issuer_did_key": h.person.Person.DIDKey, "issuer_certificate_id": "issuer-certificate", "issuer_did_aw": selection.ID,
			"alias_hint": agent.Name, "for_human": nil, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		}
	}
	h.minted = claim
	front := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		reply := func(status int, body any) {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(status)
			_ = json.NewEncoder(rw).Encode(body)
		}
		switch r.URL.Path {
		case "/api/v1/spawn/agent-invitations/inspect":
			open := claim(nil)
			open["status"] = "open"
			reply(http.StatusOK, open)
		case "/api/v1/spawn/agent-invitations/accept":
			next := answers[0]
			answers, accepted = answers[1:], append(accepted, invites[len(h.mints)-1])
			if next != "admits" {
				status := map[string]int{"invitation_expired": http.StatusGone, "commitment_mismatch": http.StatusConflict}[next]
				reply(status, map[string]any{"code": next})
				return
			}
			added, err := addTeamMember(ctx, teamAddMemberRequest{Team: "crew", Namespace: o.domain, Member: agent.Address}, resolver,
				func(context.Context, string, string) (teamController, ed25519.PrivateKey, func(), error) {
					return teamController{key: o.teamKey, pin: o.pin, registry: registry}, nil, func() {}, nil
				})
			if err != nil {
				t.Errorf("the service admits the agent: %v", err)
				reply(http.StatusInternalServerError, nil)
				return
			}
			certificate, err := registry.FetchTeamCertificate(ctx, o.pin, o.domain, "crew", added.CertificateID, key)
			if err != nil {
				t.Errorf("read the agent's certificate: %v", err)
			}
			header, err := awid.EncodeTeamCertificateHeader(certificate)
			if err != nil {
				t.Error(err)
			}
			reply(http.StatusOK, map[string]any{"status": "admitted", "invite_id": invites[len(h.mints)-1], "admission_id": admission, "certificate_id": added.CertificateID,
				"team_id": teamID, "server_url": base, "subject_id": identity.StableID, "subject_did_key": identity.DID, "identity_scope": "global",
				"name": agent.Name, "team_cert": header, "certificate_status": "active"})
		default:
			t.Errorf("a request with no answer: %s %s", r.Method, r.URL.Path)
			rw.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(front.Close)
	base = strings.Replace(front.URL, "127.0.0.1", "localhost", 1) + "/api"
	served := awid.NewTeamServerRecord(teamID, didOf(o.teamKey), base, time.Now().UTC())
	signature, err := awid.SignTeamServerRecord(o.teamKey, served)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.PublishTeamServerRecord(ctx, o.pin, o.domain, "crew", served, signature); err != nil {
		t.Fatal(err)
	}
	if _, _, err := registry.UpdateNamespaceDeliveryOrigin(ctx, o.domain, o.key, strings.TrimSuffix(base, "/api")); err != nil {
		t.Fatalf("deliver the organization's mail to the service: %v", err)
	}
	envelope, err := json.Marshal(map[string]any{"v": 1, "t": "aw_inv_" + strings.Repeat("a", 43), "a": base})
	if err != nil {
		t.Fatal(err)
	}
	h.mintToken = "aw_inv_v1_" + base64.RawURLEncoding.EncodeToString(envelope)
	h.memberships = map[string]string{teamID: "the person's certificate"}

	held, err := founderauth.OpenHeld(selection, resolver)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	poll := heldInvitePoll
	heldInvitePoll = 10 * time.Millisecond
	defer func() { heldInvitePoll = poll }()
	accept := globalAcceptRequest{file: standinghome.BesidePath(home.Root, heldInvitationFile), team: "crew", namespace: o.domain, name: agent.Name, service: base, subject: identity.StableID}
	admitted := func(next ...string) error {
		t.Helper()
		answers = next
		return heldAgentMaker{held: held, person: selection, resolver: resolver, show: io.Discard, poll: 10 * time.Millisecond}.admitted(ctx, home, agent, accept)
	}

	// The run that stops: its request is kept, and nothing was accepted.
	if err := admitted("commitment_mismatch"); refusalCode(err) != "commitment_mismatch" || len(h.mints) != 1 {
		t.Fatalf("the first attempt: %v, after %d invitations", err, len(h.mints))
	}
	// Not said to be over: the first attempt stands, and no other is asked for.
	if err := admitted("commitment_mismatch"); refusalCode(err) != "commitment_mismatch" || len(h.mints) != 1 {
		t.Fatalf("an invitation that isn't over: %v, after %d invitations", err, len(h.mints))
	}
	if err := admitted("invitation_expired", "admits"); err != nil || len(h.mints) != 2 {
		t.Fatalf("an invitation that is over: %v, after %d invitations", err, len(h.mints))
	}
	if want := []string{invites[0], invites[0], invites[0], invites[1]}; !slices.Equal(accepted, want) {
		t.Fatalf("accepted %v, want %v", accepted, want)
	}
	if _, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(home.Root, teamID); err != nil {
		t.Fatalf("the agent's certificate of the team isn't in its home: %v", err)
	}
	if _, err := os.Stat(standinghome.BesidePath(home.Root, "ended-admission-"+invites[0]+".json")); err != nil {
		t.Fatalf("the attempt that is over isn't kept: %v", err)
	}
}
