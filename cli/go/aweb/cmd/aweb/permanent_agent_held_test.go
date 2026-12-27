package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/registrysel"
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

	// The same command again: no page and no second yes.
	before := len(requests)
	if again, err := run(); err == nil || strings.Contains(again, heldApproveURL) || h.approvals != 1 || len(requests) != before || identity().StableID != made.StableID {
		t.Fatalf("again: %q, %v, after %d yeses", again, err, h.approvals)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatal(err)
	}
}
