package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// confirmManifest is sessionManifest with a confirm action declared as
// Secrets declares its own (docs/vectors/owner-act-delivery-v1.json,
// session_actions_of_secrets), without terminal_output, which only a
// controlling terminal receives; and the same action with it.
func confirmManifest(t *testing.T, origin, humanOrigin string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(sessionManifest(t, origin, humanOrigin), &doc); err != nil {
		t.Fatal(err)
	}
	confirm := func(name string, terminal bool) map[string]any {
		action := map[string]any{
			"name": name, "description": "Confirm an approved change set.", "kind": "confirm", "role": "fixture.owner",
			"method": "POST", "path": "/installations/{installation_id}/change-sets/{change_id}/confirm", "body": map[string]any{"mode": "json"},
			"input_schema": map[string]any{
				"type": "object", "required": []any{"installation_id", "change_id"},
				"properties": map[string]any{"installation_id": map[string]any{"type": "string"}, "change_id": map[string]any{"type": "string"}},
			},
			"params": []any{map[string]any{"in": "path", "name": "installation_id"}, map[string]any{"in": "path", "name": "change_id"}},
			"completion": map[string]any{
				"read":  "change-set",
				"ready": map[string]any{"member": "can_confirm", "in": []any{true}},
				"done":  map[string]any{"member": "state", "in": []any{"applied"}},
				"stop": []any{
					map[string]any{"member": "state", "in": []any{"cancelled", "expired"}},
					map[string]any{"member": "approval_state", "in": []any{"rejected", "revoked", "expired"}},
				},
			},
		}
		if terminal {
			action["terminal_output"] = []any{"/runner_registrations/*/registration_code"}
		}
		return action
	}
	acts := doc["owner_acts"].(map[string]any)
	acts["session_actions"] = append(acts["session_actions"].([]any), confirm("confirm", false), confirm("confirm-with-codes", true))
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

// changeSet stands at the human origin for one change set's console routes,
// in the session the last handoff opened: GET reads its state, POST
// .../confirm applies it once it can be confirmed. Every request must be
// signed by the session's key for this origin, method, path and session,
// and a POST must carry the session's CSRF token.
type changeSet struct {
	app *handoffApp

	state     map[string]any
	confirms  int
	reads     int
	lost      string // "" answers a confirm; "applied" or "pending" loses its reply
	expireAt  int    // the read with this number answers console_session_required
	confirmed map[string]any
}

func (c *changeSet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a := c.app
	a.mu.Lock()
	defer a.mu.Unlock()
	payload, _ := base64.RawURLEncoding.DecodeString(r.Header.Get("X-Console-Signed-Payload"))
	signature, _ := base64.RawStdEncoding.DecodeString(r.Header.Get("X-Console-Signature"))
	public, err := awid.ExtractPublicKey(a.key)
	var signed map[string]any
	_ = json.Unmarshal(payload, &signed)
	if err != nil || r.Header.Get("X-Console-Key") != a.key || !ed25519.Verify(public, payload, signature) ||
		signed["aud"] != a.humanOrigin || signed["method"] != r.Method || signed["path"] != r.URL.RequestURI() || signed["session_id"] != "s1" ||
		(r.Method != http.MethodGet && r.Header.Get("X-CSRF-Token") != "csrf") {
		a.refuse(w, http.StatusUnauthorized, "console_session_required")
		return
	}
	if r.Method == http.MethodGet {
		c.reads++
		if c.reads == c.expireAt {
			a.refuse(w, http.StatusUnauthorized, "console_session_required")
			return
		}
		_ = json.NewEncoder(w).Encode(c.state)
		return
	}
	c.confirms++
	if c.state["can_confirm"] != true {
		a.refuse(w, http.StatusConflict, "change_not_confirmable")
		return
	}
	switch c.lost {
	case "applied":
		c.state = map[string]any{"state": "applied", "can_confirm": false, "approval_state": "approved"}
		w.WriteHeader(http.StatusBadGateway)
		return
	case "pending":
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	c.state = map[string]any{"state": "applied", "can_confirm": false, "approval_state": "approved"}
	_ = json.NewEncoder(w).Encode(c.confirmed)
}

// A role holder confirms a change set with aweb alone, on the real registry
// and server, in a session a handoff opened: the confirm is sent once when
// the change can be confirmed and never again, an applied change is not
// confirmed again, a stopped one refuses with its state, a lost reply is
// read and never answered by a second confirm, and a refused session is
// renewed once.
func TestAHolderConfirmsAChangeSetOnTheRealStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newRoleHolderWorld(t, ctx, func(origin, humanOrigin string) []byte { return confirmManifest(t, origin, humanOrigin) })
	scope := map[string]any{"installation_id": w.installationID, "role": "fixture.owner", "principal": w.principal}
	w.app.purpose, w.app.scope = "session", scope
	w.app.answer = map[string]any{
		"purpose": "session", "session_id": "s1", "csrf_token": "csrf", "scope": scope,
		"expires_at": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
	}
	change := &changeSet{app: w.app}
	w.human.Handle("/installations/", change)
	run := func(action string) (commandRun, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := runCLI([]string{"app", "human", "fixture", action, "--change_id", "c1",
			"--app-home", w.owner.Root, "--team", w.teamID, "--human", w.principal, "--human-domain", w.person.Domain, "--json"}, &stdout, &stderr)
		var refused struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(stdout.Bytes(), &refused)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}, refused.Error.Code
	}
	given := func(state map[string]any, lost string, expireAt int) {
		w.app.mu.Lock()
		defer w.app.mu.Unlock()
		change.state, change.lost, change.expireAt, change.confirms, change.reads = state, lost, expireAt, 0, 0
		change.confirmed = map[string]any{"change_id": "c1", "state": "applied"}
	}
	confirms := func() int {
		w.app.mu.Lock()
		defer w.app.mu.Unlock()
		return change.confirms
	}
	ready := map[string]any{"state": "approved", "can_confirm": true, "approval_state": "approved"}

	// A change that can be confirmed is confirmed once, and the app's answer
	// is the command's.
	given(ready, "", 0)
	out, _ := run("confirm")
	var answer map[string]any
	if err := json.Unmarshal(out.stdout, &answer); out.exit != 0 || err != nil || answer["state"] != "applied" || confirms() != 1 {
		t.Fatalf("confirm: exit %d, %d confirms (the app refused %q)\n%s\n%s", out.exit, confirms(), w.app.refusal, out.stdout, out.stderr)
	}

	// An applied change is not confirmed again.
	given(map[string]any{"state": "applied", "can_confirm": false, "approval_state": "approved"}, "", 0)
	if out, _ := run("confirm"); out.exit != 0 || !strings.Contains(string(out.stderr), "confirm_already_applied") || confirms() != 0 {
		t.Fatalf("an applied change: exit %d, %d confirms\n%s\n%s", out.exit, confirms(), out.stdout, out.stderr)
	}

	// A stopped change refuses with the state that stopped it.
	given(map[string]any{"state": "approved", "can_confirm": false, "approval_state": "rejected"}, "", 0)
	if out, code := run("confirm"); code != "confirm_stopped" || !strings.Contains(string(out.stdout), `approval_state=\"rejected\"`) || confirms() != 0 {
		t.Fatalf("a stopped change: code %q, %d confirms\n%s", code, confirms(), out.stdout)
	}

	// A lost reply is read, never answered by a second confirm: applied, the
	// result is said lost; not applied, the confirm is said not applied.
	given(ready, "applied", 0)
	if out, code := run("confirm"); code != "confirm_result_lost" || confirms() != 1 {
		t.Fatalf("a lost reply, applied: code %q, %d confirms\n%s", code, confirms(), out.stdout)
	}
	given(ready, "pending", 0)
	if out, code := run("confirm"); code != "confirm_not_applied" || confirms() != 1 {
		t.Fatalf("a lost reply, not applied: code %q, %d confirms\n%s", code, confirms(), out.stdout)
	}

	// A session the app refuses is renewed once, with a second handoff, and
	// the confirm still goes once.
	starts := len(w.app.starts)
	given(ready, "", 1)
	if out, _ := run("confirm"); out.exit != 0 || confirms() != 1 || len(w.app.starts) != starts+2 {
		t.Fatalf("a renewed session: exit %d, %d confirms, %d starts\n%s\n%s", out.exit, confirms(), len(w.app.starts)-starts, out.stdout, out.stderr)
	}

	// A confirm whose answer holds one-time codes needs a controlling
	// terminal, and without one starts nothing.
	previousTerminal := terminalAttached
	terminalAttached = func() bool { return false }
	t.Cleanup(func() { terminalAttached = previousTerminal })
	starts = len(w.app.starts)
	given(ready, "", 0)
	if _, code := run("confirm-with-codes"); code != "protected_output_unavailable" || confirms() != 0 || len(w.app.starts) != starts {
		t.Fatalf("terminal-only output without a terminal: code %q, %d confirms, %d starts", code, confirms(), len(w.app.starts)-starts)
	}
}
