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
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// sessionManifest is holderManifest with a read action and a stage action
// with a protected field, for fixture.owner.
func sessionManifest(t *testing.T, origin, humanOrigin string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(holderManifest(t, origin, humanOrigin), &doc); err != nil {
		t.Fatal(err)
	}
	doc["owner_acts"].(map[string]any)["session_actions"] = []any{map[string]any{
		"name": "change-set", "description": "Read a change set.", "kind": "read", "role": "fixture.owner",
		"method": "GET", "path": "/installations/{installation_id}/change-sets/{change_id}",
		"input_schema": map[string]any{
			"type": "object", "required": []any{"installation_id", "change_id"},
			"properties": map[string]any{"installation_id": map[string]any{"type": "string"}, "change_id": map[string]any{"type": "string"}},
		},
		"params": []any{map[string]any{"in": "path", "name": "installation_id"}, map[string]any{"in": "path", "name": "change_id"}},
	}, map[string]any{
		"name": "token", "description": "Stage a token typed at the terminal.", "kind": "stage", "role": "fixture.owner",
		"method": "POST", "path": "/installations/{installation_id}/tokens", "body": map[string]any{"mode": "json"},
		"input_schema": map[string]any{
			"type": "object", "required": []any{"installation_id", "value"},
			"properties": map[string]any{"installation_id": map[string]any{"type": "string"}, "value": map[string]any{"type": "string"}},
		},
		"params": []any{map[string]any{"in": "path", "name": "installation_id"}, map[string]any{"in": "body", "name": "value", "protected": true}},
	}}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

// session answers a request in the session s1 of the handoff's key, as the
// console does: only a request that key signed for this origin, method and
// path, in that session.
func (a *handoffApp) session(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	payload, _ := base64.RawURLEncoding.DecodeString(r.Header.Get("X-Console-Signed-Payload"))
	signature, _ := base64.RawStdEncoding.DecodeString(r.Header.Get("X-Console-Signature"))
	public, err := awid.ExtractPublicKey(a.key)
	var signed map[string]any
	_ = json.Unmarshal(payload, &signed)
	if err != nil || r.Header.Get("X-Console-Key") != a.key || !ed25519.Verify(public, payload, signature) ||
		signed["aud"] != a.humanOrigin || signed["method"] != r.Method || signed["path"] != r.URL.RequestURI() || signed["session_id"] != "s1" {
		a.refuse(w, http.StatusUnauthorized, "console_session_required")
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"state": "ready", "read": r.URL.Path})
}

// A role holder runs a session action with aweb alone, on the real registry
// and server: a person for themself, naming the home that installed the
// app, and a standing home for itself. The app's origins admit only a start
// the requester signed and requests the session's key signed.
func TestAHolderRunsASessionActionOnTheRealStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newRoleHolderWorld(t, ctx, func(origin, humanOrigin string) []byte { return sessionManifest(t, origin, humanOrigin) })
	w.human.HandleFunc("/installations/", w.app.session)
	sessionFor := func(principal string) {
		w.app.mu.Lock()
		defer w.app.mu.Unlock()
		scope := map[string]any{"installation_id": w.installationID, "role": "fixture.owner", "principal": principal}
		w.app.purpose, w.app.scope = "session", scope
		w.app.answer = map[string]any{
			"purpose": "session", "session_id": "s1", "csrf_token": "csrf", "scope": scope,
			"expires_at": time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
		}
	}
	run := func(args ...string) (commandRun, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		exit := runCLI(append([]string{"app", "human"}, args...), &stdout, &stderr)
		var refused struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(stdout.Bytes(), &refused)
		return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}, refused.Error.Code
	}
	read := "/installations/" + w.installationID + "/change-sets/c1"
	answered := func(out commandRun) {
		t.Helper()
		var answer map[string]any
		if err := json.Unmarshal(out.stdout, &answer); out.exit != 0 || err != nil || answer["state"] != "ready" || answer["read"] != read {
			t.Fatalf("the action: exit %d (the app refused %q)\nstdout: %s\nstderr: %s", out.exit, w.app.refusal, out.stdout, out.stderr)
		}
	}
	asPerson := []string{"--app-home", w.owner.Root, "--team", w.teamID, "--human", w.principal, "--human-domain", w.person.Domain, "--json"}

	// The person lists the app's actions and runs one in their own session.
	sessionFor(w.principal)
	listed, _ := run(append([]string{"fixture"}, asPerson...)...)
	if listed.exit != 0 || !strings.Contains(string(listed.stdout), "aweb app human fixture <action>") || !strings.Contains(string(listed.stdout), "change-set") {
		t.Fatalf("the actions listed: exit %d\n%s\n%s", listed.exit, listed.stdout, listed.stderr)
	}
	out, _ := run(append([]string{"fixture", "change-set", "--change_id", "c1"}, asPerson...)...)
	answered(out)
	if !strings.Contains(string(out.stderr), "start a session handoff at ") {
		t.Fatalf("the person was not shown what the start is for:\n%s", out.stderr)
	}

	// What the client refuses starts nothing.
	starts := len(w.app.starts)
	previousTerminal := terminalAttached
	terminalAttached = func() bool { return false }
	t.Cleanup(func() { terminalAttached = previousTerminal })
	for code, args := range map[string][]string{
		"session_action_unknown":      {"fixture", "none"},
		"installation_id_not_a_flag":  {"fixture", "change-set", "--change_id", "c1", "--installation_id", "other"},
		"protected_input_unavailable": {"fixture", "token", "--value", "typed-as-a-flag"},
	} {
		if out, got := run(append(args, asPerson...)...); out.exit == 0 || got != code {
			t.Fatalf("%v: exit %d code %q, want %s\n%s\n%s", args, out.exit, got, code, out.stdout, out.stderr)
		}
	}
	// A protected field is typed by a human at a terminal, and here is none.
	if out, got := run(append([]string{"fixture", "token"}, asPerson...)...); out.exit == 0 || got != "protected_input_unavailable" || !strings.Contains(string(out.stdout), "human at a") {
		t.Fatalf("a protected field without a terminal: exit %d code %q\n%s", out.exit, got, out.stdout)
	}
	if len(w.app.starts) != starts {
		t.Fatal("a refused request started a handoff")
	}

	// A session the app refuses to start is refused with the app's code.
	sessionFor("did:aw:2Zf4Lq8m3VYb9nKc5RjTs7Hd")
	if out, code := run(append([]string{"fixture", "change-set", "--change_id", "c1"}, asPerson...)...); out.exit == 0 || code != "handoff_scope_invalid" {
		t.Fatalf("a refused start: exit %d code %q\n%s\n%s", out.exit, code, out.stdout, out.stderr)
	}

	// The home that installed the app asks for itself, with its own key.
	owner, err := standinghome.LoadSignedService(w.owner, "")
	if err != nil {
		t.Fatal(err)
	}
	w.app.mu.Lock()
	w.app.requester = owner.Certificate
	w.app.mu.Unlock()
	sessionFor(owner.Identity.StableID)
	out, _ = run("--identity-home", w.owner.Root, "--json", "fixture", "change-set", "--change_id", "c1")
	answered(out)
}

// missingRequester is the requester_missing refusal for the app fixture.
const missingRequester = "this identity is not an agent certified directly by a human, so it cannot start a session for one; " +
	"run it as the holder yourself: aweb app human fixture --app-home <the home that installed the app>, " +
	"with --human and --human-domain or as the person signed in on this machine"

// An agent a human certified directly starts sessions for that human; any
// other identity is its own holder; an agent under anything
// else starts none (handoff-wire 1a).
func TestAnAgentAsksForTheHumanWhoCertifiedIt(t *testing.T) {
	link := func(kind, id, parentKind, parentID string) any {
		return map[string]any{"certificate": map[string]any{"kind": kind, "id": id, "parent": map[string]any{"kind": parentKind, "id": parentID}}}
	}
	chain := func(certificates ...any) map[string]any { return map[string]any{"certificates": certificates} }
	for name, tc := range map[string]struct {
		chain  map[string]any
		holder string
		code   string
	}{
		"no chain":             {nil, "did:aw:agent", ""},
		"a human":              {chain(link("human", "did:aw:agent", "namespace", "example.com")), "did:aw:agent", ""},
		"an agent of a human":  {chain(link("human", "did:aw:human", "namespace", "example.com"), link("agent", "did:aw:agent", "identity", "did:aw:human")), "did:aw:human", ""},
		"an agent of an agent": {chain(link("agent", "did:aw:parent", "identity", "did:aw:human"), link("agent", "did:aw:agent", "identity", "did:aw:parent")), "", "requester_missing"},
		"an agent alone":       {chain(link("agent", "did:aw:agent", "identity", "did:aw:human")), "", "requester_missing"},
		"another parent":       {chain(link("human", "did:aw:other", "namespace", "example.com"), link("agent", "did:aw:agent", "identity", "did:aw:human")), "", "requester_missing"},
	} {
		holder, err := holderFor("did:aw:agent", tc.chain, "fixture")
		if holder != tc.holder || errorCodeOf(err) != tc.code {
			t.Errorf("%s: holder %q err %v", name, holder, err)
		}
		if tc.code != "" && (err == nil || err.Error() != missingRequester) {
			t.Errorf("%s: the refusal says %v", name, err)
		}
	}
}
