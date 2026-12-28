package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// What a member's teammates can read of their computer is what the member's
// connect told the service. An agent's connect tells the computer's name and a
// person's tells nothing, and neither tells the folder. An older aweb told both
// for everybody: the next connect empties what it left, and until then status
// shows no teammate's folder.
func TestAConnectTellsTheServiceNoFolder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	var mu sync.Mutex
	var connects []map[string]any
	proxy := &idProxy{mount: "/api"}
	origin := eventsProxyServing(t, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/connect" {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			var told map[string]any
			if err := json.Unmarshal(plainBody(r, body), &told); err != nil {
				t.Errorf("a connect's body %q: %v", body, err)
			}
			mu.Lock()
			connects = append(connects, told)
			mu.Unlock()
		}
		proxy.serve(rw, r)
	})
	told := func(who string, want map[string]any) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(connects) != 1 || !reflect.DeepEqual(connects[0], want) {
			t.Fatalf("%s's connect told the service %v, want %v once", who, connects, want)
		}
		connects = nil
	}
	computer, err := os.Hostname()
	if err != nil || computer == "" {
		t.Fatalf("this computer's name: %q, %v", computer, err)
	}
	ofAgent, ofPerson := map[string]any{"hostname": computer}, map[string]any{}

	w := newPersonTeamWorldBehind(t, ctx, false, func(listener string) { proxy.backend = strings.TrimSuffix(listener, "/api") }, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	told("the agent", ofAgent)
	w.connected(t, ctx)
	told("the person", ofPerson)

	// held is what the service holds of the computer of the agent, or of the
	// person: its name and the folder.
	resolver := w.op.stack.TXTResolver()
	held := func(human string) string {
		t.Helper()
		return stackSQL(t, ctx, w.op.stack, `SELECT hostname || '|' || workspace_path FROM aweb.workspaces
			WHERE deleted_at IS NULL AND (alias = 'person') = :'human'::boolean;`, "human="+human)
	}
	stackSQL(t, ctx, w.op.stack, `UPDATE aweb.workspaces SET hostname = 'old-computer', workspace_path = '/srv/old/' || alias;`)
	for _, human := range []string{"true", "false"} {
		if left := held(human); !strings.HasPrefix(left, "old-computer|/srv/old/") {
			t.Fatalf("what the older connect left: %q", left)
		}
	}

	status := w.agentRun(t, "workspace", "status")
	var shown workspaceStatusOutput
	if err := json.Unmarshal(status.stdout, &shown); err != nil || status.exit != 0 {
		t.Fatalf("status: exit %d, %v: %s %s", status.exit, err, status.stdout, status.stderr)
	}
	if len(shown.Team) != 1 || shown.Team[0].Alias != "person" || derefString(shown.Team[0].Hostname) != "old-computer" {
		t.Fatalf("the roster %+v, want the person as the service holds them", shown.Team)
	}
	if text := formatWorkspaceStatus(shown); strings.Contains(string(status.stdout)+text, "/srv/old") {
		t.Fatalf("status shows a folder that the service holds: %s\n%s", status.stdout, text)
	}
	if folder := derefString(shown.Workspace.WorkspacePath); folder != w.agent {
		t.Fatalf("status shows the agent %q for its own folder, want %q", folder, w.agent)
	}

	if _, err := executeWorkspaceConnect(ctx, resolvedHome(t, w.agent), w.op.base, w.op.teamID, resolver); err != nil {
		t.Fatalf("the agent connects again: %v", err)
	}
	told("the agent", ofAgent)
	if left := held("false"); left != computer+"|" {
		t.Fatalf("after the agent's next connect the service holds %q, want the computer's name alone", left)
	}
	if _, err := executePersonConnect(ctx, w.atTerminal(new(int), &bytes.Buffer{}), w.op.base, "", resolver); err != nil {
		t.Fatalf("the person connects again: %v", err)
	}
	told("the person", ofPerson)
	if left := held("true"); left != "|" {
		t.Fatalf("after the person's next connect the service holds %q, want nothing", left)
	}
}
