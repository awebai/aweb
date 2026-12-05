package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// inbound-mode is aw's (cli/go/cmd/aw/inbound_mode.go; TestAwInboundModeShow,
// TestAwInboundModeSetTeamAndContacts, TestAwInboundModeRejectsUnknownValue):
// a global identity reads and sets its own delivery policy, read back as the
// service retains it; a local identity's is not configurable and its set is
// the service's refusal; an unknown mode sends nothing.
func TestInboundModeShowsAndSetsAGlobalIdentitysOwnPolicy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newTeamWorld(t, ctx)
	pat, _, _ := registeredMember(t, ctx, w, "pat", "agent")
	alice, _, _ := member(t, ctx, w, "alice")
	mode := func(root string, args ...string) (awebRun, inboundModeOutput) {
		r := runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:1", nil,
			append([]string{"--identity-home", root, "--team", w.teamID, "inbound-mode", "--json"}, args...)...)
		var out inboundModeOutput
		if r.exit == 0 {
			if err := json.Unmarshal(r.stdout, &out); err != nil {
				t.Fatalf("inbound-mode stdout %q: %v", r.stdout, err)
			}
		}
		return r, out
	}
	if r, out := mode(pat.Root); r.exit != 0 || out.InboundMode != "open" || !out.Configurable || out.IdentityMode != "global" {
		t.Fatalf("pat's mode: exit %d %+v; stderr=%s", r.exit, out, r.stderr)
	}
	for _, value := range []string{"contacts-only", "team-and-contacts", "open"} {
		want := strings.ReplaceAll(value, "-", "_")
		if r, out := mode(pat.Root, value); r.exit != 0 || out.InboundMode != want {
			t.Fatalf("set %s: exit %d %+v; stdout=%s", value, r.exit, out, r.stdout)
		}
		if r, out := mode(pat.Root); r.exit != 0 || out.InboundMode != want {
			t.Fatalf("after set %s, read %+v", value, out)
		}
	}

	if r, out := mode(alice.Root); r.exit != 0 || out.Configurable {
		t.Fatalf("a local identity's mode: exit %d %+v", r.exit, out)
	}
	r, _ := mode(alice.Root, "contacts-only")
	var refused struct {
		Error struct {
			HTTPStatus int `json:"http_status"`
		} `json:"error"`
	}
	if r.exit != 2 || json.Unmarshal(r.stdout, &refused) != nil || refused.Error.HTTPStatus != 409 {
		t.Fatalf("a local identity's set: exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
	}

	server, requests := countingServer(t)
	if r := runAweb(t, ctx, bin, canonicalDir(t), server.URL, nil, "inbound-mode", "everyone", "--json"); r.exit != 2 ||
		!strings.Contains(string(r.stdout), "must be one of") {
		t.Fatalf("an unknown mode: exit %d; stdout=%s", r.exit, r.stdout)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("%d requests reached the server", got)
	}
}
