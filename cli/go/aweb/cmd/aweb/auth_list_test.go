package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// aweb auth list names the people saved on this machine by email, says
// which one is in use, and gives the command that switches to the other
// (aweb-adyx.11.20, W12): "switch back to the one you used then" has
// something to work from. A sign-out keeps the person saved, so the list
// says saved, not signed in. With nobody saved it says so, and how to sign
// in, and is no error.
func TestAuthListNamesTheSignInsOnThisMachine(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		exit := runCLI(args, &stdout, &stderr)
		return exit, stdout.String(), stderr.String()
	}

	t.Setenv("HOME", canonicalDir(t))
	exit, out, errOut := run("auth", "list")
	if exit != 0 || !strings.HasPrefix(out, "Nobody has signed in on this machine yet.\n") || !strings.Contains(out, "\n  aweb auth login EMAIL\n") {
		t.Fatalf("auth list with nobody signed in: exit %d\n%s%s", exit, out, errOut)
	}

	alice := signInHostedAs(t, ctx, w, "alice@example.test")
	// bob has signed in and has no ID yet: he is listed, and in use, as alice is.
	bob := signInAccount(t, ctx, hostedLoginOptionsOf(t, w, "bob@example.test"))
	exit, out, errOut = run("auth", "list")
	if exit != 0 || errOut != "" {
		t.Fatalf("auth list: exit %d\n%s%s", exit, out, errOut)
	}
	want := "Saved on this machine:\n  alice@example.test\n  bob@example.test (in use)\nTo switch to alice@example.test, run:\n\n  " + alice.SelectCommand() + "\n"
	if out != want || strings.Contains(out, "did:") {
		t.Fatalf("auth list printed\n%s\nwant\n%s", out, want)
	}

	// Signed out, bob is still saved here, and still in use.
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	logout := strings.Fields(bob.SelectCommand())[3:]
	if exit, out, errOut := run(append([]string{"auth", "logout"}, logout...)...); exit != 0 {
		t.Fatalf("auth logout %v: exit %d\n%s%s", logout, exit, out, errOut)
	}
	if exit, out, errOut = run("auth", "list"); exit != 0 || out != want {
		t.Fatalf("auth list after bob signs out: exit %d\n%s%s\nwant\n%s", exit, out, errOut, want)
	}

	exit, out, _ = run("auth", "list", "--json")
	var listed struct {
		SignIns []struct {
			Address string `json:"address"`
			ID      string `json:"did_aw"`
			Domain  string `json:"domain"`
			InUse   bool   `json:"in_use"`
		} `json:"sign_ins"`
	}
	if exit != 0 || json.Unmarshal([]byte(out), &listed) != nil || len(listed.SignIns) != 2 ||
		listed.SignIns[0].ID != alice.ID || listed.SignIns[0].InUse || listed.SignIns[0].Domain != alice.Domain ||
		listed.SignIns[1].Address != "bob@example.test" || listed.SignIns[1].ID != "" || listed.SignIns[1].Domain != "" || !listed.SignIns[1].InUse {
		t.Fatalf("auth list --json: exit %d, %s", exit, out)
	}
}

// auth list's help says machine, the spec's word, as its answers do (Fable
// a39d244f).
func TestAuthListHelpSaysMachine(t *testing.T) {
	var out strings.Builder
	if exit := runCLI([]string{"auth", "list", "--help"}, &out, &out); exit != 0 ||
		!strings.Contains(out.String(), "List the people saved on this machine, and which one is in use") || strings.Contains(out.String(), "computer") {
		t.Fatalf("auth list --help: exit %d\n%s", exit, out.String())
	}
}
