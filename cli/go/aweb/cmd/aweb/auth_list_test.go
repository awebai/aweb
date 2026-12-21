package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// aweb auth list names the people signed in on this computer by email,
// says which one is in use, and gives the command that switches to the
// other (aweb-adyx.11.20, W12): "switch back to the one you used then" has
// something to work from. With nobody signed in it says so, and how to
// sign in, and is no error.
func TestAuthListNamesTheSignInsOnThisComputer(t *testing.T) {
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
	if exit != 0 || !strings.HasPrefix(out, "Nobody is signed in on this computer.\n") || !strings.Contains(out, "\n  aweb auth login EMAIL\n") {
		t.Fatalf("auth list with nobody signed in: exit %d\n%s%s", exit, out, errOut)
	}

	alice := signInHostedAs(t, ctx, w, "alice@example.test")
	bob := signInHostedAs(t, ctx, w, "bob@example.test")
	exit, out, errOut = run("auth", "list")
	if exit != 0 || errOut != "" {
		t.Fatalf("auth list: exit %d\n%s%s", exit, out, errOut)
	}
	want := "Signed in on this computer:\n  alice@example.test\n  bob@example.test (in use)\nTo switch to alice@example.test, run:\n\n  " + alice.SelectCommand() + "\n"
	if out != want || strings.Contains(out, "did:") {
		t.Fatalf("auth list printed\n%s\nwant\n%s", out, want)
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
		listed.SignIns[0].ID != alice.ID || listed.SignIns[0].InUse || listed.SignIns[1].ID != bob.ID || !listed.SignIns[1].InUse {
		t.Fatalf("auth list --json: exit %d, %s", exit, out)
	}
}
