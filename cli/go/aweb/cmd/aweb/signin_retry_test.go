package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A sign-in refused for a code that is not 8 digits prints the command that
// signs in again: the same service, sign-in home and registry the person
// gave, each quoted, and an email that starts with a hyphen after "--".
// Pasted as printed, it reopens the same sign-in, which asks again for the
// code already emailed, and finishes (aweb-expert-reviewer's return of PR
// 564, item 1; the first-run analysis, J7).
func TestASignInRefusalPrintsTheExactRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	o := hostedFounderLoginOptions(t, w)
	home := filepath.Join(canonicalDir(t), "a home", "sign-in")
	const address = "-alice@example.test"

	run := func(input string, args ...string) (int, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		root := newRootCommand(&stdout, &stderr)
		root.SetIn(strings.NewReader(input))
		root.SetArgs(args)
		exit := 0
		if err := root.ExecuteContext(ctx); err != nil {
			exit = reportCommandError(root, root.OutOrStdout().(*trackedWriter), err, false)
		}
		return exit, stdout.String() + stderr.String()
	}

	exit, said := run("1234\n", "auth", "login", "--service", o.Origin, "--auth-home", home, "--registry", o.Registry, "--", address)
	want := "aweb auth login --service " + o.Origin + " --auth-home '" + home + "' --registry " + o.Registry + " -- " + address
	if exit == 0 || !strings.Contains(said, "That is not an 8-digit code. Check the email, then run this:\n\n  "+want+"\n") {
		t.Fatalf("a malformed code: exit %d, said\n%s\nwant the command %q", exit, said, want)
	}
	words, err := shellWords(strings.TrimPrefix(want, "aweb "))
	if err != nil {
		t.Fatal(err)
	}
	exit, said = run("68195342\n", words...)
	if exit != 0 || !strings.Contains(said, "We emailed a code to "+address+" earlier and it still works") {
		t.Fatalf("%s: exit %d, said\n%s", want, exit, said)
	}
}
