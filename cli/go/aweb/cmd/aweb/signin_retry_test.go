package main

import (
	"bytes"
	"context"
	"io"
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
	if exit != 0 || !strings.Contains(said, "You're continuing your earlier sign-in for "+address+". No new code was requested.") {
		t.Fatalf("%s: exit %d, said\n%s", want, exit, said)
	}
}

// A sign-in whose input stays open, such as a terminal the person walked
// away from, stops at its --timeout, says so, and leaves the sign-in lock
// free: the rerun it prints asks for the same emailed code and finishes.
// Before, the read outlived the deadline and held the lock until killed.
func TestASignInWithNoCodeStopsAtItsTimeoutAndFreesTheLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	o := hostedFounderLoginOptions(t, w)
	home := filepath.Join(canonicalDir(t), "sign-in")
	const address = "alice@example.test"
	args := []string{"auth", "login", "--service", o.Origin, "--auth-home", home, "--registry", o.Registry}

	run := func(input io.Reader, args ...string) (int, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		root := newRootCommand(&stdout, &stderr)
		root.SetIn(input)
		root.SetArgs(args)
		exit := 0
		if err := root.ExecuteContext(ctx); err != nil {
			exit = reportCommandError(root, root.OutOrStdout().(*trackedWriter), err, false)
		}
		return exit, stdout.String() + stderr.String()
	}

	open, writer := io.Pipe()
	t.Cleanup(func() { writer.Close() })
	exit, said := run(open, append(args, "--timeout", "3s", address)...)
	if exit == 0 || !strings.Contains(said, "No code was entered before this command stopped waiting.") || !strings.Contains(said, "Run this:\n\n  aweb auth login ") {
		t.Fatalf("no code: exit %d, said\n%s", exit, said)
	}
	exit, said = run(strings.NewReader("68195342\n"), append(args, address)...)
	if exit != 0 || !strings.Contains(said, "You're continuing your earlier sign-in for "+address+". No new code was requested.") {
		t.Fatalf("the rerun: exit %d, said\n%s", exit, said)
	}
}
