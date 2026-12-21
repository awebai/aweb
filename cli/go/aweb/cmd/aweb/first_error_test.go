package main

import (
	"bytes"
	"errors"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"path/filepath"
	"strings"
	"testing"
)

// A new person's first command, in a directory with no home and with nobody
// signed in on this machine, says how to sign in (aweb-adyx.11.11). A home
// named explicitly, or an agent runtime, which signs in by no email, keeps
// saying which home has no identity.
func TestAnEmptyHomeSaysHowToSignIn(t *testing.T) {
	commands := [][]string{
		{"mail", "inbox"},
		{"mail", "threads"},
		{"chat", "pending"},
		{"contacts", "list"},
		{"who"},
		{"workspace", "status"},
		{"id", "team", "list"},
	}
	run := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if exit := runCLI(args, &out, &errOut); exit == 0 {
			t.Fatalf("%v succeeded: %s%s", args, out.String(), errOut.String())
		}
		return out.String() + errOut.String()
	}
	fresh := func(t *testing.T) {
		t.Helper()
		t.Setenv("HOME", t.TempDir())
		noHomeSelected(t)
		t.Chdir(t.TempDir())
	}

	t.Run("nobody signed in", func(t *testing.T) {
		fresh(t)
		for _, args := range commands {
			got := run(args...)
			if !strings.Contains(got, notSignedIn) || strings.Contains(got, "standing") {
				t.Fatalf("%v: %q, want only %q", args, got, notSignedIn)
			}
		}
	})
	// Signed in, in a directory with no agent, the person is told there is
	// no agent here and what to type next (aweb-adyx.11.18), whether or not
	// they act at a terminal: a command a person runs as themselves never
	// gets here.
	t.Run("signed in, no agent here", func(t *testing.T) {
		fresh(t)
		signedIn(t, "pat@example.test")
		atTerminal(t, errors.New("no terminal"))
		for _, args := range commands {
			if args[0] == "who" {
				continue // who answers for the signed-in person
			}
			got := run(args...)
			if !strings.Contains(got, "if you have no organization yet, make one with: aweb org create <name>") || !strings.Contains(got, "aweb machine add") ||
				strings.Contains(got, "standing") || strings.Contains(got, notSignedIn) {
				t.Fatalf("%v: %q", args, got)
			}
		}
	})
	// An own-domain founder has an organization already: they are told to
	// add the machine and start an agent, never to create a hosted one.
	t.Run("signed in as a founder, no agent here", func(t *testing.T) {
		fresh(t)
		home, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		if err := personlocal.Select(personlocal.Selection{Version: 1, Kind: "founder", ID: "did:aw:founder", Domain: "acme.example",
			Home: filepath.Join(home, "founder"), Registry: "https://registry.example.test"}); err != nil {
			t.Fatal(err)
		}
		atTerminal(t, errors.New("no terminal"))
		got := run("mail", "inbox")
		if !strings.Contains(got, "aweb machine add") || !strings.Contains(got, "aweb spawn aweb-agent") || strings.Contains(got, "org create") || strings.Contains(got, "standing") {
			t.Fatalf("a founder is told %q", got)
		}
	})
	t.Run("a home named explicitly", func(t *testing.T) {
		fresh(t)
		empty := t.TempDir()
		for _, args := range commands {
			got := run(append([]string{"--identity-home", empty}, args...)...)
			if !strings.Contains(got, "no standing identity at ") || strings.Contains(got, notSignedIn) {
				t.Fatalf("%v with --identity-home: %q", args, got)
			}
		}
	})
	// Run from inside an agent runtime, as a person's own agent session runs
	// it, a selected person is told the same (aweb-adyx.11.19, item 7, from
	// the coordinator's run on a machine whose founder is selected).
	t.Run("an agent runtime, a person selected, no agent here", func(t *testing.T) {
		fresh(t)
		home, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		if err := personlocal.Select(personlocal.Selection{Version: 1, Kind: "founder", ID: "did:aw:founder", Domain: "acme.example",
			Home: filepath.Join(home, "founder"), Registry: "https://registry.example.test"}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CLAUDECODE", "1")
		got := run("mail", "inbox")
		if !strings.Contains(got, "there is no agent in this directory") || !strings.Contains(got, "aweb machine add") || strings.Contains(got, "standing") {
			t.Fatalf("in an agent runtime, a founder is told %q", got)
		}
	})
	t.Run("an agent runtime", func(t *testing.T) {
		fresh(t)
		t.Setenv("CLAUDECODE", "1")
		for _, args := range commands {
			got := run(args...)
			if !strings.Contains(got, "no standing identity at ") || strings.Contains(got, notSignedIn) {
				t.Fatalf("%v in an agent runtime: %q", args, got)
			}
		}
	})
}
