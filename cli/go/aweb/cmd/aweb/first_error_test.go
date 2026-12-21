package main

import (
	"bytes"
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
