package main

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// A command a home runs too is the signed-in person's only where nothing
// selects a home and they are at the terminal; everywhere else the home's
// own selection answers, as it does with nobody signed in.
func TestActingPersonIsTheSignedInOneWhereNoHomeIs(t *testing.T) {
	command := func() *cobra.Command {
		cmd := &cobra.Command{Use: "send"}
		var human, humanDomain string
		addPersonFlags(cmd, &human, &humanDomain, "Send")
		cmd.Flags().String("identity-home", "", "")
		return cmd
	}
	acts := func(t *testing.T, cmd *cobra.Command, want string) {
		t.Helper()
		p, err := actingPerson(cmd)
		got := ""
		if p != nil {
			got = p.ID
		}
		if err != nil || got != want {
			t.Fatalf("the acting person is %q, %v; want %q", got, err, want)
		}
	}
	for name, c := range map[string]struct {
		prepare func(t *testing.T, cmd *cobra.Command)
		want    string
	}{
		"nothing selected":      {func(*testing.T, *cobra.Command) {}, "did:aw:bob"},
		"an empty default home": {func(t *testing.T, _ *cobra.Command) { mkdir(t, standinghome.DefaultDirName) }, "did:aw:bob"},
		"an agent runtime":      {func(t *testing.T, _ *cobra.Command) { atTerminal(t, errors.New("inside an agent runtime")) }, ""},
		"a standing home here": {func(t *testing.T, _ *cobra.Command) {
			mkdir(t, standinghome.DefaultDirName)
			writeMarker(t, standinghome.DefaultDirName)
		}, ""},
		"in an agent's directory": {func(t *testing.T, _ *cobra.Command) {
			mkdir(t, standinghome.SeatDirName)
			writeMarker(t, standinghome.SeatDirName)
		}, ""},
		"an aw home here":          {func(t *testing.T, _ *cobra.Command) { mkdir(t, ".aw") }, ""},
		"an unrecognised one here": {func(t *testing.T, _ *cobra.Command) { mkdir(t, standinghome.DefaultDirName+"/other") }, ""},
		"a home in the environment": {func(t *testing.T, _ *cobra.Command) {
			t.Setenv(standinghome.EnvVar, t.TempDir())
		}, ""},
		"an inherited aw home": {func(t *testing.T, _ *cobra.Command) { t.Setenv("AWEB_IDENTITY_HOME", t.TempDir()) }, ""},
		"a home by flag": {func(t *testing.T, cmd *cobra.Command) {
			if err := cmd.Flags().Set("identity-home", t.TempDir()); err != nil {
				t.Fatal(err)
			}
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			signedIn(t, "bob@example.com")
			t.Chdir(t.TempDir())
			cmd := command()
			c.prepare(t, cmd)
			acts(t, cmd, c.want)
		})
	}
	t.Run("nobody signed in", func(t *testing.T) {
		hostedJoinHome(t)
		noHomeSelected(t)
		atTerminal(t, nil)
		t.Chdir(t.TempDir())
		if _, err := personlocal.Selected(); !errors.Is(err, personlocal.ErrNoSelection) {
			t.Fatal(err)
		}
		acts(t, command(), "")
	})
	// A command that takes no person is never theirs.
	t.Run("chat", func(t *testing.T) {
		signedIn(t, "bob@example.com")
		t.Chdir(t.TempDir())
		acts(t, &cobra.Command{Use: "chat"}, "")
	})
}

// In an agent runtime with no home, mail never becomes the person's: it is
// refused, and the person signed in here is told there is no agent in this
// directory (first_error_test.go), as at a terminal.
func TestMailInAnAgentRuntimeHasNoPerson(t *testing.T) {
	signedIn(t, "bob@example.com")
	atTerminal(t, errors.New("inside an agent runtime"))
	t.Setenv("CLAUDECODE", "1")
	t.Chdir(t.TempDir())
	for _, args := range [][]string{
		{"mail", "inbox"},
		{"mail", "send", "--to", "seat", "--subject", "hi", "--body", "hello"},
		{"team", "connect", "--service", "https://service.example.test", "--team", "work:example.test"},
	} {
		var out, errOut bytes.Buffer
		if exit := runCLI(args, &out, &errOut); exit == 0 || !strings.Contains(out.String()+errOut.String(), "there is no agent in this directory") {
			t.Fatalf("%v: exit %d: %s%s", args, exit, out.String(), errOut.String())
		}
	}
}

func mkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

func writeMarker(t *testing.T, root string) {
	t.Helper()
	if err := standinghome.WriteMarker(root); err != nil {
		t.Fatal(err)
	}
}
