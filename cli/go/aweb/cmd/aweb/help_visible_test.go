package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// Help shows a person what they use: the commands the install guides
// (docs/native-aweb-install.md, own-domain-install.md, own-servers-install.md)
// and the product spec's Appendix H, what people use it for, name. Every
// other command is plumbing, hidden from help and still run as before
// (aweb-adyx.11.11, V1).
func TestHelpShowsWhatAPersonUses(t *testing.T) {
	root := newRootCommand(&bytes.Buffer{}, &bytes.Buffer{})
	var shown []string
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		for _, child := range cmd.Commands() {
			if !child.IsAvailableCommand() || child.Name() == "completion" {
				continue
			}
			shown = append(shown, strings.TrimPrefix(child.CommandPath(), "aweb "))
			walk(child)
		}
	}
	walk(root)
	slices.Sort(shown)
	want := slices.Clone(shownCommands)
	slices.Sort(want)
	if !slices.Equal(shown, want) {
		t.Fatalf("help shows:\n%s\nwant:\n%s", strings.Join(shown, "\n"), strings.Join(want, "\n"))
	}

	// Hidden is not removed: a hidden command and its help still run.
	for _, args := range [][]string{{"id", "team", "list"}, {"mail", "sync"}} {
		var out bytes.Buffer
		if exit := runCLI(append(args, "--help"), &out, &out); exit != 0 || !strings.Contains(out.String(), "Usage:") {
			t.Fatalf("a hidden command's help %v: exit %d: %s", args, exit, out.String())
		}
	}
	// auth list is how a person finds their sign-ins (aweb-adyx.11.20): the
	// auth help lists it.
	var auth bytes.Buffer
	if exit := runCLI([]string{"auth", "--help"}, &auth, &auth); exit != 0 || !strings.Contains(auth.String(), "\n  list ") {
		t.Fatalf("auth --help does not list list: exit %d: %s", exit, auth.String())
	}
	// machine remove is how a person frees a machine another person added
	// (aweb-adyx.11.20): the machine help lists it.
	var machine bytes.Buffer
	if exit := runCLI([]string{"machine", "--help"}, &machine, &machine); exit != 0 || !strings.Contains(machine.String(), "\n  remove ") {
		t.Fatalf("machine --help does not list remove: exit %d: %s", exit, machine.String())
	}
	// mail sync is a program's stream: a person's mail help does not list it.
	var mail bytes.Buffer
	if exit := runCLI([]string{"mail", "--help"}, &mail, &mail); exit != 0 || strings.Contains(mail.String(), "\n  sync ") {
		t.Fatalf("mail --help lists sync: exit %d: %s", exit, mail.String())
	}
}
