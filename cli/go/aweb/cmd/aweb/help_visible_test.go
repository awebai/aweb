package main

import (
	"bytes"
	"regexp"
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

// What help shows is said in the product spec's words (aweb-adyx.11.11, V2):
// none of the words its words table retires (namespace, controller, seat,
// standing; a certificate only as the spec's team certificate), and none of
// its "Words that go". The flag --controller-key keeps its name (renaming a
// flag changes behaviour), so only that name is left out. The commands that
// had one, `workspace connect` and `id namespace set-delivery-origin`, are
// `team connect` and `org set-delivery-origin` (V3).
func TestHelpSaysTheSpecsWords(t *testing.T) {
	retired := regexp.MustCompile(`(?i)\b(namespaces?|controllers?|seats?|standing|fleet|instances?|operators?|deployments?|messaging provider|oats|workspaces?)\b`)
	certificate := regexp.MustCompile(`(?i)\bcertificates?\b`)
	spec := regexp.MustCompile(`(?i)\bteam(?:'s)? certificate\b`)
	names := regexp.MustCompile(`--controller-key\b`)
	for _, path := range append([]string{""}, shownCommands...) {
		// An agent verb's help is the framework's (aweb hands it over); its
		// line on the root page is aweb's, and is read there.
		if _, verb := frameworkVerbs[path]; verb {
			continue
		}
		var out bytes.Buffer
		if exit := runCLI(append(strings.Fields(path), "--help"), &out, &out); exit != 0 {
			t.Fatalf("aweb %s --help: exit %d: %s", path, exit, out.String())
		}
		for _, line := range strings.Split(out.String(), "\n") {
			line = names.ReplaceAllString(line, "")
			if word := retired.FindString(line); word != "" {
				t.Errorf("aweb %s --help says %q: %s", path, word, strings.TrimSpace(line))
			}
			if len(certificate.FindAllString(line, -1)) > len(spec.FindAllString(line, -1)) {
				t.Errorf("aweb %s --help says certificate outside the team's: %s", path, strings.TrimSpace(line))
			}
		}
	}
}

// A person's team commands are under team, and an organization's under org
// (aweb-adyx.11.11, V3): `workspace connect` is `team connect`, and `id
// namespace set-delivery-origin` is `org set-delivery-origin`. The old paths
// are gone, with no alias: nothing released calls them.
func TestTeamAndOrgCommandsAreWhereAPersonLooks(t *testing.T) {
	for _, path := range []string{"team connect", "org set-delivery-origin"} {
		var out bytes.Buffer
		if exit := runCLI(append(strings.Fields(path), "--help"), &out, &out); exit != 0 || !strings.Contains(out.String(), "aweb "+path) {
			t.Errorf("aweb %s --help: exit %d: %s", path, exit, out.String())
		}
	}
	// An old path is refused however it is asked for: run, with --help, after
	// `aweb help`, and with a global flag before it. It is never taken for
	// its group's help.
	for _, path := range []string{"workspace connect", "id namespace set-delivery-origin"} {
		words := strings.Fields(path)
		for _, args := range [][]string{
			append(slices.Clone(words), "--team", "t"),
			append(slices.Clone(words), "--help"),
			append([]string{"help"}, words...),
			append([]string{"--identity-home", t.TempDir()}, append(slices.Clone(words), "--help")...),
			append([]string{"--identity-home", t.TempDir(), "help"}, words...),
			append([]string{"--json", "help"}, words...),
		} {
			var out bytes.Buffer
			if exit := runCLI(args, &out, &out); exit != 2 || !strings.Contains(out.String(), "unknown command") {
				t.Errorf("aweb %s: exit %d: %s", strings.Join(args, " "), exit, out.String())
			}
		}
	}
	// A group with no subcommand named, or with a flag's value after it, is
	// still its help.
	for _, args := range [][]string{{"team"}, {"team", "--help"}, {"help", "team"}, {"--identity-home", t.TempDir(), "team", "--help"}, {"--identity-home", t.TempDir(), "help", "team"}} {
		var out bytes.Buffer
		if exit := runCLI(args, &out, &out); exit != 0 || !strings.Contains(out.String(), "aweb team [command]") {
			t.Errorf("aweb %s: exit %d: %s", strings.Join(args, " "), exit, out.String())
		}
	}
}

// The refusal of a word a group does not have is JSON exactly when --json is
// given as a flag, wherever it is placed; a word "json", or anything after
// --, is not the flag.
func TestAnUnknownSubcommandIsJSONOnlyWithTheFlag(t *testing.T) {
	for _, c := range []struct {
		args []string
		json bool
	}{
		{[]string{"team", "typo", "--json"}, true},
		{[]string{"team", "--json", "typo"}, true},
		{[]string{"--json", "team", "typo"}, true},
		{[]string{"team", "typo"}, false},
		{[]string{"org", "json"}, false},
		{[]string{"team", "--", "json"}, false},
		{[]string{"team", "--json=TRUE", "typo"}, true},
		{[]string{"team", "--json=t", "typo"}, true},
		{[]string{"team", "--json=false", "typo"}, false},
		{[]string{"team", "--json=F", "typo"}, false},
	} {
		var stdout, stderr bytes.Buffer
		exit := runCLI(c.args, &stdout, &stderr)
		if exit != 2 {
			t.Errorf("aweb %s: exit %d: %s %s", strings.Join(c.args, " "), exit, stdout.String(), stderr.String())
			continue
		}
		isJSON := strings.HasPrefix(strings.TrimSpace(stdout.String()), "{") && stderr.Len() == 0
		isText := stdout.Len() == 0 && strings.Contains(stderr.String(), "unknown command")
		if c.json && !isJSON || !c.json && !isText {
			t.Errorf("aweb %s: want json %v: stdout %q stderr %q", strings.Join(c.args, " "), c.json, stdout.String(), stderr.String())
		}
	}
}

// A malformed --json value is the flag's own refusal, not an unknown
// command; and help is a verb of root alone: inside a group it is an
// unknown word like any other.
func TestHelpAndJSONAreReadAsCobraReadsThem(t *testing.T) {
	var out bytes.Buffer
	if exit := runCLI([]string{"team", "--json=maybe", "typo"}, &out, &out); exit == 0 || strings.Contains(out.String(), "unknown command") || !strings.Contains(out.String(), "maybe") {
		t.Errorf("a malformed --json: exit %d: %s", exit, out.String())
	}
	for _, args := range [][]string{{"team", "help", "connect"}, {"team", "help"}} {
		var out bytes.Buffer
		if exit := runCLI(args, &out, &out); exit != 2 || !strings.Contains(out.String(), `unknown command "help" for "aweb team"`) {
			t.Errorf("aweb %s: exit %d: %s", strings.Join(args, " "), exit, out.String())
		}
	}
	out.Reset()
	if exit := runCLI([]string{"help", "team", "connect"}, &out, &out); exit != 0 || !strings.Contains(out.String(), "aweb team connect") {
		t.Errorf("aweb help team connect: exit %d: %s", exit, out.String())
	}
}
