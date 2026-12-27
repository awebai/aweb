package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/orgcreate"
)

// A machine nobody has sat at has no organisation's directory, and its
// owner's first start needs one (aweb-aein.27). The machine makes the one
// aweb team join leaves a person: in the home, named after the organisation,
// with the team offering the soul that ships with aweb. A later start in
// another team adds that team, while the file is still exactly what the
// machine wrote. A file the person has changed, by a character or by order
// alone, is theirs: it is never touched, and a team it does not list is
// refused in words that name the file and the team. A directory of another
// organisation is never used.
func TestAMachineMakesTheDirectoryItsOwnersAgentsStartIn(t *testing.T) {
	home := canonicalDir(t)
	t.Setenv("HOME", home)
	want := filepath.Join(home, "acme")
	file := filepath.Join(want, orgDefinitionFile)
	refused := func(teamID, code string) string {
		t.Helper()
		var not *refusal
		if directory, own, err := machineStartDirectory(teamID); !errors.As(err, &not) || not.code != code || own || directory != "" {
			t.Fatalf("%s: %q, %v, %v; want the refusal %s", teamID, directory, own, err, code)
		}
		return not.message
	}
	holds := func(what string, want []byte) {
		t.Helper()
		if held, err := os.ReadFile(file); err != nil || !bytes.Equal(held, want) {
			t.Fatalf("%s: the file is %q, %v; want %q", what, held, err, want)
		}
	}

	for _, teamID := range []string{"admin:acme.example", "Work_1:acme.example", "work", "work:"} {
		refused(teamID, codeMachineStartDirectory)
	}
	if _, err := os.Lstat(want); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused team left %s: %v", want, err)
	}

	one := orgcreate.TeamsDefinition("acme", "acme.example", "work")
	if !bytes.Equal(one, orgcreate.TeamDefinition("acme", "acme.example", "work")) {
		t.Fatalf("one team's definition is not team join's: %q", one)
	}
	for range 2 {
		if directory, own, err := machineStartDirectory("work:acme.example"); err != nil || !own || directory != want {
			t.Fatalf("the first team: %q, %v, %v; want %s, its own", directory, own, err, want)
		}
		holds("the first team", one)
	}
	if within, err := withinOrganisation(want); err != nil || !within {
		t.Fatalf("%s is not an organisation's directory: %v", want, err)
	}

	// Another team of the organisation is added to the machine's own file.
	two := orgcreate.TeamsDefinition("acme", "acme.example", "work", "ops")
	for _, teamID := range []string{"ops:acme.example", "work:acme.example"} {
		if directory, own, err := machineStartDirectory(teamID); err != nil || !own || directory != want {
			t.Fatalf("%s: %q, %v, %v", teamID, directory, own, err)
		}
		holds(teamID, two)
	}

	// The person's file: one character changed, and the same definition
	// with its lines in another order. A team it lists starts there; one it does not is
	// refused, and the file stays as it is.
	// The admin team's line moved below the others: the same definition,
	// and not the machine's bytes. (Two team lines swapped are what the
	// machine writes when the teams come in the other order, so that file is
	// its own.)
	reordered := bytes.Replace(two, []byte("  admin: {}\n  work: {souls: [aweb-agent]}\n  ops: {souls: [aweb-agent]}\n"), []byte("  work: {souls: [aweb-agent]}\n  ops: {souls: [aweb-agent]}\n  admin: {}\n"), 1)
	changed := bytes.Replace(two, []byte("# acme\n"), []byte("# Acme\n"), 1)
	if bytes.Equal(reordered, two) || bytes.Equal(changed, two) {
		t.Fatal("the test's edits changed nothing")
	}
	for _, theirs := range [][]byte{changed, reordered} {
		if err := os.WriteFile(file, theirs, 0o644); err != nil {
			t.Fatal(err)
		}
		if directory, own, err := machineStartDirectory("ops:acme.example"); err != nil || own || directory != want {
			t.Fatalf("a team the person's file lists: %q, %v, %v", directory, own, err)
		}
		said := refused("qa:acme.example", codeDefinitionTeamUnlisted)
		if !strings.Contains(said, file) || !strings.Contains(said, "qa") {
			t.Fatalf("the refusal names neither the file nor the team: %s", said)
		}
		// Another organisation whose name begins the same never starts here.
		refused("work:acme.other.example", codeMachineStartDirectory)
		holds("the person's file", theirs)
	}
}

// The file that org create writes is aweb's too while nobody has touched it: an
// agent of a second team, started from the browser, has its team added, and what
// the file says of reports stays. So it is with one that an aweb before
// 0.1.11 wrote. A person who has changed the line has made the file theirs.
func TestAMachineAddsATeamToTheFileOfOrgCreate(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	directory, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	directory = filepath.Join(directory, "acme")
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(directory, orgDefinitionFile)
	created := orgcreate.Definition("acme", "acme.example", true)
	older := orgcreate.TeamDefinition("acme", "acme.example", orgcreate.MainTeam)
	// 0.1.11's has the yes to the agents alone, and keeps it: nothing is added.
	generations := orgcreate.Generations(created)
	if len(generations) != 3 || !bytes.Equal(generations[2], older) || !bytes.Contains(generations[1], []byte("\n  report-agents: true\nteams:\n")) || bytes.Contains(generations[1], []byte("report-automations")) {
		t.Fatalf("the files of older awebs: %s", generations)
	}
	for _, held := range generations {
		if err := os.WriteFile(file, held, 0o644); err != nil {
			t.Fatal(err)
		}
		// Joining the team that it lists finds it, and leaves it.
		if err := writeStart(directory, older); err != nil {
			t.Errorf("a join of its own team: %v", err)
		}
		if at, own, err := machineStartDirectory("work:acme.example"); err != nil || !own || at != directory || !machineMadeDefinition(directory) {
			t.Fatalf("a second team: %q, %v, %v", at, own, err)
		}
		want := append(bytes.Clone(held), "  work: {souls: [aweb-agent]}\n"...)
		if now, err := os.ReadFile(file); err != nil || !bytes.Equal(now, want) {
			t.Fatalf("the file is\n%s, %v; want\n%s", now, err, want)
		}
	}
	theirs := bytes.Replace(created, []byte("report-agents: true"), []byte("report-agents: false"), 1)
	if err := os.WriteFile(file, theirs, 0o644); err != nil {
		t.Fatal(err)
	}
	var not *refusal
	if _, _, err := machineStartDirectory("work:acme.example"); !errors.As(err, &not) || not.code != codeDefinitionTeamUnlisted || machineMadeDefinition(directory) {
		t.Fatalf("a file that a person changed: %v", err)
	}
	if now, _ := os.ReadFile(file); !bytes.Equal(now, theirs) {
		t.Fatalf("it was written: %s", now)
	}
}

// The directory is one of its own in the home. A link there leads
// elsewhere, so nothing is made or written through it; and a definition
// that is a link is never the machine's to write, whatever it holds.
func TestAMachineNeverStartsItsOwnersAgentsThroughALink(t *testing.T) {
	home := canonicalDir(t)
	t.Setenv("HOME", home)
	elsewhere := canonicalDir(t)
	one := orgcreate.TeamsDefinition("acme", "acme.example", "work")
	outside := filepath.Join(elsewhere, orgDefinitionFile)
	refused := func(what, teamID, code string) {
		t.Helper()
		var not *refusal
		if directory, own, err := machineStartDirectory(teamID); !errors.As(err, &not) || not.code != code || own || directory != "" {
			t.Fatalf("%s: %q, %v, %v; want the refusal %s", what, directory, own, err, code)
		}
	}

	// ~/acme is a link to a directory that holds nothing, then to one that
	// holds a definition the machine would have written.
	if err := os.Symlink(elsewhere, filepath.Join(home, "acme")); err != nil {
		t.Fatal(err)
	}
	refused("a linked directory", "work:acme.example", codeMachineStartDirectory)
	if found, err := os.ReadDir(elsewhere); err != nil || len(found) != 0 {
		t.Fatalf("a definition was made through the link: %v, %v", found, err)
	}
	if err := os.WriteFile(outside, one, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, teamID := range []string{"work:acme.example", "ops:acme.example"} {
		refused("a linked directory with a definition", teamID, codeMachineStartDirectory)
	}

	// ~/acme is its own directory, and its definition is a link.
	if err := os.Remove(filepath.Join(home, "acme")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "acme"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, "acme", orgDefinitionFile)); err != nil {
		t.Fatal(err)
	}
	if directory, own, err := machineStartDirectory("work:acme.example"); err != nil || own || directory != filepath.Join(home, "acme") {
		t.Fatalf("a team the linked definition lists: %q, %v, %v", directory, own, err)
	}
	refused("a team the linked definition does not list", "ops:acme.example", codeDefinitionTeamUnlisted)
	if held, err := os.ReadFile(outside); err != nil || !bytes.Equal(held, one) {
		t.Fatalf("the definition outside the home was written: %q, %v", held, err)
	}
}
