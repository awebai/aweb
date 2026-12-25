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
	// A team named as the machine never names one: the person wrote that
	// line, however like the machine's own the rest is.
	named := bytes.Replace(two, []byte("  ops: {"), []byte("  personal_team: {"), 1)
	if bytes.Equal(named, two) {
		t.Fatal("the test's edit changed nothing")
	}
	if err := os.WriteFile(file, named, 0o644); err != nil {
		t.Fatal(err)
	}
	refused("qa:acme.example", codeDefinitionTeamUnlisted)
	holds("a file with a team the machine never names", named)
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
	// What the machine would not write, its status does not call its own.
	if machineMadeDefinition(filepath.Join(home, "acme")) {
		t.Fatal("a definition that is a link is said to be one this machine made")
	}
	if held, err := os.ReadFile(outside); err != nil || !bytes.Equal(held, one) {
		t.Fatalf("the definition outside the home was written: %q, %v", held, err)
	}
}
