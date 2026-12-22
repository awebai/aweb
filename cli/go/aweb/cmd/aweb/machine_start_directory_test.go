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

	// The person's file: one character changed, and the same lines in
	// another order. A team it lists starts there; one it does not is
	// refused, and the file stays as it is.
	reordered := bytes.Replace(two, []byte("  work: {souls: [aweb-agent]}\n  ops: {souls: [aweb-agent]}\n"), []byte("  ops: {souls: [aweb-agent]}\n  work: {souls: [aweb-agent]}\n"), 1)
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

// aweb org applied reads the working directory's organization key alone,
// and says which of the two is missing: the file, or the key.
func TestTheWorkingOrganizationIsTheDefinitionsKey(t *testing.T) {
	t.Chdir(canonicalDir(t))
	if _, err := workingOrganization(); err == nil || !strings.Contains(err.Error(), "needs a domain, or "+orgDefinitionFile) {
		t.Fatalf("with no file: %v", err)
	}
	for _, content := range []string{"teams: {admin: {}}\n", "organization: [\n"} {
		if err := os.WriteFile(orgDefinitionFile, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := workingOrganization(); err == nil || !strings.Contains(err.Error(), "names no organization") {
			t.Fatalf("%q: %v", content, err)
		}
	}
	if err := os.WriteFile(orgDefinitionFile, orgcreate.TeamDefinition("acme", "acme.example", "work"), 0o644); err != nil {
		t.Fatal(err)
	}
	if organization, err := workingOrganization(); err != nil || organization != "acme.example" {
		t.Fatalf("%q, %v", organization, err)
	}
}
