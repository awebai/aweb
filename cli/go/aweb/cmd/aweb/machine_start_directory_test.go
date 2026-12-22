package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/awebai/aw/aweb/internal/orgcreate"
)

// A machine nobody has sat at has no organisation's directory, and its
// owner's first start needs one (aweb-aein.27). The machine makes the one
// aweb team join leaves a person: in the home, named after the organisation,
// with the team offering the soul that ships with aweb. It is made once: a
// definition already there, the person's own included, is left exactly as it
// is, and a directory of another organisation is never used.
func TestAMachineMakesTheDirectoryItsOwnersAgentsStartIn(t *testing.T) {
	home := canonicalDir(t)
	t.Setenv("HOME", home)
	want := filepath.Join(home, "acme")
	file := filepath.Join(want, orgDefinitionFile)

	for _, teamID := range []string{"admin:acme.example", "Work_1:acme.example", "work", "work:"} {
		var not *refusal
		if directory, made, err := machineStartDirectory(teamID); !errors.As(err, &not) || not.code != codeMachineStartDirectory || made {
			t.Fatalf("%s: %q, %v, %v", teamID, directory, made, err)
		}
	}
	if _, err := os.Lstat(want); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused team left %s: %v", want, err)
	}

	directory, made, err := machineStartDirectory("work:acme.example")
	if err != nil || !made || directory != want {
		t.Fatalf("the first start: %q, %v, %v; want %s made", directory, made, err, want)
	}
	written, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(written, orgcreate.TeamDefinition("acme", "acme.example", "work")) {
		t.Fatalf("the definition it made: %s, %v", written, err)
	}
	if within, err := withinOrganisation(directory); err != nil || !within {
		t.Fatalf("%s is not an organisation's directory: %v", directory, err)
	}

	// Again, and for another team of the organisation, it is the same
	// directory, and the file is not touched: what its teams offer is the
	// file's to say.
	for _, teamID := range []string{"work:acme.example", "ops:acme.example"} {
		if directory, made, err := machineStartDirectory(teamID); err != nil || made || directory != want {
			t.Fatalf("%s again: %q, %v, %v", teamID, directory, made, err)
		}
	}
	// The person's own definition there is theirs.
	theirs := append(bytes.Clone(written), []byte("  ops: {souls: [aweb-agent]}\n")...)
	if err := os.WriteFile(file, theirs, 0o644); err != nil {
		t.Fatal(err)
	}
	if directory, made, err := machineStartDirectory("work:acme.example"); err != nil || made || directory != want {
		t.Fatalf("over the person's definition: %q, %v, %v", directory, made, err)
	}
	// Another organisation whose name begins the same never starts here.
	var not *refusal
	if directory, made, err := machineStartDirectory("work:acme.other.example"); !errors.As(err, &not) || not.code != codeMachineStartDirectory || made {
		t.Fatalf("another organisation: %q, %v, %v", directory, made, err)
	}
	if left, err := os.ReadFile(file); err != nil || !bytes.Equal(left, theirs) {
		t.Fatalf("the person's definition was changed: %s, %v", left, err)
	}
}
