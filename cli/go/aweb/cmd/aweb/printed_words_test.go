package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// awCommand is a string that names the old binary: `aw` followed by a word
// or a flag (a command of it, or it in prose), or `aw/` in a list of clients.
var awCommand = regexp.MustCompile("(^|[\\s`\"'(])aw( -{0,2}[a-z]|/[A-Za-z])")

// namesAwBinary says whether a printed string names the old binary.
func namesAwBinary(text string) bool {
	return awCommand.MatchString(text) && !namesTheFrozenAw[text]
}

// The guard finds the old binary in each spelling a message has used, and
// not in aweb's own names, paths or IDs.
func TestNamesAwBinarySpellings(t *testing.T) {
	for text, want := range map[string]bool{
		"run `aw id show`":                        true,
		"rerun aw wake status.":                   true,
		"ask them to upgrade aw/Pi/channel":       true,
		"run `aw --team backend:acme.com status`": true,
		"which aw does not know":                  true,
		"(aw init)":                               true,
		"run `aweb id show`":                      false,
		"restore .aw/encryption-keys":             false,
		"did:aw:2scGaqEApEeZHVHxWuMG3aeQR8rz":     false,
		"aw_command_1234":                         false,
		"it names the frozen aw broker's store":   false,
	} {
		if got := namesAwBinary(text); got != want {
			t.Errorf("namesAwBinary(%q) = %v, want %v", text, got, want)
		}
	}
}

// namesTheFrozenAw are the strings that name the frozen aw on purpose: a
// store of its broker, which this client refuses to use.
var namesTheFrozenAw = map[string]bool{
	"it names the frozen aw broker's store": true,
}

// Every message that the aweb binary can print names aweb's commands: a
// string in its source that names `aw` sends a customer to a binary they do
// not have (aweb-aejc).
func TestNoPrintedStringNamesTheAwBinary(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	files := token.NewFileSet()
	var found []string
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		parsed, err := parser.ParseFile(files, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			literal, ok := node.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			text, err := strconv.Unquote(literal.Value)
			if err == nil && namesAwBinary(text) {
				position := files.Position(literal.Pos())
				rel, _ := filepath.Rel(root, position.Filename)
				found = append(found, rel+":"+strconv.Itoa(position.Line)+": "+text)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) > 0 {
		t.Fatalf("%d printed strings name the aw binary, where the binary is aweb:\n%s", len(found), strings.Join(found, "\n"))
	}
}
