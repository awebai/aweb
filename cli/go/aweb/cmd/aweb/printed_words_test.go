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

// awCommand is a string that names `aw` followed by a word: a command of
// the old binary, or the old binary in prose.
var awCommand = regexp.MustCompile("(^|[\\s`\"'(])aw [a-z]")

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
			if err == nil && awCommand.MatchString(text) && !namesTheFrozenAw[text] {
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
