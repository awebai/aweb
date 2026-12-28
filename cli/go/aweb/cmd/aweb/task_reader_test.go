//go:build unix

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// taskReaderScript is a Task reader that runs script, a shell script.
func taskReaderScript(t *testing.T, script string) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tasks-of")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	return []string{path, "acme"}
}

// The reader's words come first, then the item and --json; it gets the listed
// environment only, and an answer with more than the client reads is read.
func TestReadTask(t *testing.T) {
	t.Setenv("OATS_INSTANCE", "builder-1")
	t.Setenv("TZ", "UTC")
	said := filepath.Join(t.TempDir(), "said")
	reader := taskReaderScript(t, `echo "$* $PWD ${OATS_INSTANCE-none} $TZ" > `+said+`
echo '{"kind":"task","name":"Fix the count","state":"waiting","waitsForPerson":true,"reason":"Your look","steps":[{"name":"Find it","state":"done"},{"name":"Mend it","state":"in_progress","info":null},{"name":"Show it","state":"in_progress"}],"more":1}'
`)
	reason := "Your look"
	want := &taskItem{Kind: "task", Name: "Fix the count", State: "waiting", WaitsForPerson: true, Reason: &reason}
	got, err := readTask(t.Context(), reader, "task-1")
	if err != nil || got == nil {
		t.Fatalf("readTask = %+v, %v; want %+v", got, err, want)
	}
	if step := got.step(); step == nil || *step != "Mend it" {
		t.Errorf("the step in progress = %v; want the first one, Mend it", step)
	}
	if got.Steps = nil; !reflect.DeepEqual(got, want) {
		t.Fatalf("readTask = %+v; want %+v", got, want)
	}
	if step := got.step(); step != nil {
		t.Errorf("the step of an item with none = %q", *step)
	}
	if ran, err := os.ReadFile(said); err != nil || string(ran) != "acme task-1 --json / none UTC\n" {
		t.Fatalf("the reader ran as %q, %v", ran, err)
	}
}

// Only exit 44 says that there is no such item. Every other failure, and an
// answer that the contract does not know, is an error: never an item's state.
func TestReadTaskThatGivesNoItem(t *testing.T) {
	if got, err := readTask(t.Context(), taskReaderScript(t, "echo 'no such item' >&2; exit 44\n"), "task-1"); got != nil || err != nil {
		t.Fatalf("no such item: %+v, %v; want nil, nil", got, err)
	}
	previous := taskReadTimeout
	t.Cleanup(func() { taskReadTimeout = previous })
	for name, c := range map[string]struct {
		script, want string
		timeout      time.Duration
	}{
		"it fails":           {script: "echo 'the graph is  down' >&2; echo more >&2; exit 1\n", want: "(exit status 1): the graph is down"},
		"it says no reason":  {script: "exit 3\n", want: "failed (exit status 3)"},
		"no JSON":            {script: "echo done\n", want: "cannot be read"},
		"nothing":            {script: "exit 0\n", want: "cannot be read"},
		"another kind":       {script: `echo '{"kind":"person","name":"Ana","state":"done"}'` + "\n", want: `none of task and project: "person"`},
		"no name":            {script: `echo '{"kind":"task","name":" ","state":"done"}'` + "\n", want: "no name"},
		"no state":           {script: `echo '{"kind":"task","name":"A"}'` + "\n", want: `none of todo, in_progress, waiting, done, dropped: ""`},
		"a state of its own": {script: `echo '{"kind":"task","name":"A","state":"inbox"}'` + "\n", want: `"inbox"`},
		"too long an answer": {script: "head -c 5000000 /dev/zero\n", want: "more than 4194304 bytes"},
		"no answer in time":  {script: "exec sleep 20\n", want: "did not answer within", timeout: 100 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			taskReadTimeout = previous
			if c.timeout != 0 {
				taskReadTimeout = c.timeout
			}
			got, err := readTask(t.Context(), taskReaderScript(t, c.script), "task-1")
			if got != nil || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("readTask = %+v, %v; want an error with %q", got, err, c.want)
			}
		})
	}
	if got, err := readTask(t.Context(), []string{filepath.Join(t.TempDir(), "not-there")}, "task-1"); got != nil || err == nil {
		t.Fatalf("a reader that is not there: %+v, %v; want an error", got, err)
	}
}

// The reader is the one that the organisation's file names. No file, or no
// key: there is no Task system. A file that is not valid is an error.
func TestTaskReaderOf(t *testing.T) {
	if reader, err := taskReaderOf(t.Context(), t.TempDir()); reader != nil || err != nil {
		t.Fatalf("no file: %v, %v; want none", reader, err)
	}
	o := newCoordinatorsOrg(t, "")
	if reader, err := taskReaderOf(t.Context(), o.folder); reader != nil || err != nil {
		t.Fatalf("no key: %v, %v; want none", reader, err)
	}
	o.nameTaskReader(t, []string{"tasks-of", "acme"})
	if reader, err := taskReaderOf(t.Context(), o.folder); err != nil || !reflect.DeepEqual(reader, []string{"tasks-of", "acme"}) {
		t.Fatalf("the key: %v, %v", reader, err)
	}
	o.answer(t, "definition", map[string]any{"valid": false, "problems": []any{map[string]any{"pointer": "/tasks", "line": 2, "message": "no"}}})
	if reader, err := taskReaderOf(t.Context(), o.folder); reader != nil || err == nil {
		t.Fatalf("a file that is not valid: %v, %v; want an error", reader, err)
	}
}

// nameTaskReader makes o's file name reader as its Task reader.
func (o coordinatorsOrg) nameTaskReader(t *testing.T, reader []string) {
	t.Helper()
	o.answer(t, "definition", map[string]any{"valid": true, "problems": []any{},
		"definition": map[string]any{"organization": "acme.com", "teams": []any{}, "taskReader": reader}})
}
