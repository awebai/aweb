package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The organisation's Task reader (docs/task-reader.md): the one command that
// its aweb-org.yaml names (`tasks: { reader: [...] }`), which says how an item
// of its Task system is now. aweb knows no Task system itself.

const (
	// taskNotFoundExit is the exit status with which a reader says that its
	// Task system has no such item. Every other status than 0 is a read that
	// failed.
	taskNotFoundExit = 44
	// taskAnswerMax is the longest answer of a reader, in bytes.
	taskAnswerMax = 4 << 20
	// taskFailureMax is how much of a failed reader's stderr is read.
	taskFailureMax = 2000

	// nameMax and stepNameMax are the longest name or reason, and the longest
	// name of a step, that a caller takes, in characters (docs/task-reader.md,
	// "The answer"): a card goes into an agent's prompt.
	nameMax     = 200
	stepNameMax = 120

	taskInProgress = "in_progress"
)

// taskStates are the states of an item.
var taskStates = []string{"todo", taskInProgress, "waiting", "done", "dropped"}

// taskReadTimeout is how long a reader may take; tests may set it.
var taskReadTimeout = 15 * time.Second

// taskReaderEnvironment is all that a reader gets of the caller's environment,
// so that it answers an agent and the app alike.
var taskReaderEnvironment = []string{"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "XDG_RUNTIME_DIR", "SSH_AUTH_SOCK"}

// taskItem is what the client reads of a reader's answer. The rest of the
// contract (the items in an item, the detail of a step) is the app's to read.
type taskItem struct {
	Kind           string  `json:"kind"`
	Name           string  `json:"name"`
	State          string  `json:"state"`
	WaitsForPerson bool    `json:"waitsForPerson"`
	Reason         *string `json:"reason"`
	Steps          []struct {
		Name  string `json:"name"`
		State string `json:"state"`
	} `json:"steps"`
}

// step is the name of the item's first step in progress, or nil.
func (i *taskItem) step() *string {
	for _, step := range i.Steps {
		if name := cutText(strings.TrimSpace(step.Name), stepNameMax); step.State == taskInProgress && name != "" {
			return &name
		}
	}
	return nil
}

// organisationOf is the organisation's file of folder, or nil when folder
// holds none.
func organisationOf(ctx context.Context, folder string) (*orgDefinition, error) {
	if _, err := os.Stat(filepath.Join(folder, orgDefinitionFile)); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return (&coordinator{folder: folder}).definition(ctx)
}

// taskReaderOf is the Task reader that the organisation of folder names, or
// nil: folder holds no aweb-org.yaml, or the file names none.
func taskReaderOf(ctx context.Context, folder string) ([]string, error) {
	definition, err := organisationOf(ctx, folder)
	if err != nil || definition == nil {
		return nil, err
	}
	return definition.TaskReader, nil
}

// readTask runs `<reader> <item> --json` and gives the item, or nil when the
// Task system has no such item. An error is a read that failed: it says
// nothing of the item.
func readTask(ctx context.Context, reader []string, item string) (*taskItem, error) {
	ctx, cancel := context.WithTimeout(ctx, taskReadTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, reader[0], append(slices.Clone(reader[1:]), item, "--json")...)
	cmd.Dir = string(filepath.Separator)
	cmd.Env = []string{}
	for _, name := range taskReaderEnvironment {
		if value, ok := os.LookupEnv(name); ok {
			cmd.Env = append(cmd.Env, name+"="+value)
		}
	}
	stdout, stderr := &headBuffer{max: taskAnswerMax}, &headBuffer{max: taskFailureMax}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// When the time limit kills it, a process that it started and that still
	// holds its output does not hold the read.
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	var exited *exec.ExitError
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return nil, fmt.Errorf("the Task reader did not answer within %s", taskReadTimeout)
	case errors.As(err, &exited) && exited.ExitCode() == taskNotFoundExit:
		return nil, nil
	case err != nil:
		said, _, _ := strings.Cut(strings.TrimSpace(stderr.head.String()), "\n")
		return nil, errors.New(strings.TrimSuffix(fmt.Sprintf("the Task reader failed (%v): %s", err, oneLineError(errors.New(said))), ": "))
	case stdout.cut:
		return nil, fmt.Errorf("the Task reader answered more than %d bytes", taskAnswerMax)
	}
	return taskItemOf(stdout.head.Bytes())
}

// taskItemOf reads a reader's answer. An answer that the contract does not
// know is a read that failed.
func taskItemOf(answer []byte) (*taskItem, error) {
	var item taskItem
	if err := json.Unmarshal(answer, &item); err != nil {
		return nil, fmt.Errorf("the Task reader's answer cannot be read: %w", err)
	}
	switch {
	case item.Kind != "task" && item.Kind != "project":
		return nil, fmt.Errorf("the Task reader answered with a kind that is none of task and project: %q", item.Kind)
	case strings.TrimSpace(item.Name) == "":
		return nil, errors.New("the Task reader answered with no name")
	case !slices.Contains(taskStates, item.State):
		return nil, fmt.Errorf("the Task reader answered with a state that is none of %s: %q", strings.Join(taskStates, ", "), item.State)
	}
	item.Name = cutText(item.Name, nameMax)
	if item.Reason != nil {
		*item.Reason = cutText(*item.Reason, nameMax)
	}
	return &item, nil
}

// cutText is text, or its start and `…`, at most most characters.
func cutText(text string, most int) string {
	said := []rune(text)
	if len(said) <= most {
		return text
	}
	return strings.TrimSpace(string(said[:most-1])) + "…"
}

// headBuffer keeps the first max bytes that are written to it, takes the
// rest, and says that it was cut. It is no bytes.Buffer: that one's ReadFrom
// would take an answer past Write, and so past max.
type headBuffer struct {
	head bytes.Buffer
	max  int
	cut  bool
}

func (b *headBuffer) Write(p []byte) (int, error) {
	kept := p
	if room := b.max - b.head.Len(); len(p) > room {
		b.cut, kept = true, p[:room]
	}
	b.head.Write(kept)
	return len(p), nil
}
