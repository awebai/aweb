package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// What each agent of this computer does is the framework's to say, and asking
// it starts a program that looks at every agent. So the wake service looks at
// the files that change when a state does, and asks only then, and once a
// minute for what leaves no file: a session that died.

const (
	// stateLookEvery is how often the files are looked at.
	stateLookEvery = 2 * time.Second
	// stateAskedApart is the least time between two questions to the
	// framework, and stateAskedAnyway the longest.
	stateAskedApart  = 5 * time.Second
	stateAskedAnyway = time.Minute
	// stateAskLimit bounds one question.
	stateAskLimit = 30 * time.Second
	// stateReadFor is how long an answer of the framework counts. After it
	// the state is not known.
	stateReadFor = 2 * time.Minute
)

// stateHomeFiles are the files in an agent's home of which the framework
// writes at least one when the agent's state changes: its record, its turns,
// its log with the claims that somebody is needed, and what a start or a stop
// leaves. TestAStateThatChangesTouchesAWatchedFile holds the list to the
// framework.
var stateHomeFiles = []string{
	"instance.json",
	filepath.Join(".oats", "turn.json"),
	".oats-events.jsonl",
	".oats-start-pending.json",
	".oats-start-failed.json",
	".oats-start-exited",
	".oats-stop.json",
}

// claudeSessions is the directory, in a configuration folder of Claude Code,
// where each running Claude keeps whether it works, is idle or waits for a
// person, in a file that it writes when that changes. The framework reads it
// there (framework/lib/harness-prompt.mjs).
const claudeSessions = "sessions"

// agentRow is one agent as the framework's status lists it, with what tells
// its state.
type agentRow struct {
	Home     string  `json:"home"`
	Running  *bool   `json:"running"`
	Activity *string `json:"activity"`
	Waiting  *struct {
		Producer string `json:"producer"`
	} `json:"waitingOnYou"`
	// CannotHear is there while the agent cannot hear its mail: somebody has to
	// look at it, though it asks nothing.
	CannotHear *struct{} `json:"cannotHearMail"`
	SessionEnd string    `json:"sessionEnd"`
	LiveState  *string   `json:"liveState"`
	Launch     struct {
		Env   map[string]any `json:"env"`
		Hooks struct {
			Env map[string]any `json:"env"`
		} `json:"hooks"`
	} `json:"launch"`
}

// state is the agent's state in the words of docs/agent-state.md, and "" when
// the framework does not know it. That an agent runs and nothing says whether
// it works is not idle, though the framework's live state then reads so.
func (r agentRow) state() string {
	live := ""
	if r.LiveState != nil {
		live = *r.LiveState
	}
	switch {
	case (r.Running != nil && *r.Running || r.Activity != nil) && (r.Waiting != nil || r.CannotHear != nil):
		return "needs-you"
	case r.Activity != nil && (*r.Activity == "working" || *r.Activity == "idle"):
		return *r.Activity
	case r.Running != nil && *r.Running:
		return ""
	case r.SessionEnd == "lost":
		return "lost"
	case live == "failed" || live == "stopped":
		return live
	}
	return ""
}

// agentRows is every agent that the framework's status lists for the
// deployment of dir.
func agentRows(ctx context.Context, framework frameworkbundle.Framework, dir string) (found []agentRow, err error) {
	ctx, cancel := context.WithTimeout(ctx, stateAskLimit)
	defer cancel()
	stdout, _, exit, err := captureFramework(ctx, framework, dir, nil, "status", "--json")
	var status struct {
		Agents []struct {
			Instances []agentRow `json:"instances"`
		} `json:"agents"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(stdout, &status); err != nil {
		return nil, fmt.Errorf("its answer (exit %d) does not read: %w", exit, err)
	}
	if status.Error != nil && status.Error.Code != "E_NO_DEPLOYMENT" {
		return nil, errors.New(status.Error.Code)
	}
	for _, agent := range status.Agents {
		found = append(found, agent.Instances...)
	}
	return found, nil
}

type fileStamp struct {
	changed time.Time
	size    int64
}

// stateFiles is when each file that tells of a change was written.
func stateFiles(rows []agentRow) map[string]fileStamp {
	stamps := map[string]fileStamp{}
	stamp := func(path string) { stamp(stamps, path) }
	folders := map[string]bool{}
	if folder := os.Getenv("CLAUDE_CONFIG_DIR"); folder != "" {
		folders[folder] = true
	}
	if home, err := os.UserHomeDir(); err == nil {
		folders[filepath.Join(home, ".claude")] = true
	}
	for _, row := range rows {
		// An agent that is made or removed changes the directory of homes.
		stamp(filepath.Dir(row.Home))
		for _, file := range stateHomeFiles {
			stamp(filepath.Join(row.Home, file))
		}
		for _, env := range []map[string]any{row.Launch.Env, row.Launch.Hooks.Env} {
			if folder, _ := env["CLAUDE_CONFIG_DIR"].(string); folder != "" {
				folders[folder] = true
			}
		}
	}
	for folder := range folders {
		sessions, _ := os.ReadDir(filepath.Join(folder, claudeSessions))
		for _, session := range sessions {
			stamp(filepath.Join(folder, claudeSessions, session.Name()))
		}
	}
	return stamps
}

func stamp(stamps map[string]fileStamp, path string) {
	if info, err := os.Stat(path); err == nil {
		stamps[path] = fileStamp{info.ModTime(), info.Size()}
	}
}

// agentWatch holds what the framework last said of the computer's agents.
type agentWatch struct {
	framework frameworkbundle.Framework
	now       func() time.Time
	// answers are the framework's, by the directory it was asked for.
	answers map[string]agentAnswer
	asked   time.Time
	files   map[string]fileStamp
	// failure is why the framework could not be asked or read, last time.
	failure string
	logf    func(string, ...any)
	// takesRuns is whether a service takes the automations and their runs;
	// else the framework is not asked for them.
	takesRuns, askedRuns bool
}

type agentAnswer struct {
	rows []agentRow
	at   time.Time
	// organization is whether it is of an organisation's directory, and runs
	// its automations here and their runs, nil when they are not known.
	organization bool
	runs         *machineRuns
}

func (w *agentWatch) rows() (rows []agentRow) {
	for _, answer := range w.answers {
		rows = append(rows, answer.rows...)
	}
	return rows
}

// lacksRuns reports whether a service takes runs since the framework was last
// asked, without them.
func (w *agentWatch) lacksRuns() bool {
	return w.takesRuns && !w.askedRuns
}

// look asks the framework when a file has changed, or a minute has passed.
// directory is the organisation's that the machine runs acts in, when there is
// one, and homes the homes of the agents this service wakes, whose deployment
// may be another.
func (w *agentWatch) look(ctx context.Context, directory string, homes []string) {
	now := w.now()
	since := now.Sub(w.asked)
	if since < stateAskedApart {
		return
	}
	files := stateFiles(w.rows())
	for dir, answer := range w.answers {
		if answer.organization {
			for _, path := range runFiles(dir) {
				stamp(files, path)
			}
		}
	}
	if since < stateAskedAnyway && maps.Equal(files, w.files) && !w.lacksRuns() {
		return
	}
	w.asked, w.askedRuns = now, w.takesRuns
	answers := map[string]agentAnswer{}
	covered := map[string]bool{}
	failure := ""
	ask := func(dir string) {
		rows, err := agentRows(ctx, w.framework, dir)
		answer := agentAnswer{rows: rows, at: w.now()}
		if err != nil {
			failure = "the framework could not be asked in " + dir + ": " + err.Error()
			var before bool
			if answer, before = w.answers[dir]; !before {
				return
			}
		}
		if _, err := os.Stat(filepath.Join(dir, "aweb-org.yaml")); err == nil && w.takesRuns {
			answer.organization = true
			if runs, err := orgRunsOf(ctx, w.framework, dir); err == nil {
				answer.runs = runs
			} else {
				failure = "the framework could not be asked in " + dir + ": " + err.Error()
			}
		}
		answers[dir] = answer
		for _, row := range answer.rows {
			covered[row.Home] = true
		}
	}
	if directory != "" {
		ask(directory)
	}
	asked := map[string]bool{directory: true}
	for _, home := range homes {
		// Once for each deployment, also when it does not answer.
		dir, in := organizationDirectoryOf(home)
		if !in {
			dir = home
		}
		if covered[home] || asked[dir] {
			continue
		}
		if _, err := os.Stat(home); err == nil {
			asked[dir] = true
			ask(dir)
		}
	}
	if w.answers = answers; failure != w.failure && failure != "" {
		w.logf("agents' states: %s", failure)
	}
	w.failure = failure
	// As they were before it was asked: a change while it answered is news at
	// the next look, and so are the files of an agent that it named first.
	w.files = files
}
