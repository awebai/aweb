package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

const orgDefinitionFile = "aweb-org.yaml"

// orgDefinition is what an aweb-org.yaml declares, as the framework's
// lib/org-definition.mjs reads it.
type orgDefinition struct {
	Organization               string            `json:"organization"`
	EveryAgentAnswersToAPerson bool              `json:"everyAgentAnswersToAPerson"`
	ThreadsCloseByThemselves   bool              `json:"threadsCloseByThemselves"`
	Repositories               []string          `json:"repositories"`
	Packages                   []json.RawMessage `json:"packages"`
	DefaultCapabilities        []string          `json:"defaultCapabilities"`
	SessionReader              []string          `json:"sessionReader"`
	TaskReader                 []string          `json:"taskReader"`
	Teams                      []orgTeam         `json:"teams"`
	// source is the file's content.
	source []byte
	// node and launcher are the framework that read the file, proved.
	node, launcher string
}

type orgTeam struct {
	Name            string              `json:"name"`
	TeamID          string              `json:"teamId"`
	Repositories    []string            `json:"repositories"`
	Souls           []string            `json:"souls"`
	Machines        []orgMachine        `json:"machines"`
	PermanentAgents []orgPermanentAgent `json:"permanentAgents"`
	Automations     []json.RawMessage   `json:"automations"`
	Operations      []string            `json:"operations"`
	// WarmCoordinators is the souls that `aweb coordinators` keeps one agent
	// of warm for the team, in the file's order; with none, nothing is
	// started. They are this machine's: no record of the organisation holds
	// them. WarmCoordinator is the first of them, or nil, for a reader of
	// `aweb org check --json` that knows one only.
	WarmCoordinator  *string  `json:"warmCoordinator"`
	WarmCoordinators []string `json:"warmCoordinators"`
}

type orgMachine struct {
	ID string `json:"id"`
}

type orgPermanentAgent struct {
	Name    string  `json:"name"`
	Address string  `json:"address"`
	Soul    string  `json:"soul"`
	Owner   *string `json:"owner"`
}

// orgProblem is one thing wrong with the file: where, and what with what to
// change. Line is nil when the file could not be decoded, or when the problem
// is in what the file names (warmCoordinatorsSaid).
type orgProblem struct {
	Pointer string `json:"pointer"`
	Line    *int   `json:"line"`
	Message string `json:"message"`
}

func newOrgCheckCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Check aweb-org.yaml offline and say what is wrong and where",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
			out := cmd.OutOrStdout()
			definition, err := validOrgDefinition(cmd.Context(), out, asJSON)
			if err != nil {
				return err
			}
			unchecked := definition.unchecked()
			threads := definition.topLevelThreads(cmd.Context())
			problems, warmUnchecked := definition.warmCoordinatorsSaid(threads)
			if len(problems) > 0 {
				if err := writeOrgProblems(out, problems, asJSON); err != nil {
					return err
				}
				return orgDefinitionNotValid()
			}
			warnings, threadsUnchecked := threads.said()
			threadsUnchecked = append(threadsUnchecked, warmUnchecked...)
			if asJSON {
				return json.NewEncoder(out).Encode(map[string]any{"status": "valid", "organization": definition.Organization, "teams": definition.Teams, "not_checked": unchecked, "warnings": warnings, "top_level_threads": threads, "task_reader": definition.TaskReader, "threads_close_by_themselves": definition.ThreadsCloseByThemselves})
			}
			names := make([]string, len(definition.Teams))
			for i, team := range definition.Teams {
				names[i] = team.Name
			}
			if _, err := fmt.Fprintf(out, "%s is valid: %s, %s (%s).\n", orgDefinitionFile, definition.Organization, howMany(len(names), "team"), strings.Join(names, ", ")); err != nil {
				return err
			}
			if len(unchecked) > 0 {
				if _, err := fmt.Fprintf(out, "Not checked: whether the %s it names exist.\n", strings.Join(unchecked, ", ")); err != nil {
					return err
				}
			}
			for _, warning := range warnings {
				if _, err := fmt.Fprintf(out, "Warning: %s.\n", strings.TrimRight(termtext.Line(warning), ".")); err != nil {
					return err
				}
			}
			for _, line := range threadsUnchecked {
				if _, err := fmt.Fprintf(out, "Not checked: %s.\n", strings.TrimRight(termtext.Line(line), ".")); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

// orgTopLevelThreads is the framework's read of the souls (its private
// org-souls command, lib/org-souls.mjs): for each team but admin that lists
// souls, whether one of them may hold top-level threads with a person (true),
// none may (false), or it is not known (null), with what this host has not
// read. Teams is null, and Error says why, when the souls were not read.
type orgTopLevelThreads struct {
	Teams []orgTeamThreads `json:"teams"`
	Error *orgReadError    `json:"error,omitempty"`
}

type orgTeamThreads struct {
	Team            string   `json:"team"`
	TopLevelThreads *bool    `json:"topLevelThreads"`
	Unread          []string `json:"unread,omitempty"`
	// WarmCoordinators is the same answer for each soul that the team's
	// warm-coordinator names, and WarmCoordinator the first of them, or nil.
	WarmCoordinator  *orgWarmSoul  `json:"warmCoordinator,omitempty"`
	WarmCoordinators []orgWarmSoul `json:"warmCoordinators,omitempty"`
}

type orgWarmSoul struct {
	Soul            string   `json:"soul"`
	TopLevelThreads *bool    `json:"topLevelThreads"`
	Unread          []string `json:"unread,omitempty"`
}

type orgReadError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// topLevelThreads reads, from this host's cache only, whether each team of d
// has a soul that may hold top-level threads. It never fails the check: what
// it could not read, it says it did not check.
func (d *orgDefinition) topLevelThreads(ctx context.Context) orgTopLevelThreads {
	lists := false
	for _, team := range d.Teams {
		lists = lists || (team.Name != "admin" && len(team.Souls) > 0)
	}
	if !lists {
		return orgTopLevelThreads{Teams: []orgTeamThreads{}}
	}
	unread := func(format string, args ...any) orgTopLevelThreads {
		return orgTopLevelThreads{Error: &orgReadError{Code: "souls_reader_failed", Message: fmt.Sprintf(format, args...)}}
	}
	var stdout, stderr bytes.Buffer
	reader := exec.CommandContext(ctx, d.node, d.launcher, "org-souls")
	reader.Stdout = &stdout
	reader.Stderr = &stderr
	if err := reader.Run(); err != nil {
		return unread("the framework could not read the souls: %v %s", err, strings.TrimSpace(stderr.String()))
	}
	var answer orgTopLevelThreads
	if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil || (answer.Teams == nil) == (answer.Error == nil) {
		return unread("the framework's answer about the souls is malformed")
	}
	for _, team := range answer.Teams {
		if team.Team == "" || (team.TopLevelThreads == nil) != (len(team.Unread) > 0) ||
			slices.ContainsFunc(team.WarmCoordinators, func(warm orgWarmSoul) bool { return (warm.TopLevelThreads == nil) != (len(warm.Unread) > 0) }) {
			return unread("the framework's answer about the souls is malformed")
		}
	}
	return answer
}

// said is what the check says of t: a warning for each team none of whose
// souls may hold top-level threads, and what it could not check.
func (t orgTopLevelThreads) said() (warnings, unchecked []string) {
	warnings = []string{}
	if t.Error != nil {
		return warnings, []string{"whether each team has a soul that may hold top-level threads: " + t.Error.Message}
	}
	for _, team := range t.Teams {
		switch {
		case team.TopLevelThreads == nil:
			unchecked = append(unchecked, fmt.Sprintf("whether team %s has a soul that may hold top-level threads: this host has not read %s", team.Team, strings.Join(team.Unread, ", ")))
		case !*team.TopLevelThreads:
			warnings = append(warnings, fmt.Sprintf("team %s: no soul may hold top-level threads", team.Team))
		}
	}
	return warnings, unchecked
}

// warmCoordinatorsSaid is what the read t of the souls says of the warm
// coordinators that d names: a problem for each whose soul may not hold
// top-level threads, since only an agent that may can take what the person
// writes, and what could not be checked.
func (d *orgDefinition) warmCoordinatorsSaid(t orgTopLevelThreads) (problems []orgProblem, unchecked []string) {
	read := map[string][]orgWarmSoul{}
	for _, team := range t.Teams {
		read[team.Team] = team.WarmCoordinators
	}
	for _, team := range d.Teams {
		for i, soul := range team.WarmCoordinators {
			pointer, the, leave := "/teams/"+team.Name+"/warm-coordinator", "the", "remove warm-coordinator:"
			if len(team.WarmCoordinators) > 1 {
				pointer, the, leave = fmt.Sprintf("%s/%d", pointer, i), "a", "take it out of warm-coordinator:"
			}
			at := slices.IndexFunc(read[team.Name], func(warm orgWarmSoul) bool { return warm.Soul == soul })
			if at < 0 {
				unchecked = append(unchecked, fmt.Sprintf("whether %s, %s warm coordinator of team %s, may hold top-level threads", soul, the, team.Name))
				continue
			}
			warm := read[team.Name][at]
			switch {
			case warm.TopLevelThreads == nil:
				unchecked = append(unchecked, fmt.Sprintf("whether %s, %s warm coordinator of team %s, may hold top-level threads: this host has not read %s", soul, the, team.Name, strings.Join(warm.Unread, ", ")))
			case !*warm.TopLevelThreads:
				problems = append(problems, orgProblem{Pointer: pointer,
					Message: fmt.Sprintf("%s warm coordinator of team %s is %s, and no soul.yaml of it says threads: { topLevel: true }. Name a soul of the team that says it, or %s.", the, team.Name, soul, leave)})
			}
		}
	}
	return problems, unchecked
}

// unchecked is what d names that its file alone cannot show to exist.
func (d *orgDefinition) unchecked() []string {
	souls, operations := false, false
	for _, team := range d.Teams {
		souls = souls || len(team.Souls) > 0
		operations = operations || len(team.Operations) > 0
	}
	found := []string{}
	if souls {
		found = append(found, "souls")
	}
	if len(d.DefaultCapabilities) > 0 {
		found = append(found, "capabilities")
	}
	if operations {
		found = append(found, "operations")
	}
	return found
}

func howMany(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}

func writeOrgProblems(out io.Writer, problems []orgProblem, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(out).Encode(map[string]any{"status": "invalid", "problems": problems})
	}
	for _, problem := range problems {
		place := orgDefinitionFile
		if problem.Line != nil {
			place = fmt.Sprintf("%s:%d", place, *problem.Line)
		}
		if _, err := fmt.Fprintf(out, "%s  %s\n", place, termtext.Line(problem.Message)); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(out, "%s. Nothing was changed.\n", howMany(len(problems), "problem"))
	return err
}

// readOrgDefinition reads the working directory's aweb-org.yaml through the
// proved framework, the one reader of the format. It returns the definition,
// or the problems that refuse the file, or an error when the file or the
// framework could not be read.
func readOrgDefinition(ctx context.Context) (*orgDefinition, []orgProblem, error) {
	source, err := os.ReadFile(orgDefinitionFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, refuse("definition_missing", "There is no aweb-org.yaml here. Run this in the organization's directory.")
	}
	return readOrgDefinitionOf(ctx, source, err)
}

// readOrgDefinitionOf is readOrgDefinition of source, the content of an
// aweb-org.yaml as it was read (err: its read failed).
func readOrgDefinitionOf(ctx context.Context, source []byte, err error) (*orgDefinition, []orgProblem, error) {
	if err != nil {
		return nil, nil, refuse("definition_unreadable", "%v", err)
	}
	framework, err := foregroundFramework()
	if err != nil {
		return nil, nil, refuse(codeFrameworkRefused, "%v", err)
	}
	return orgDefinitionOf(ctx, framework, source)
}

// orgDefinitionOf is readOrgDefinition for the file content source, read by
// framework.
func orgDefinitionOf(ctx context.Context, framework frameworkbundle.Framework, source []byte) (*orgDefinition, []orgProblem, error) {
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return nil, nil, refuse(codeFrameworkRefused, "%v", err)
	}
	var stdout, stderr bytes.Buffer
	reader := exec.CommandContext(ctx, interpreter.Path, proof.Launcher, "org-definition")
	reader.Stdin = bytes.NewReader(source)
	reader.Stdout = &stdout
	reader.Stderr = &stderr
	if err := reader.Run(); err != nil {
		return nil, nil, refuse("definition_reader_failed", "the framework could not read %s: %v\n%s", orgDefinitionFile, err, strings.TrimSpace(stderr.String()))
	}
	var answer struct {
		Valid      bool           `json:"valid"`
		Definition *orgDefinition `json:"definition"`
		Problems   []orgProblem   `json:"problems"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil || answer.Valid != (answer.Definition != nil) || answer.Valid != (len(answer.Problems) == 0) {
		return nil, nil, refuse("definition_reader_failed", "the framework's answer about %s is malformed", orgDefinitionFile)
	}
	if answer.Definition != nil {
		answer.Definition.source = source
		answer.Definition.node, answer.Definition.launcher = interpreter.Path, proof.Launcher
	}
	return answer.Definition, answer.Problems, nil
}
