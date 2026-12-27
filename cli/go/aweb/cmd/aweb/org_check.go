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
	Organization               string       `json:"organization"`
	EveryAgentAnswersToAPerson bool         `json:"everyAgentAnswersToAPerson"`
	ReportAgents               bool         `json:"reportAgents"`
	Repositories               []string     `json:"repositories"`
	Packages                   []orgPackage `json:"packages"`
	DefaultCapabilities        []string     `json:"defaultCapabilities"`
	Teams                      []orgTeam    `json:"teams"`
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
	Automations     []orgAutomation     `json:"automations"`
	Operations      []string            `json:"operations"`
}

type orgPackage struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// orgAutomation is one automation: PermanentAgent or, with none, a new agent of
// Soul; Schedule or On, or neither for one that is always on.
type orgAutomation struct {
	ID             string  `json:"id"`
	PermanentAgent *string `json:"permanentAgent"`
	Soul           *string `json:"soul"`
	Owner          *string `json:"owner"`
	Runs           *string `json:"runs"`
	Schedule       *string `json:"schedule"`
	On             *string `json:"on"`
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
// change. Line is nil when the file could not be decoded.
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
			souls := definition.readSouls(cmd.Context())
			if len(souls.Missing) > 0 {
				if err := writeOrgProblems(out, souls.Missing, asJSON); err != nil {
					return err
				}
				return &retainedResult{exit: 2, message: orgDefinitionFile + " lists a soul that is not there"}
			}
			if len(souls.Teams) > 0 {
				// Each soul was looked for, and one that could not be is named below.
				unchecked = slices.DeleteFunc(unchecked, func(kind string) bool { return kind == "souls" })
			}
			warnings, soulsUnchecked := souls.orgTopLevelThreads.said()
			if souls.Defaults != nil {
				defaultWarnings, defaultsUnchecked := souls.Defaults.said(definition.Organization)
				warnings, soulsUnchecked = append(warnings, defaultWarnings...), append(soulsUnchecked, defaultsUnchecked...)
			}
			for _, soul := range souls.Unread {
				why := "aweb couldn't read " + soul.Repository + " during this offline check"
				if soul.FirstStart {
					why = "aweb checks the package when you first start the agent"
				}
				soulsUnchecked = append(soulsUnchecked, fmt.Sprintf("%s's files for %s. %s", soul.Soul, soul.Team, why))
			}
			if asJSON {
				return json.NewEncoder(out).Encode(map[string]any{"status": "valid", "organization": definition.Organization, "teams": definition.Teams, "not_checked": unchecked, "warnings": warnings, "top_level_threads": souls.orgTopLevelThreads, "defaults": souls.Defaults, "souls_unread": souls.Unread})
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
			for _, line := range soulsUnchecked {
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

// orgDefaults is what the same read says of an organization that lists no
// repository: the default capabilities that keep their files in one, which an
// agent whose soul comes from a package starts without, and those whose
// package this host has not read.
type orgDefaults struct {
	WithoutRepository []string `json:"withoutRepository"`
	Unread            []string `json:"unread"`
}

func (d *orgDefaults) said(organization string) (warnings, unchecked []string) {
	for _, name := range d.WithoutRepository {
		warnings = append(warnings, fmt.Sprintf("an agent whose soul comes from a package starts without %s, unless the soul itself names it: %s has no repository to keep it in. List one under repositories", name, organization))
	}
	for _, name := range d.Unread {
		unchecked = append(unchecked, fmt.Sprintf("whether the default %s needs a repository", name))
	}
	return warnings, unchecked
}

type orgTeamThreads struct {
	Team            string   `json:"team"`
	TopLevelThreads *bool    `json:"topLevelThreads"`
	Unread          []string `json:"unread,omitempty"`
}

type orgReadError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// orgSouls is the framework's answer about the souls: Missing is each listed
// soul that is not where a start looks for it, or is not valid there, which
// alone fails the check; Unread is each that may be in a place not read.
type orgSouls struct {
	orgTopLevelThreads
	Defaults *orgDefaults    `json:"defaults"`
	Missing  []orgProblem    `json:"missing"`
	Unread   []orgSoulUnread `json:"soulsUnread"`
}

type orgSoulUnread struct {
	Team       string `json:"team"`
	Soul       string `json:"soul"`
	Repository string `json:"repository"`
	// FirstStart: the place is aweb's own package, which nothing here has
	// started an agent from yet.
	FirstStart bool `json:"firstStart,omitempty"`
}

// readSouls reads the souls that d lists: from this host's cache only, or in
// the repository's own folder when it is on this computer. What it could not
// read never fails the check: it says that it did not check it.
func (d *orgDefinition) readSouls(ctx context.Context) orgSouls {
	lists := len(d.DefaultCapabilities) > 0 && len(d.Repositories) == 0
	for _, team := range d.Teams {
		lists = lists || (team.Name != "admin" && len(team.Souls) > 0)
	}
	if !lists {
		return orgSouls{orgTopLevelThreads: orgTopLevelThreads{Teams: []orgTeamThreads{}}, Unread: []orgSoulUnread{}}
	}
	unread := func(format string, args ...any) orgSouls {
		return orgSouls{orgTopLevelThreads: orgTopLevelThreads{Error: &orgReadError{Code: "souls_reader_failed", Message: fmt.Sprintf(format, args...)}}, Unread: []orgSoulUnread{}}
	}
	var stdout, stderr bytes.Buffer
	reader := exec.CommandContext(ctx, d.node, d.launcher, "org-souls")
	reader.Stdout = &stdout
	reader.Stderr = &stderr
	if err := reader.Run(); err != nil {
		return unread("the framework could not read the souls: %v %s", err, strings.TrimSpace(stderr.String()))
	}
	answer := orgSouls{Unread: []orgSoulUnread{}}
	if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil || (answer.Teams == nil) == (answer.Error == nil) {
		return unread("the framework's answer about the souls is malformed")
	}
	for _, team := range answer.Teams {
		if team.Team == "" || (team.TopLevelThreads == nil) != (len(team.Unread) > 0) {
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
	if err != nil {
		return nil, nil, refuse("definition_unreadable", "%v", err)
	}
	framework, err := foregroundFramework()
	if err != nil {
		return nil, nil, refuse(codeFrameworkRefused, "%v", err)
	}
	return readDefinitionBy(ctx, framework, source)
}

// standingOrgDefinition is the file content source as the organisation has it:
// one that was applied, maybe with an earlier version, or that starts read.
// It is not refused whole for one permanent agent that has no owner.
func standingOrgDefinition(ctx context.Context, framework frameworkbundle.Framework, source []byte) (*orgDefinition, error) {
	definition, problems, err := readDefinitionBy(ctx, framework, source, "--standing")
	if err == nil && definition == nil {
		err = fmt.Errorf("it is not valid here: %s", problems[0].Message)
	}
	return definition, err
}

// readDefinitionBy is the file content source as framework reads it: strictly,
// as somebody is about to apply it, or as how says.
func readDefinitionBy(ctx context.Context, framework frameworkbundle.Framework, source []byte, how ...string) (*orgDefinition, []orgProblem, error) {
	said, node, launcher, err := askDefinitionReader(ctx, framework, source, how...)
	if err != nil {
		return nil, nil, err
	}
	var answer struct {
		Valid      bool           `json:"valid"`
		Definition *orgDefinition `json:"definition"`
		Problems   []orgProblem   `json:"problems"`
	}
	if err := json.Unmarshal(said, &answer); err != nil || answer.Valid != (answer.Definition != nil) || answer.Valid != (len(answer.Problems) == 0) {
		return nil, nil, refuse("definition_reader_failed", "the framework's answer about %s is malformed", orgDefinitionFile)
	}
	if answer.Definition != nil {
		answer.Definition.source = source
		answer.Definition.node, answer.Definition.launcher = node, launcher
	}
	return answer.Definition, answer.Problems, nil
}

// askDefinitionReader is what framework's org-definition command says, given
// how, of the file content source, and the node and launcher that said it.
func askDefinitionReader(ctx context.Context, framework frameworkbundle.Framework, source []byte, how ...string) (said []byte, node, launcher string, err error) {
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return nil, "", "", refuse(codeFrameworkRefused, "%v", err)
	}
	var stdout, stderr bytes.Buffer
	reader := exec.CommandContext(ctx, interpreter.Path, append([]string{proof.Launcher, "org-definition"}, how...)...)
	reader.Stdin = bytes.NewReader(source)
	reader.Stdout = &stdout
	reader.Stderr = &stderr
	if err := reader.Run(); err != nil {
		return nil, "", "", refuse("definition_reader_failed", "the framework could not read %s: %v\n%s", orgDefinitionFile, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), interpreter.Path, proof.Launcher, nil
}
