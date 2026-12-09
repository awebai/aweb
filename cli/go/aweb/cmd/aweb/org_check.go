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
	"strings"

	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

const orgDefinitionFile = "aweb-org.yaml"

// orgDefinition is what an aweb-org.yaml declares, as the framework's
// lib/org-definition.mjs reads it.
type orgDefinition struct {
	Organization               string            `json:"organization"`
	EveryAgentAnswersToAPerson bool              `json:"everyAgentAnswersToAPerson"`
	Repositories               []string          `json:"repositories"`
	Packages                   []json.RawMessage `json:"packages"`
	DefaultCapabilities        []string          `json:"defaultCapabilities"`
	Teams                      []orgTeam         `json:"teams"`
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
			definition, problems, err := readOrgDefinition(cmd.Context())
			if err != nil {
				return err
			}
			asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
			out := cmd.OutOrStdout()
			if definition == nil {
				if err := writeOrgProblems(out, problems, asJSON); err != nil {
					return err
				}
				return &retainedResult{exit: 2, message: orgDefinitionFile + " is not valid"}
			}
			unchecked := definition.unchecked()
			if asJSON {
				return json.NewEncoder(out).Encode(map[string]any{"status": "valid", "organization": definition.Organization, "teams": definition.Teams, "not_checked": unchecked})
			}
			names := make([]string, len(definition.Teams))
			for i, team := range definition.Teams {
				names[i] = team.Name
			}
			if _, err := fmt.Fprintf(out, "%s is valid: %s, %s (%s).\n", orgDefinitionFile, definition.Organization, counted(len(names), "team"), strings.Join(names, ", ")); err != nil {
				return err
			}
			if len(unchecked) > 0 {
				_, err = fmt.Fprintf(out, "Not checked: whether the %s it names exist. This reads only the file.\n", strings.Join(unchecked, ", "))
			}
			return err
		},
	}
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

func counted(n int, noun string) string {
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
	_, err := fmt.Fprintf(out, "%s. Nothing was changed.\n", counted(len(problems), "problem"))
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
	return answer.Definition, answer.Problems, nil
}
