package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// Whether this machine tells a service what its agents do is the
// organisation's to say, in the file that it applied; where none was ever
// applied, this machine's (docs/agent-state.md, "Who decides").

const (
	reportAgentsFile = "report-agents.json"
	// An answer is asked for again after reportsAsked, one that was not had
	// after reportsAskedAgain, and counts for reportsHold. What only a person
	// can change is asked for after reportsAskedSeldom.
	reportsAsked       = 5 * time.Minute
	reportsAskedAgain  = time.Minute
	reportsAskedSeldom = time.Hour
	reportsHold        = time.Hour
	reportsReadLimit   = 30 * time.Second
)

type organisationReports int

const (
	reportsNotKnown organisationReports = iota
	reportsNo
	reportsYes
	// reportsNoFile is an organisation that never applied a file.
	reportsNoFile
)

// reportsAllowed is what an organisation wants told of the agents in its teams.
// Each line of its file covers what that line named when it was given, and
// automations only beside the agents. unknown is that it cannot be told now:
// nothing is sent then, and nothing is said to be off or gone.
type reportsAllowed struct{ agents, automations, unknown bool }

type agentReports struct {
	resolver  awid.TXTResolver
	framework frameworkbundle.Framework
	// chosen is this machine's own choice.
	chosen func() (bool, error)
	now    func() time.Time
	logf   func(string, ...any)
	of     map[string]*organisationAnswer
}

type organisationAnswer struct {
	says organisationReports
	// automations is report-automations of a file that says reportsYes.
	automations bool
	commit      string
	asked, read time.Time
	failure     string
	// seldom is that this machine cannot read the organisation's file, or
	// there is no organisation.
	seldom bool
}

// allows is what is reported of domain's teams. What is not known is no.
func (r *agentReports) allows(ctx context.Context, domain string, directories []string) reportsAllowed {
	if r.of == nil {
		r.of = map[string]*organisationAnswer{}
	}
	answer := r.of[domain]
	if answer == nil {
		answer = &organisationAnswer{}
		r.of[domain] = answer
	}
	every := reportsAsked
	if answer.seldom {
		every = reportsAskedSeldom
	} else if answer.failure != "" {
		every = reportsAskedAgain
	}
	if now := r.now(); answer.asked.IsZero() || now.Sub(answer.asked) >= every {
		answer.asked = now
		read, err := r.read(ctx, domain, directories, *answer)
		failure := ""
		var unread *fileNotRead
		if errors.As(err, &unread) {
			// What it said before is out of date, and that is known.
			answer.says, answer.automations, answer.commit = reportsNotKnown, false, ""
		}
		if err != nil {
			failure = err.Error()
		} else {
			answer.says, answer.automations, answer.commit, answer.read = read.says, read.automations, read.commit, now
		}
		if failure != "" && failure != answer.failure && ctx.Err() == nil {
			r.logf("agents' states: whether %s wants its agents reported is not known: %s", domain, failure)
		}
		answer.failure, answer.seldom = failure, unread != nil || refusalCode(err) == "organization_not_found"
	}
	if answer.says == reportsNotKnown || r.now().Sub(answer.read) > reportsHold {
		return reportsAllowed{unknown: true}
	}
	if answer.says == reportsNoFile {
		// A machine's own yes is to its agents alone.
		yes, err := r.chosen()
		return reportsAllowed{agents: err == nil && yes}
	}
	return reportsAllowed{agents: answer.says == reportsYes, automations: answer.says == reportsYes && answer.automations}
}

// fileNotRead is that the organisation's record was read, and names a file that
// this machine cannot read.
type fileNotRead struct{ error }

func (r *agentReports) read(ctx context.Context, domain string, directories []string, last organisationAnswer) (organisationAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, reportsReadLimit)
	defer cancel()
	record, err := readOrgRecord(ctx, r.resolver, domain)
	if err != nil {
		// Also when there is no organisation: nobody signed that there is none.
		return organisationAnswer{}, err
	}
	commit, _ := record.current["definition_commit"].(string)
	if commit == "" {
		if recordOfAFile(record.current) {
			return organisationAnswer{}, &fileNotRead{errors.New("its file was applied without being committed; commit it, push it and apply it again")}
		}
		return organisationAnswer{says: reportsNoFile}, nil
	}
	if commit == last.commit {
		return last, nil
	}
	err = errors.New("no directory of it is on this machine")
	for _, directory := range directories {
		var answer struct {
			Definition *struct {
				ReportAgents      bool `json:"reportAgents"`
				ReportAutomations bool `json:"reportAutomations"`
			} `json:"definition"`
			Problem struct {
				Message string `json:"message"`
			} `json:"problem"`
		}
		stdout, _, exit, ran := captureFramework(ctx, r.framework, directory, nil, "org-definition", "--applied", commit, domain)
		switch {
		case ran != nil:
			err = ran
		case json.Unmarshal(stdout, &answer) != nil || answer.Definition == nil && answer.Problem.Message == "":
			err = fmt.Errorf("the framework could not read its file in %s (exit %d)", directory, exit)
		case answer.Definition == nil:
			err = errors.New(answer.Problem.Message)
		case answer.Definition.ReportAgents:
			return organisationAnswer{says: reportsYes, automations: answer.Definition.ReportAutomations, commit: commit}, nil
		default:
			return organisationAnswer{says: reportsNo, commit: commit}, nil
		}
	}
	return organisationAnswer{}, &fileNotRead{err}
}

// recordOfAFile is whether a record that names no commit holds what only an
// applied file can have put there.
func recordOfAFile(record map[string]any) bool {
	if record["every_agent_answers_to_a_person"] != true {
		return true
	}
	teams, _ := record["teams"].([]any)
	for _, item := range teams {
		team, _ := item.(map[string]any)
		for _, key := range []string{"machine_ids", "permanent_agents", "operations"} {
			if rows, _ := team[key].([]any); len(rows) > 0 {
				return true
			}
		}
	}
	return false
}

type reportAgentsChoice struct {
	ReportAgents bool `json:"report_agents"`
}

// machineReportsAgents is this machine's own choice: no, until it was told yes.
func machineReportsAgents() (bool, error) {
	root, err := machineHomePath()
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(standinghome.BesidePath(root, reportAgentsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	var choice reportAgentsChoice
	if err == nil {
		err = json.Unmarshal(data, &choice)
	}
	if err != nil {
		return false, fmt.Errorf("read this machine's choice about reporting its agents: %w", err)
	}
	return choice.ReportAgents, nil
}

func chooseReportAgents(yes bool) error {
	root, err := machineHomePath()
	if err != nil {
		return err
	}
	data, err := json.Marshal(reportAgentsChoice{ReportAgents: yes})
	if err != nil {
		return err
	}
	return standinghome.WriteBeside(root, reportAgentsFile, data)
}

const reportsQuestion = reportsSeen + " Allow that? [y/N] "

// personAllowsReports asks the person at the terminal for this machine's yes.
func personAllowsReports(confirm awid.ConfirmPrompt) error {
	yes, err := confirm(reportsQuestion)
	if err != nil {
		return err
	}
	if !yes {
		return refuse("report_agents_not_confirmed", "Nothing was changed.")
	}
	return nil
}

// confirmReports asks the person at the terminal; a test answers in its place.
var confirmReports awid.ConfirmPrompt = confirmAtTerminal

// choiceOfAdd keeps the choice that this machine add got: a yes only of the
// person at the terminal, asked for by --report-agents, whoever signed for the
// machine. A machine that it adds has nothing of an earlier choice; one that was
// added before keeps its own, unless a yes is given now. An enrolment keeps its
// choice itself (executeEnrolledMachineAdd).
func choiceOfAdd(cmd *cobra.Command, added bool) error {
	if enrolled, _ := cmd.Flags().GetBool("enrolment-stdin"); enrolled {
		return nil
	}
	if added {
		if err := chooseReportAgents(false); err != nil {
			return err
		}
	}
	if asked, _ := cmd.Flags().GetBool("report-agents"); !asked {
		return nil
	}
	if chosen, err := machineReportsAgents(); err == nil && chosen {
		return nil
	}
	yes, err := confirmReports(reportsQuestion)
	if err == nil && yes {
		return chooseReportAgents(true)
	}
	why := ""
	if err != nil {
		why = " Only a person at its terminal can allow that."
	}
	_, err = fmt.Fprintln(cmd.ErrOrStderr(), "The computer is added; its agents are not reported."+why)
	return err
}

// reportAgentsText says to a person what this machine chose, and what holds
// before it.
func reportAgentsText(yes bool) string {
	if yes {
		return "Your team sees whether the agents on this computer are working, idle or stopped, and when they ran. To keep that private: aweb machine report-agents off. Where your organization has applied an aweb-org.yaml, that file decides instead.\n"
	}
	return "Nobody is told what the agents on this computer do, unless the aweb-org.yaml that your organization applied says report-agents: true. To let your team see whether they work, and when they ran: aweb machine report-agents on\n"
}

// reportsSeen is what a yes means, said before it is given.
const reportsSeen = "Your team will see whether the agents on this computer are working, idle or stopped, and when they ran."

// newMachineReportAgentsCommand is `aweb machine report-agents on|off`. A yes
// is a person's, at their terminal; anybody may say no.
func newMachineReportAgentsCommand(confirm awid.ConfirmPrompt) *cobra.Command {
	return &cobra.Command{
		Use:       "report-agents on|off",
		Short:     "Let your team see whether the agents on this computer work, and when they ran, or keep it private",
		ValidArgs: []string{"on", "off"},
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			root, err := machineHomePath()
			if err != nil {
				return err
			}
			if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); errors.Is(err, fs.ErrNotExist) {
				return refuse("machine_not_added", "this machine is not added. Run:\n\n  aweb machine add")
			} else if err != nil {
				return err
			}
			choice := reportAgentsChoice{ReportAgents: args[0] == "on"}
			if choice.ReportAgents {
				if err := personAllowsReports(confirm); err != nil {
					return err
				}
			}
			if err := chooseReportAgents(choice.ReportAgents); err != nil {
				return err
			}
			return printOutput(cmd, choice, func(any) string { return reportAgentsText(choice.ReportAgents) })
		},
	}
}
