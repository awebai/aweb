package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// holdsOnceApplied ends a change that no record holds: it counts from the
// commit that the applied record names.
const holdsOnceApplied = "; it holds once aweb-org.yaml is committed and applied"

const (
	startsReportsChange = "let each team see whether its agents work, and when they ran (report-agents)"
	stopsReportsChange  = "stop telling teams whether the organization's agents work, and when they ran (report-agents)"
	threadsCloseChange  = "let threads with a person close by themselves (threads-close-by-themselves)"
	threadsStayChange   = "let no thread with a person close by itself (threads-close-by-themselves)"

	startsAutomationReportsChange = "let each team see its automations: their names and times, the soul with its description, its program and owner, the watched repositories by their full names, and each run with its cause, a pull request's link too (report-automations). Update aweb on every computer first: an aweb before 0.1.12 can't read a file with this line"
	idleAutomationReports         = "report-automations does nothing without report-agents: true"
	stopsAutomationReportsChange  = "stop telling teams which automations run for them, and how each run went (report-automations)"
)

// reportsAutomations is whether the file has automations and runs reported:
// only beside the agents, of whom a run's end is told.
func (d *orgDefinition) reportsAutomations() bool { return d.ReportAgents && d.ReportAutomations }

// compareFiles adds to the plan what definition changes of what an
// organisation's record does not hold: report-agents, report-automations, souls, automations,
// packages, default capabilities, repositories, the souls of permanent
// agents, the readers of sessions and Tasks, the warm coordinators and the rule
// that threads close by themselves. They are compared with the
// file at the commit that the record names; a record that names none has none
// of them yet. What cannot be compared is named in uncompared.
func (p *orgPlan) compareFiles(ctx context.Context, definition *orgDefinition) {
	applied, committed := &orgDefinition{}, definitionCommit(ctx, definition.source) != nil
	if commit, _ := p.current["definition_commit"].(string); commit != "" {
		file, err := definitionAt(ctx, commit)
		if err != nil {
			p.unread = true
			p.uncompared = append(definition.uncompared(), "report-agents and report-automations (the applied file, at commit "+commit+", cannot be read here; what this one says holds once it is committed and applied)")
			return
		}
		applied = file
	}
	if committed {
		p.changes = append(p.changes, fileChanges(applied, definition)...)
		return
	}
	if applied.ReportAgents && !definition.ReportAgents {
		p.changes = append(p.changes, stopsReportsChange+holdsOnceApplied)
	}
	if applied.reportsAutomations() && !definition.reportsAutomations() {
		p.changes = append(p.changes, stopsAutomationReportsChange+holdsOnceApplied)
	}
	p.uncompared = definition.uncompared()
	if definition.ReportAutomations && !definition.ReportAgents {
		p.uncompared = append(p.uncompared, idleAutomationReports)
	}
	if definition.ReportAgents && !applied.ReportAgents {
		p.uncompared = append(p.uncompared, "report-agents: true (nothing is told yet"+holdsOnceApplied+")")
	}
	if definition.reportsAutomations() && !applied.reportsAutomations() {
		p.uncompared = append(p.uncompared, "report-automations: true (nothing is told yet"+holdsOnceApplied+")")
	}
}

// fileChanges is what next changes of applied, of what no record holds, one
// line for each, as the person who applies it reads it.
func fileChanges(applied, next *orgDefinition) []string {
	changes := []string{}
	if next.ReportAgents && !applied.ReportAgents {
		changes = append(changes, startsReportsChange+holdsOnceApplied)
	} else if applied.ReportAgents && !next.ReportAgents {
		changes = append(changes, stopsReportsChange+holdsOnceApplied)
	}
	if next.ReportAutomations && !next.ReportAgents && (!applied.ReportAutomations || applied.ReportAgents) {
		changes = append(changes, idleAutomationReports)
	}
	if next.reportsAutomations() && !applied.reportsAutomations() {
		changes = append(changes, startsAutomationReportsChange+holdsOnceApplied)
	} else if applied.reportsAutomations() && !next.reportsAutomations() {
		changes = append(changes, stopsAutomationReportsChange+holdsOnceApplied)
	}
	if next.ThreadsCloseByThemselves && !applied.ThreadsCloseByThemselves {
		changes = append(changes, threadsCloseChange)
	} else if applied.ThreadsCloseByThemselves && !next.ThreadsCloseByThemselves {
		changes = append(changes, threadsStayChange)
	}
	// A reader is one command, with its words.
	reader := func(before, after []string, what string) {
		if slices.Equal(before, after) {
			return
		}
		if len(after) == 0 {
			changes = append(changes, fmt.Sprintf("stop reading the organization's %s with %s", what, strings.Join(before, " ")))
			return
		}
		changes = append(changes, fmt.Sprintf("read the organization's %s with %s", what, strings.Join(after, " ")))
	}
	reader(applied.SessionReader, next.SessionReader, "sessions")
	reader(applied.TaskReader, next.TaskReader, "Tasks")
	lists := func(before, after []string, add, remove string, args ...any) {
		for _, value := range after {
			if !slices.Contains(before, value) {
				changes = append(changes, fmt.Sprintf(add, append([]any{value}, args...)...))
			}
		}
		for _, value := range before {
			if !slices.Contains(after, value) {
				changes = append(changes, fmt.Sprintf(remove, append([]any{value}, args...)...))
			}
		}
	}
	packages := func(d *orgDefinition) map[string]string {
		found := map[string]string{}
		for _, item := range d.Packages {
			found[item.ID] = item.Version
		}
		return found
	}
	before, after := packages(applied), packages(next)
	for _, item := range next.Packages {
		if version, there := before[item.ID]; !there {
			changes = append(changes, fmt.Sprintf("use package %s, %s", item.ID, item.Version))
		} else if version != item.Version {
			changes = append(changes, fmt.Sprintf("use package %s, %s in place of %s", item.ID, item.Version, version))
		}
	}
	for _, item := range applied.Packages {
		if _, stays := after[item.ID]; !stays {
			changes = append(changes, "stop using package "+item.ID)
		}
	}
	lists(applied.DefaultCapabilities, next.DefaultCapabilities, "give every agent the capability %s", "stop giving every agent the capability %s")
	lists(applied.Repositories, next.Repositories, "add repository %s to the organization", "take repository %s from the organization")
	team := func(d *orgDefinition, name string) orgTeam {
		if i := slices.IndexFunc(d.Teams, func(team orgTeam) bool { return team.Name == name }); i >= 0 {
			return d.Teams[i]
		}
		return orgTeam{Name: name}
	}
	compare := func(was, is orgTeam) {
		for _, soul := range is.Souls {
			if !slices.Contains(was.Souls, soul) {
				changes = append(changes, offersSoul(is.Name, soul))
			}
		}
		for _, soul := range was.Souls {
			if !slices.Contains(is.Souls, soul) {
				changes = append(changes, fmt.Sprintf("stop team %s from starting agents of soul %s", is.Name, soul))
			}
		}
		lists(was.WarmCoordinators, is.WarmCoordinators, "keep a warm coordinator of soul %s in team %s", "keep no warm coordinator of soul %s in team %s", is.Name)
		// The first of them answers for the souls that the list does not name.
		if len(was.WarmCoordinators) > 0 && len(is.WarmCoordinators) > 0 && was.WarmCoordinators[0] != is.WarmCoordinators[0] {
			changes = append(changes, fmt.Sprintf("let the warm coordinator of soul %s answer for every other soul of team %s", is.WarmCoordinators[0], is.Name))
		}
		// The record holds which permanent agents there are, and not their souls.
		for _, agent := range is.PermanentAgents {
			i := slices.IndexFunc(was.PermanentAgents, func(old orgPermanentAgent) bool { return old.Name == agent.Name })
			if i >= 0 && was.PermanentAgents[i].Soul != agent.Soul {
				changes = append(changes, fmt.Sprintf("run permanent agent %s of team %s with soul %s, in place of %s", agent.Name, is.Name, agent.Soul, was.PermanentAgents[i].Soul))
			}
		}
		lists(was.Repositories, is.Repositories, "add repository %s to team %s", "take repository %s from team %s", is.Name)
		for _, automation := range is.Automations {
			i := slices.IndexFunc(was.Automations, func(old orgAutomation) bool { return old.ID == automation.ID })
			if i < 0 {
				changes = append(changes, fmt.Sprintf("add automation %s to team %s: %s", automation.ID, is.Name, automation.says()))
			} else if says := automation.says(); says != was.Automations[i].says() {
				changes = append(changes, fmt.Sprintf("change automation %s of team %s: %s", automation.ID, is.Name, says))
			}
		}
		for _, automation := range was.Automations {
			if !slices.ContainsFunc(is.Automations, func(now orgAutomation) bool { return now.ID == automation.ID }) {
				changes = append(changes, fmt.Sprintf("stop automation %s of team %s", automation.ID, is.Name))
			}
		}
	}
	for _, is := range next.Teams {
		compare(team(applied, is.Name), is)
	}
	for _, was := range applied.Teams {
		if !slices.ContainsFunc(next.Teams, func(team orgTeam) bool { return team.Name == was.Name }) {
			compare(was, orgTeam{Name: was.Name})
		}
	}
	return changes
}

// oneLine is text with every character that does not print written out, so
// that a name in the file cannot look like another line of the plan.
func oneLine(text string) string {
	var line strings.Builder
	for _, r := range text {
		if unicode.IsPrint(r) {
			line.WriteRune(r)
		} else {
			fmt.Fprintf(&line, "\\u%04x", r)
		}
	}
	return line.String()
}

func offersSoul(team, soul string) string {
	return fmt.Sprintf("let team %s start agents of soul %s", team, soul)
}

// says is what an automation does, when, on which computer, and who is
// responsible.
func (a orgAutomation) says() string {
	text := func(value *string) string {
		if value == nil {
			return "nobody"
		}
		return *value
	}
	does := "a new agent of soul " + text(a.Soul) + " starts"
	if a.PermanentAgent != nil {
		does = *a.PermanentAgent + " is given its work"
	}
	when := ""
	switch {
	case a.Schedule != nil:
		when = fmt.Sprintf(" on the schedule %q", *a.Schedule)
	case a.On != nil:
		when = " at each " + *a.On
	default:
		does = text(a.PermanentAgent) + " is kept running"
	}
	return fmt.Sprintf("%s%s, on computer %s; responsible: %s", does, when, text(a.Runs), text(a.Owner))
}
