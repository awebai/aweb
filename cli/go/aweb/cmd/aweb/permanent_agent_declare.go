package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// declare adds agent's missing entry to the file, commits that change alone,
// and makes the agent, by one yes of the person who answers for it. The yes
// covers what the question shows. Where anything else would take effect, or
// that cannot be told, nothing is written: the person gets the entry to add.
//
// definition is the file without the entry. held is what the folder has: the
// same, or the file with the entry, from a run that stopped before its commit.
func (m permanentAgentMaker) declare(ctx context.Context, definition *orgDefinition, held []byte, team orgTeam, agent orgPermanentAgent) error {
	entry := fmt.Sprintf("    permanent-agents:\n      %s: {soul: %s, owner: %s}\n", termtext.Line(agent.Name), termtext.Line(agent.Soul), termtext.Line(*agent.Owner))
	byHand := func(why string, args ...any) error {
		return refuse("permanent_agent_not_declared", "aweb-org.yaml doesn't name %s yet, and I can't add it here: %s. Nothing was changed.\nAdd this under team %s, or ask your aweb agent to propose it:\n%sCommit it. aweb org plan shows all that waits to take effect; a person who holds the organization's key applies it. Then run this again.",
			termtext.Line(agent.Name), fmt.Sprintf(why, args...), termtext.Line(team.Name), entry)
	}
	for _, other := range definition.Teams {
		if other.Name != team.Name && slices.ContainsFunc(other.PermanentAgents, func(there orgPermanentAgent) bool { return there.Name == agent.Name }) {
			return refuse("permanent_agent_name_taken", "aweb-org.yaml has a permanent agent %s in team %s. Start that one with --team %s, or give the new agent another name.", termtext.Line(agent.Name), termtext.Line(other.Name), termtext.Line(other.Name))
		}
	}
	if marker := agentRuntimeMarker(); marker != "" {
		return m.personRuns(marker)
	}
	founder, err := orgcreate.FounderHome(".", definition.Organization)
	if err != nil {
		return err
	}
	person, inBrowser := (*personSelection)(nil), false
	if _, err := os.Lstat(founder); errors.Is(err, os.ErrNotExist) {
		record, err := readOrgRecord(ctx, m.resolver, definition.Organization)
		if err != nil || !record.hosted {
			return byHand("the organization's key, which applies the file, isn't on this computer")
		}
		held, selection, err := heldSignIn(ctx, *agent.Owner, "", m.resolver)
		if err != nil {
			return heldRefusal(err)
		}
		if held == nil {
			return refuse("permanent_agent_not_declared", "aweb-org.yaml doesn't name %s yet. Nothing was changed. You hold your own key, and aweb holds the key of %s: a permanent agent can't be made that way yet. An ordinary agent works: aweb spawn %s --team %s", termtext.Line(agent.Name), termtext.Line(definition.Organization), termtext.Line(agent.Soul), termtext.Line(team.Name))
		}
		held.Close()
		// aweb holds the person's key, and they say yes in their browser: so
		// nothing is asked here, and no terminal is needed.
		person, inBrowser = &personSelection{ID: selection.ID, Domain: selection.Domain, Address: selection.Address}, true
	} else if err != nil {
		return err
	}
	if !inBrowser {
		person = m.person()
	}
	if person == nil {
		return byHand("only you can say yes to that, at your own terminal")
	}
	if err := m.checkComputer(ctx, true); err != nil {
		return err
	}
	if exec.CommandContext(ctx, "git", "--version").Run() != nil {
		get := "with your system's package manager, for example sudo apt install git"
		if runtime.GOOS == "darwin" {
			get = "with xcode-select --install"
		}
		return refuse("git_missing", "aweb-org.yaml is kept in Git, and this computer doesn't have it. Install it %s, then run this again. Nothing was changed.", get)
	}
	with, problems, err := definitionWithAgent(ctx, definition.source, team.Name, agent)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return byHand("%s", strings.TrimSuffix(problems[0].Message, "."))
	}
	if with == nil {
		return byHand("its team is written in a way that I don't change")
	}
	git, why := definitionInGit(ctx, definition, with)
	if why != "" {
		return byHand("%s", why)
	}
	plan, err := planOrg(ctx, m.resolver, definition)
	if err != nil {
		return err
	}
	effects, why := waitingEffects(definition, plan, git)
	if why != "" {
		return byHand("%s", why)
	}
	_, home, address, err := m.place(ctx, plan, team, agent)
	if err != nil {
		return err
	}
	if address != nil && home.State == standinghome.StateFresh {
		return byHand("the organization has an agent of that name already, from another computer")
	}

	here, err := os.Getwd()
	if err != nil {
		return err
	}
	question := fmt.Sprintf("aweb-org.yaml doesn't name %s yet. I'll add this under team %s, with you as the owner:\n%s", termtext.Line(agent.Name), termtext.Line(team.Name), entry)
	if !bytes.Equal(held, definition.source) {
		question = fmt.Sprintf("aweb-org.yaml names %s under team %s, with you as the owner, and that isn't committed yet:\n%s", termtext.Line(agent.Name), termtext.Line(team.Name), entry)
	}
	switch {
	case git.init:
		question += "I'll start a Git history in " + here + " and commit only aweb-org.yaml."
	case git.first:
		question += "I'll commit only aweb-org.yaml."
	default:
		question += "I'll commit just that change."
	}
	if branch := gitBranch(ctx); branch != "" {
		question = strings.TrimSuffix(question, ".") + " on branch " + branch + "."
	}
	if hasRemote(ctx) {
		question += " The commit stays on this computer until you push it.\n"
	} else {
		question += " The commit stays on this computer.\n"
	}
	author, email := commitAuthor(ctx, person, plan, definition.Organization)
	if author != "" {
		question += "I'll use " + email + " as the author of this commit only.\n"
	}
	question += fmt.Sprintf("Then I'll apply the file to %s.\n", termtext.Line(definition.Organization))
	effects = beyondAgent(effects, team, agent)
	shown := effects
	if len(shown) > 0 && shown[0] == startsReportsChange+holdsOnceApplied {
		shown = shown[1:]
		question += "Applying this file lets each team see which of its agents are running, when they run and whether they're working. It doesn't share what they write.\n"
	}
	if len(shown) > 0 {
		question += "It also does this, for the first time:\n" + shownChanges(shown, *agent.Owner)
	}
	if address != nil {
		question += fmt.Sprintf("%s already has an address, from an earlier run.\n", termtext.Line(agent.Address))
	}
	computer, err := os.Hostname()
	if err != nil {
		return err
	}
	yes := inBrowser
	if inBrowser {
		if len(effects) == 0 {
			question += onlyTheAgent + "\n"
		}
		fmt.Fprint(m.out, question)
	} else if yes, err = person.Confirm(question + asWhom(person.ID) + fmt.Sprintf("Create and start %s in %s on this computer, %s? You'll be responsible for what it does. [y/N] ", termtext.Line(agent.Address), termtext.Line(team.Name), strings.TrimSuffix(computer, ".local"))); err != nil {
		return err
	}
	if !yes {
		return refuse("permanent_agent_not_made", "Cancelled. aweb-org.yaml is as it was, and %s wasn't created or started.", termtext.Line(agent.Address))
	}

	// What the person read still has to be so.
	now, err := os.ReadFile(orgDefinitionFile)
	if err != nil {
		return err
	}
	gitNow, _ := definitionInGit(ctx, definition, with)
	planNow, err := planOrg(ctx, m.resolver, definition)
	if err != nil {
		return err
	}
	if !bytes.Equal(now, held) || gitNow != git || !reflect.DeepEqual(planNow.current, plan.current) || !reflect.DeepEqual(planNow.changes, plan.changes) {
		return refuse("organization_changed", "aweb-org.yaml, or what is applied of it, changed while you were reading. Nothing was written. Run this again.")
	}
	if err := commitDefinition(ctx, held, with, git, author, email, fmt.Sprintf("Add permanent agent %s to team %s", agent.Name, team.Name)); err != nil {
		return err
	}
	fmt.Fprint(m.out, permanentAgentAdded(agent))
	written, problems, err := readOrgDefinition(ctx)
	if err != nil {
		return err
	}
	if len(problems) > 0 || !bytes.Equal(written.source, with) {
		return refuse("organization_changed", "aweb-org.yaml changed after it was committed, so %s wasn't created. Run this again.", termtext.Line(agent.Name))
	}
	m.agreed, m.effects = with, effects
	err = m.start(ctx, written, team.Name, agent)
	if inBrowser && refusalCode(err) == "declined" {
		// A no in the browser leaves the file as it was, in a commit of its own.
		undone := commitDefinition(ctx, with, definition.source, gitPlace{head: "HEAD"}, author, email, fmt.Sprintf("Take permanent agent %s out of team %s again", agent.Name, team.Name))
		return errors.Join(err, undone)
	}
	return err
}

// permanentAgentAdded says that agent's entry is in the file, and committed.
func permanentAgentAdded(agent orgPermanentAgent) string {
	return fmt.Sprintf("Added %s to aweb-org.yaml and committed it.\n", termtext.Line(agent.Name))
}

// definitionWithAgent is source with agent's entry in team, as the framework
// writes it, or nil: with problems that the file would have, or without where
// its form is one that the framework does not add to.
func definitionWithAgent(ctx context.Context, source []byte, team string, agent orgPermanentAgent) ([]byte, []orgProblem, error) {
	framework, err := foregroundFramework()
	if err != nil {
		return nil, nil, refuse(codeFrameworkRefused, "%v", err)
	}
	said, _, _, err := askDefinitionReader(ctx, framework, source, "--add-permanent-agent", team, agent.Name, agent.Soul, *agent.Owner)
	if err != nil {
		return nil, nil, err
	}
	var answer struct {
		Source   *string      `json:"source"`
		Problems []orgProblem `json:"problems"`
	}
	if err := json.Unmarshal(said, &answer); err != nil {
		return nil, nil, refuse("definition_reader_failed", "the framework's answer about %s is malformed", orgDefinitionFile)
	}
	if answer.Source == nil {
		return nil, answer.Problems, nil
	}
	return []byte(*answer.Source), nil, nil
}

// gitPlace is how Git holds the file here: not at all (init), in no commit
// (first), or in the commit head.
type gitPlace struct {
	init, first bool
	head        string
}

// definitionInGit is how Git holds the file, or why nothing is to be committed
// for a person here. with is the file as it is to be committed.
func definitionInGit(ctx context.Context, definition *orgDefinition, with []byte) (gitPlace, string) {
	here, err := os.Getwd()
	if err != nil {
		return gitPlace{}, "this folder can't be read"
	}
	if here, err = filepath.EvalSymlinks(here); err != nil {
		return gitPlace{}, "this folder can't be read"
	}
	written := createdDefinition(definition)
	ask := exec.CommandContext(ctx, "git", "rev-parse", "--show-toplevel")
	ask.Env = append(os.Environ(), "LC_ALL=C")
	var stderr bytes.Buffer
	ask.Stderr = &stderr
	top, err := ask.Output()
	if err != nil {
		if !strings.Contains(stderr.String(), "not a git repository") {
			return gitPlace{}, "Git can't read this folder: " + strings.TrimSpace(stderr.String())
		}
		if user, err := os.UserHomeDir(); err == nil {
			if real, err := filepath.EvalSymlinks(user); err == nil && real == here {
				return gitPlace{}, "this is your home folder, which I don't put into Git. Move aweb-org.yaml into a folder of its own"
			}
		}
		if !written {
			return gitPlace{}, "the file isn't in Git, and it isn't as aweb org create wrote it, so I can't tell what else would take effect"
		}
		return gitPlace{init: true, first: true}, ""
	}
	if exec.CommandContext(ctx, "git", "cat-file", "-e", "HEAD:./"+orgDefinitionFile).Run() != nil {
		if filepath.Clean(strings.TrimSpace(string(top))) != here {
			return gitPlace{}, "the file is in no commit, and this folder is inside another repository"
		}
		if !written {
			return gitPlace{}, "the file is in no commit, and it isn't as aweb org create wrote it, so I can't tell what else would take effect"
		}
		return gitPlace{first: true}, ""
	}
	head, _ := definitionCommit(ctx, definition.source).(string)
	staged, err := exec.CommandContext(ctx, "git", "cat-file", "blob", ":./"+orgDefinitionFile).Output()
	if head == "" || err != nil || !bytes.Equal(staged, definition.source) && !bytes.Equal(staged, with) {
		return gitPlace{}, "the file has another change that isn't committed"
	}
	return gitPlace{head: head}, ""
}

// createdDefinition is whether definition is the file that aweb org create
// wrote, untouched. The organisation's name is its first line.
func createdDefinition(definition *orgDefinition) bool {
	for _, main := range []bool{true, false} {
		if orgcreate.IsDefinition(definition.source, createdFor(definition, main)) {
			return true
		}
	}
	return false
}

func createdFor(definition *orgDefinition, main bool) []byte {
	line, _, _ := strings.Cut(string(definition.source), "\n")
	return orgcreate.Definition(strings.TrimPrefix(line, "# "), definition.Organization, main)
}

// beforeEntry is definition without agent's entry, when that entry is all that
// is not committed: the committed file, or the one that org create wrote. nil
// for any other file.
func beforeEntry(ctx context.Context, definition *orgDefinition, team string, agent orgPermanentAgent) (*orgDefinition, error) {
	var sources [][]byte
	if committed, err := exec.CommandContext(ctx, "git", "cat-file", "blob", "HEAD:./"+orgDefinitionFile).Output(); err == nil {
		sources = append(sources, committed)
	} else {
		sources = append(orgcreate.Generations(createdFor(definition, true)), orgcreate.Generations(createdFor(definition, false))...)
	}
	for _, source := range sources {
		with, _, err := definitionWithAgent(ctx, source, team, agent)
		if err != nil {
			return nil, err
		}
		if with == nil || !bytes.Equal(with, definition.source) {
			continue
		}
		framework, err := foregroundFramework()
		if err != nil {
			return nil, err
		}
		before, _, err := readDefinitionBy(ctx, framework, source)
		return before, err
	}
	return nil, nil
}

// waitingEffects is what definition, as it is here, would change when it is
// applied: nothing for one that is applied already, and all that it says for
// the untouched file of a new organisation. Of anything else it says why the
// person has to look first.
func waitingEffects(definition *orgDefinition, plan *orgPlan, git gitPlace) (effects []string, why string) {
	if commit, _ := plan.current["definition_commit"].(string); commit != "" {
		if len(plan.uncompared) > 0 {
			return nil, "the applied file can't be read here, so I can't tell what else would take effect"
		}
		if git.first || len(plan.changes) > 0 {
			return nil, "the file has other changes that aren't applied yet"
		}
		return nil, ""
	}
	if !createdDefinition(definition) {
		return nil, "the file was never applied from a commit, so other things would take effect with it"
	}
	effects = fileChanges(&orgDefinition{}, definition)
	if !git.first && !reflect.DeepEqual(plan.changes, effects) || git.first && len(plan.changes) > 0 {
		return nil, "the file differs from what is applied"
	}
	return effects, ""
}

// keysInFolder are what an organisation's directory can hold of private keys: a
// founding's home, an identity, the homes of the agents here, and a key by the
// name that aweb gives it, anywhere: a person's own file may end in .key too.
// The framework writes the same at each start (framework/lib/keys-in-git.mjs).
var keysInFolder = []string{"/.aweb-founder/", ".aw/", "/agents/*/instances/", "signing.key", "grant-signing.key", "encryption-keys/", "credential-update.json"}

// keepKeysOutOfGit has the repository of a first commit here ignore
// keysInFolder: aweb keeps the keys it writes out of a person's commits. It
// changes no file of theirs.
func keepKeysOutOfGit(ctx context.Context) error {
	path, err := exec.CommandContext(ctx, "git", "rev-parse", "--git-path", "info/exclude").Output()
	if err != nil {
		return fmt.Errorf("find Git's list of what it ignores: %w", err)
	}
	exclude := strings.TrimSpace(string(path))
	list := "\n# aweb: private keys\n" + strings.Join(keysInFolder, "\n") + "\n"
	if held, err := os.ReadFile(exclude); err == nil && strings.Contains(string(held), list) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(exclude), 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(exclude, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = file.WriteString(list)
	return errors.Join(err, file.Close())
}

// commitAuthor is who the person is in a commit when their Git has no name for
// them: their address in organization, else the email they signed in with. Both
// are empty when it has one.
func commitAuthor(ctx context.Context, person *personSelection, plan *orgPlan, organization string) (name, email string) {
	known := true
	for _, who := range []string{"GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"} {
		known = known && exec.CommandContext(ctx, "git", "-c", "user.useConfigOnly=true", "var", who).Run() == nil
	}
	if known {
		return "", ""
	}
	if held, err := plan.client.ListDIDAddressesAt(ctx, plan.registryURL, person.ID); err == nil {
		for _, address := range held {
			if address.Domain == organization {
				return address.Name, address.Name + "@" + organization
			}
		}
	}
	if person.Address != "" {
		return person.Address, person.Address
	}
	return "aweb", "aweb@" + organization
}

// commitDefinition writes with in place of held and commits that alone, by
// author when that is not empty; what else is staged stays staged. Where Git
// refuses, the file is as it was.
func commitDefinition(ctx context.Context, held, with []byte, git gitPlace, author, email, message string) error {
	run := func(env []string, args ...string) error {
		command := exec.CommandContext(ctx, "git", args...)
		command.Env = append(os.Environ(), env...)
		if said, err := command.CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(string(said)))
		}
		return nil
	}
	if git.init {
		if err := run(nil, "init", "-q"); err != nil {
			return refuse("definition_not_committed", "Git wasn't started here, and nothing was changed. %v", err)
		}
	}
	if git.first {
		if err := keepKeysOutOfGit(ctx); err != nil {
			return refuse("definition_not_committed", "Nothing was committed or created: Git here couldn't be told to leave private keys out. %v", err)
		}
	}
	var env []string
	if author != "" {
		env = []string{"GIT_AUTHOR_NAME=" + author, "GIT_AUTHOR_EMAIL=" + email, "GIT_COMMITTER_NAME=" + author, "GIT_COMMITTER_EMAIL=" + email}
	}
	err := os.WriteFile(orgDefinitionFile, with, 0o644)
	if err == nil {
		err = run(nil, "add", "--", orgDefinitionFile)
	}
	if err == nil {
		err = run(env, "commit", "-q", "--only", "-m", message, "--", orgDefinitionFile)
	}
	if err == nil {
		return nil
	}
	restored := os.WriteFile(orgDefinitionFile, held, 0o644)
	if git.first {
		_ = run(nil, "rm", "-q", "--cached", "--ignore-unmatch", "--", orgDefinitionFile)
	} else {
		_ = run(nil, "reset", "-q", "--", orgDefinitionFile)
	}
	if restored != nil {
		return fmt.Errorf("aweb-org.yaml wasn't committed (%v), and could not be put back: %w", err, restored)
	}
	return refuse("definition_not_committed", "Nothing was created: aweb-org.yaml couldn't be committed, and it is as it was. %v", err)
}
