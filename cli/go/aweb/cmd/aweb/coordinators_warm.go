package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/spf13/cobra"
)

// The warm coordinator is an agent that runs, knows the channel and waits, so
// that a person's next new message needs no start (docs/coordinators.md, "The
// setting"). The organisation's file names its soul, for a team:
// `warm-coordinator: <soul>`, or a list of souls, each with a warm coordinator
// of its own; without the key nothing is started.

const (
	codeWarmStartFailed = "warm_start_failed"
	// exitWarmStartFailed says that the same command, or after a take `warm
	// --ensure`, can be run again (EX_TEMPFAIL).
	exitWarmStartFailed = 75
	// warmNameTries is how many names a start tries: a name is given once,
	// and a used one is refused.
	warmNameTries = 5
)

// warmTask is the task of a warm agent of soul in team. What such an agent
// does is in its own instructions, which come from its soul and its
// capabilities (aweb's own words for it: aweb.threads, "The warm agent"), and
// never from this client.
func warmTask(soul, team string) string {
	return fmt.Sprintf("You are the warm agent of your soul, %s, in team %s.\n", lastName(soul), team) +
		"You run so that the person's next new thread has an agent with no start time.\n" +
		"Your instructions say what a warm agent of your soul does: do that now.\n"
}

// warmNameSuffix is the new part of a warm coordinator's name; tests may set
// it.
var warmNameSuffix = func() (string, error) {
	var random [3]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(random[:]), nil
}

func newCoordinatorsWarmCommand() *cobra.Command {
	var ensure bool
	var dir string
	var soul soulFlag
	command := &cobra.Command{
		Use:   "warm [--ensure | --dir <directory> --team <team>] [--soul <soul>]",
		Short: "The coordinator that runs and waits for the person's next new message",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("dir") {
				return warmOfTeam(cmd, dir, soul.named(cmd), ensure)
			}
			c, err := selectedCoordinator(cmd)
			if err != nil {
				return err
			}
			c.named = soul.named(cmd)
			if !ensure {
				now, err := c.warmNow(cmd.Context())
				if err != nil {
					return err
				}
				return now.write(cmd, "your team")
			}
			ensured, err := c.ensureWarm(cmd.Context(), false)
			if err != nil {
				return notStarted(err, "")
			}
			if jsonOutput(cmd) {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(ensured.answer())
			}
			_, err = io.WriteString(cmd.OutOrStdout(), ensured.said())
			return err
		},
	}
	command.Flags().BoolVar(&ensure, "ensure", false, "Start one when there is none and the organization's file names its soul")
	command.Flags().StringVar(&dir, "dir", "", "Read for the --team of the organization in this directory, which you trust, as no agent")
	soul.add(command)
	return command
}

// warmOfTeam answers `warm --dir <directory> --team <team>`: who the warm
// coordinator of that team is, of the first soul that the file names or of
// soul (nil: none was given), for a caller that is no agent. It reads no
// identity, starts no agent, and writes nothing in dir. The caller trusts dir,
// as for `aweb status`: the framework's status runs the session provider that
// an agent's home in it records.
func warmOfTeam(cmd *cobra.Command, dir string, soul *string, ensure bool) error {
	if ensure || cmd.Flags().Changed("identity-home") {
		return usage("--dir reads as no agent: it goes with --team, and not with --ensure or --identity-home, which are an agent's")
	}
	named, err := cmd.Flags().GetString("team")
	if err != nil {
		return err
	}
	team, domain, qualified := strings.Cut(strings.TrimSpace(named), ":")
	if dir == "" || team == "" {
		return usage("usage: aweb coordinators warm --dir <the organization's directory> --team <a team's name in its %s>", orgDefinitionFile)
	}
	c, err := folderCoordinator(dir, team)
	if err != nil {
		return err
	}
	c.named = soul
	definition, err := c.definition(cmd.Context())
	if err != nil {
		return err
	}
	// An agent's team is in the file, or was. A name that a program gives and
	// that is not there is a mistake, never "off".
	if (qualified && domain != definition.Organization) || !slices.ContainsFunc(definition.Teams, func(t orgTeam) bool { return t.Name == team }) {
		return refuse(codeTeamUnknown, "%s names no team %q", filepath.Join(c.folder, orgDefinitionFile), named)
	}
	now, err := c.warmNowOf(cmd.Context(), definition)
	if err != nil {
		return err
	}
	return now.write(cmd, "team "+team)
}

func newCoordinatorsTakeCommand() *cobra.Command {
	var flags lineFlags
	command := &cobra.Command{
		Use:   takeUse,
		Short: "Post what you took, and start the next warm coordinator of your soul",
		Args:  oneLineArg(takeUse),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := selectedCoordinator(cmd)
			if err != nil {
				return err
			}
			raw, err := flags.line(cmd, args)
			if err != nil {
				return err
			}
			line, err := c.post(kindTook, raw, flags)
			if err != nil {
				return err
			}
			asJSON, out := jsonOutput(cmd), cmd.OutOrStdout()
			if !asJSON {
				// Said before the start, which can take a minute: whoever
				// ends this command early knows that the line is there.
				if err := writePosted(out, line); err != nil {
					return err
				}
			}
			ensured, err := c.ensureWarm(cmd.Context(), true)
			if err != nil {
				refused := notStarted(err, "The line is posted: do not post it again. ")
				refused.fields = map[string]any{"posted": line}
				return refused
			}
			if asJSON {
				answer := ensured.answer()
				answer["posted"] = line
				return json.NewEncoder(out).Encode(answer)
			}
			_, err = io.WriteString(out, ensured.said())
			return err
		},
	}
	flags.add(command)
	return command
}

// notStarted is the refusal of a command that could not make sure that there
// is a warm coordinator; before says what it did. A soul that the file does not
// name is refused as it is: the same command, run again, is refused again.
func notStarted(err error, before string) *refusal {
	code := codeWarmStartFailed
	var inner *refusal
	if errors.As(err, &inner) {
		if inner.code == codeSoulUnknown {
			return inner
		}
		code = inner.code
	}
	return &refusal{code: code, exit: exitWarmStartFailed,
		message: before + "No warm coordinator was started: " + strings.TrimRight(oneLineError(err), ".") + ". Run aweb coordinators warm --ensure again later"}
}

// warmAgent is an agent that the warm record names.
type warmAgent struct {
	Agent string  `json:"agent"`
	Soul  string  `json:"soul"`
	State *string `json:"state"`
}

// warmNow is who the warm coordinator of a soul of the agent's team is.
type warmNow struct {
	// soul is that soul, as the organisation's file names it, "" when it names
	// none: off.
	soul string
	warm *warmAgent
	// earlier is the agent that the record names and that took no work, when
	// it is stopped or failed: it is not warm, and nobody waits in it.
	earlier *warmAgent
}

// answer is the --json of `warm`: the warm coordinator, or why there is none.
func (w warmNow) answer() map[string]any {
	switch {
	case w.warm != nil:
		return map[string]any{"warm": w.warm}
	case w.soul == "":
		return map[string]any{"warm": nil, "why": "off"}
	}
	return map[string]any{"warm": nil, "why": "none"}
}

// said is the text of `warm`; team is how it names the team.
func (w warmNow) said(team string) string {
	switch {
	case w.warm != nil:
		return fmt.Sprintf("The warm coordinator is %s (%s).\n", w.warm.Agent, stateWord(w.warm.State))
	case w.soul == "":
		return "off: " + orgDefinitionFile + " names no warm-coordinator for " + team + ", so none is started.\n"
	case w.earlier != nil:
		return fmt.Sprintf("There is no warm coordinator: %s is %s.\n", w.earlier.Agent, stateWord(w.earlier.State))
	}
	return "There is no warm coordinator.\n"
}

// write writes the answer of `warm` as cmd was asked for it; team is how the
// text names the team.
func (w warmNow) write(cmd *cobra.Command, team string) error {
	if jsonOutput(cmd) {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(w.answer())
	}
	_, err := io.WriteString(cmd.OutOrStdout(), w.said(team))
	return err
}

// warmEnsured is what `warm --ensure` did.
type warmEnsured struct {
	warmNow
	started bool
	// launch is the launch configuration that the start named, "" for none.
	launch string
}

// startedAgent is the agent that a start made. LaunchConfig is null when the
// start named no launch configuration, so that such a start is seen: the agent
// then has its soul's `launch:` and the machine's default (warmLaunch).
type startedAgent struct {
	warmAgent
	LaunchConfig *string `json:"launch_config"`
}

func (w warmEnsured) answer() map[string]any {
	answer := w.warmNow.answer()
	answer["started"] = w.started
	if w.started {
		agent := startedAgent{warmAgent: *w.warm}
		if w.launch != "" {
			agent.LaunchConfig = &w.launch
		}
		answer["warm"] = agent
	}
	if w.earlier != nil {
		answer["earlier"] = w.earlier
	}
	return answer
}

func (w warmEnsured) said() string {
	if !w.started {
		return w.warmNow.said("your team")
	}
	launch := "no named launch configuration"
	if w.launch != "" {
		launch = "the launch configuration " + w.launch
	}
	said := fmt.Sprintf("Started the warm coordinator %s (%s), with %s.\n", w.warm.Agent, stateWord(w.warm.State), launch)
	if w.earlier != nil {
		said += w.earlier.retireIt() + ".\n"
	}
	return said
}

// retireIt names an earlier warm coordinator that does not run, so that it
// does not stay unseen: this client retires nothing.
func (w warmAgent) retireIt() string {
	return fmt.Sprintf("The earlier warm coordinator %s is %s: retire it (aweb retire %s)", w.Agent, stateWord(w.State), w.Agent)
}

// warmNow reads the organisation's file, the warm record, the channel and,
// when they leave an agent that may be warm, the agents. The warm coordinator
// is the agent of the record while it exists, runs (or its state is not
// known, or its start is on its way), is not being retired, and took nothing.
func (c *coordinator) warmNow(ctx context.Context) (warmNow, error) {
	definition, err := c.definition(ctx)
	if err != nil {
		return warmNow{}, err
	}
	return c.warmNowOf(ctx, definition)
}

// warmNowOf is warmNow with the organisation's file as it was read.
func (c *coordinator) warmNowOf(ctx context.Context, definition *orgDefinition) (warmNow, error) {
	ch, err := c.channelIn(definition)
	if err != nil {
		return warmNow{}, err
	}
	place, err := warmPlaceOf(c.dir, c.team, ch)
	if err != nil {
		return warmNow{}, err
	}
	records, err := readWarmRecords(place)
	if err != nil {
		return warmNow{}, err
	}
	return c.warmNowIn(ctx, ch.soul, records)
}

// warmNowIn is warmNow of soul, with the records of its place. A record of
// another soul, which the file named before, is not soul's.
func (c *coordinator) warmNowIn(ctx context.Context, soul string, records warmRecords) (warmNow, error) {
	now := warmNow{soul: soul}
	if soul == "" || records.soulOf(c.team) != lastName(soul) {
		return now, nil
	}
	record := records.Teams[c.team]
	page, _, err := c.store.After("")
	if err != nil {
		return warmNow{}, fmt.Errorf("read the coordinators' channel: %w", err)
	}
	if slices.ContainsFunc(page.Lines, func(line storedLine) bool { return line.Agent == record.Agent && line.Kind == kindTook }) {
		return now, nil
	}
	rows, err := agentsNow(ctx, c.folder)
	if err != nil {
		return warmNow{}, &refusal{code: codeAgentsCheckUnavailable, exit: exitParentCheckUnavailable,
			message: "whether the warm coordinator still runs could not be read now (" + err.Error() + "); run the command again"}
	}
	for _, row := range rows {
		if row.Instance != record.Agent || row.retiring() {
			continue
		}
		agent := &warmAgent{Agent: record.Agent, Soul: record.Soul, State: liveStateSaid(row)}
		if state := agent.State; state != nil && (*state == liveStateStopped || *state == liveStateFailed) {
			now.earlier = agent
		} else {
			now.warm = agent
		}
	}
	return now, nil
}

// definition is the organisation's file, which must be valid.
func (c *coordinator) definition(ctx context.Context) (*orgDefinition, error) {
	path := filepath.Join(c.folder, orgDefinitionFile)
	source, err := os.ReadFile(path)
	definition, problems, err := readOrgDefinitionOf(ctx, source, err)
	if err != nil {
		return nil, err
	}
	if definition == nil {
		return nil, refuse("definition_invalid", "%s is not valid (%s): run aweb org check in its directory", path, howMany(len(problems), "problem"))
	}
	return definition, nil
}

// ensureWarm starts a warm coordinator of the soul that the command acts for,
// when the organisation's file names one and it has none. The lock of that
// soul's record is held around the check, the start and the record, so that two
// callers start one agent, and no caller waits for another soul's start. mine:
// the caller took work, and is no longer the warm one when the record names it.
func (c *coordinator) ensureWarm(ctx context.Context, mine bool) (ensured warmEnsured, err error) {
	// What refuses the command does it here, before anything is written.
	ch, place, err := c.warmPlace(ctx)
	if err != nil {
		return warmEnsured{}, err
	}
	if err := makeCoordinatorsDir(c.dir); err != nil {
		return warmEnsured{}, err
	}
	lock, err := awconfig.LockExclusive(place.lock())
	if err != nil {
		return warmEnsured{}, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	// The wait for the lock can be long, and the file or the records another
	// one after it.
	for held := place; ; held = place {
		if ch, place, err = c.warmPlace(ctx); err != nil {
			return warmEnsured{}, err
		}
		if place == held {
			break
		}
		if err := lock.Close(); err != nil {
			return warmEnsured{}, err
		}
		if lock, err = awconfig.LockExclusive(place.lock()); err != nil {
			return warmEnsured{}, err
		}
	}
	records, err := readWarmRecords(place)
	if err != nil {
		return warmEnsured{}, err
	}
	if mine && records.Teams[c.team].Agent == c.record.Instance {
		delete(records.Teams, c.team)
		if err := records.write(place); err != nil {
			return warmEnsured{}, err
		}
	}
	now, err := c.warmNowIn(ctx, ch.soul, records)
	if err != nil || now.soul == "" || now.warm != nil {
		return warmEnsured{warmNow: now}, err
	}
	launch := c.warmLaunch(now.soul)
	name, err := c.startWarm(ctx, place, records, now.soul, launch, lock.HeldBy)
	if err != nil {
		if now.earlier != nil {
			err = fmt.Errorf("%w. %s", err, now.earlier.retireIt())
		}
		return warmEnsured{}, err
	}
	now.warm = &warmAgent{Agent: name, Soul: now.soul}
	// The agent is started and recorded: its state is only said, so a read
	// that fails leaves it not known.
	if rows, err := agentsNow(ctx, c.folder); err == nil {
		for _, row := range rows {
			if row.Instance == name {
				now.warm.State = liveStateSaid(row)
			}
		}
	}
	return warmEnsured{warmNow: now, started: true, launch: launch}, nil
}

// warmPlace is the channel that the command acts for, by the organisation's
// file as it is now, and where the warm record of its soul is.
func (c *coordinator) warmPlace(ctx context.Context) (channel, warmPlace, error) {
	ch, err := c.channel(ctx)
	if err != nil {
		return channel{}, warmPlace{}, err
	}
	place, err := warmPlaceOf(c.dir, c.team, ch)
	return ch, place, err
}

// warmLaunch is the launch configuration that a start of soul names: the one
// that the caller was started with, when the caller is of that soul itself.
// Only the machine knows its configurations, and no file says which one a
// soul is meant to have there: whoever starts the first coordinator names it,
// and each one hands it to the next. "" names none, and the start follows the
// soul's own `launch:`: for a caller of another soul, and for one that has the
// machine's default, which such a start gets by itself.
func (c *coordinator) warmLaunch(soul string) string {
	if c.record.Launch.Default || !c.record.isOf(soul) {
		return ""
	}
	return c.record.Launch.Config
}

// startWarm starts an agent of soul under a new name, as `aweb spawn` does,
// at the top level and with the launch configuration launch ("": it names
// none), and records it in place.
// It is recorded before its start, and the start holds the place's lock too
// (held): when this command is ended in the start, which then goes on without
// it, the next one waits for the start and finds its agent. A record of a start
// that failed names no agent that runs.
func (c *coordinator) startWarm(ctx context.Context, place warmPlace, records warmRecords, soul, launch string, held func(*exec.Cmd)) (string, error) {
	framework, err := foregroundFramework()
	if err != nil {
		return "", refuse(codeFrameworkRefused, "%v", err)
	}
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return "", refuse(codeFrameworkRefused, "%v", err)
	}
	task, err := os.CreateTemp("", "aweb-warm-coordinator-*.md")
	if err != nil {
		return "", err
	}
	defer os.Remove(task.Name())
	_, err = task.WriteString(warmTask(soul, c.team))
	if err = errors.Join(err, task.Close()); err != nil {
		return "", err
	}
	for try := 1; ; try++ {
		suffix, err := warmNameSuffix()
		if err != nil {
			return "", err
		}
		// A soul of a file may be named with its repository: <repository>/<soul>.
		name := lastName(soul) + "-" + suffix
		records.Teams[c.team] = warmRecord{Agent: name, Soul: soul, At: coordinatorsNow().UTC().Truncate(time.Second).Format(time.RFC3339)}
		if err := records.write(place); err != nil {
			return "", err
		}
		args := []string{"spawn", soul, "--team", c.team, "--name", name, "--task-file", task.Name(), "--dir", c.folder, "--json"}
		if launch != "" {
			args = append(args, "--launch-config", launch)
		}
		start := exec.CommandContext(ctx, interpreter.Path, append([]string{proof.Launcher}, args...)...)
		held(start)
		_, err = frameworkJSON(start, args)
		if err == nil {
			return name, nil
		}
		if try == warmNameTries || !nameIsUsed(err) {
			return "", fmt.Errorf("the start of %s failed: %s", name, oneLineError(err))
		}
	}
}

// nameIsUsed tells whether a start was refused for its name alone, and made
// nothing: the service gave the name before (alias_active, in the words of
// the messaging hook's failure), or an agent here has it.
func nameIsUsed(err error) bool {
	var refused *frameworkError
	if !errors.As(err, &refused) {
		return false
	}
	return refused.Code == "E_INSTANCE_NAME_TAKEN" || refused.Code == "E_PLACEMENT_TAKEN" || strings.Contains(refused.Message, "alias_active")
}
