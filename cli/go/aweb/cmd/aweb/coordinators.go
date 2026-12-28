package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// `aweb coordinators` is the channel of an organisation's coordinators, the
// agents that hold top-level threads with a person (docs/coordinators.md).
// Each says in one line what it took, what is new, what was decided or what it
// asks, and reads the lines of the others. The person never sees it. The stream
// bridge gives the new lines to an agent (coordinators_unread.go).

const (
	codeNotACoordinator    = "not_a_coordinator"
	codeNotAnAgent         = "not_an_agent"
	codeNotInAnOrg         = "not_in_an_organization"
	codeTeamUnknown        = "team_unknown"
	codeLineThreadInvalid  = "line_thread_invalid"
	codeLineKindInvalid    = "line_kind_invalid"
	coordinatorReadDefault = 200
)

// coordinatorsNow is the time of a line; tests may set it.
var coordinatorsNow = time.Now

func newCoordinatorsCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "coordinators",
		Short: "What the coordinators of the organization say to each other, and the ones that are kept warm",
		Long: "The channel of the organization's coordinators: the agents that hold top-level threads with a person.\n" +
			"Run each command from an agent's home, as that agent; only warm --dir is also for another program. Each takes --json.\n\n" +
			"  aweb coordinators post \"<line>\" [--thread <conversation_id>] [--task <slug>] [--done]\n" +
			"      say in one line what you took, or with --done what you no longer hold\n" +
			"  aweb coordinators post \"<line>\" --kind update|decision|question [--thread <conversation_id>] [--task <slug>]\n" +
			"      say what the others need to know (update), what was decided (decision), or ask them (question).\n" +
			"      An agent behind the stream bridge gets the new lines at the top of its next turn; a question also starts\n" +
			"      a turn of each other coordinator that runs, so an agent asks at most 3 in 60 minutes\n" +
			"  aweb coordinators read [--all] [--limit n] [--soul <soul>]\n" +
			"      the lines that you did not read yet, or every line\n" +
			"  aweb coordinators holds [--soul <soul>]\n" +
			"      who holds what now\n" +
			"  aweb coordinators warm [--ensure] [--soul <soul>]\n" +
			"      the coordinator that runs and waits for the person's next new message; --ensure starts one when there is none\n" +
			"  aweb coordinators warm --dir <organization's directory> --team <team> [--soul <soul>]\n" +
			"      the same read for a program that is no agent; it starts no agent. A program in the directory can run as you:\n" +
			"      give one that you trust, as for aweb status, and never one from a request\n" +
			"  aweb coordinators take \"<line>\" [--thread <conversation_id>] [--task <slug>]\n" +
			"      post what you took, and start the next warm coordinator of your soul\n\n" +
			"With --body-file <file> in the place of \"<line>\", post and take read the line from a file. Use it for the words of\n" +
			"another one: in double quotes, a shell runs what stands in backticks.\n\n" +
			"When the team's warm-coordinator names several souls, each has its own channel and its own warm coordinator.\n" +
			"A command acts for your own soul, or for the first of them when yours is not named; --soul names another one.",
	}
	command.AddCommand(newCoordinatorsPostCommand(), newCoordinatorsReadCommand(), newCoordinatorsHoldsCommand(),
		newCoordinatorsWarmCommand(), newCoordinatorsTakeCommand(), newCoordinatorsUnreadCommand())
	return command
}

// coordinator is the agent that runs the command, and the channel of its
// organisation. A read for a team that no agent runs (folderCoordinator) has
// no record and no home.
type coordinator struct {
	record *agentRecord
	// team is the team's name in the organisation's file: the agent's own.
	team string
	// home is the agent's own home, folder the organisation's, and dir the
	// channel's folder in it.
	home, folder, dir string
	store             coordinatorStore
	// named is the soul that --soul gave, or nil.
	named *string
}

func selectedCoordinator(cmd *cobra.Command) (*coordinator, error) {
	seat, err := selectedMessagingHome(cmd)
	if err != nil {
		return nil, err
	}
	record, err := agentRecordOf(seat)
	if err != nil {
		return nil, err
	}
	if record == nil || record.Instance == "" {
		return nil, refuse(codeNotAnAgent, "aweb coordinators runs from an agent's home, as that agent: %s is no agent's", seat.Root)
	}
	folder := strings.TrimSpace(record.Workspace.Deployment)
	if folder != "" {
		if _, err := os.Stat(filepath.Join(folder, orgDefinitionFile)); errors.Is(err, fs.ErrNotExist) {
			folder = ""
		} else if err != nil {
			return nil, err
		}
	}
	if folder == "" {
		return nil, refuse(codeNotInAnOrg, "%s is an agent of no organization's directory (the one that holds %s), so it has no coordinators' channel", record.Instance, orgDefinitionFile)
	}
	dir := filepath.Join(folder, coordinatorsDir)
	return &coordinator{record: record, team: strings.TrimSpace(record.DefaultTeam.Label), home: filepath.Dir(seat.Root), folder: folder, dir: dir, store: coordinatorFile{dir}}, nil
}

// folderCoordinator is the channel of the organisation whose directory is
// folder, for a read of team by a caller that is no agent. It reads no
// identity. What such a caller sees is what the files' modes and `aweb status`
// give it already.
func folderCoordinator(folder, team string) (*coordinator, error) {
	folder, err := filepath.Abs(folder)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(folder, orgDefinitionFile)); errors.Is(err, fs.ErrNotExist) {
		return nil, refuse(codeNotInAnOrg, "%s is no organization's directory: it holds no %s", folder, orgDefinitionFile)
	} else if err != nil {
		return nil, err
	}
	dir := filepath.Join(folder, coordinatorsDir)
	return &coordinator{team: team, folder: folder, dir: dir, store: coordinatorFile{dir}}, nil
}

// lineFlags are the flags of a line.
type lineFlags struct{ thread, task, file string }

func (f *lineFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.thread, "thread", "", "The conversation ID of the thread that you took")
	cmd.Flags().StringVar(&f.task, "task", "", "The slug of the Task that you took")
	cmd.Flags().StringVar(&f.file, "body-file", "", "Read the line from this file, so that no shell reads the words of others")
}

// line is the text that the command was given: its argument, or what the file
// of --body-file holds.
func (f *lineFlags) line(cmd *cobra.Command, args []string) (string, error) {
	if !cmd.Flags().Changed("body-file") {
		return args[0], nil
	}
	text, err := readFileBounded(f.file, maxBodyFileBytes)
	if err != nil {
		return "", fmt.Errorf("read the line from %q: %w; nothing was posted", f.file, err)
	}
	return string(text), nil
}

func oneLineArg(use string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		want := 1
		if cmd.Flags().Changed("body-file") {
			want = 0
		}
		if len(args) != want {
			return usage("usage: aweb coordinators %s: the line is one argument, in quotes, or the text of --body-file", use)
		}
		return nil
	}
}

const (
	postUse = `post "<line>"|--body-file <file> [--thread <conversation_id>] [--task <slug>] [--done | --kind update|decision|question]`
	takeUse = `take "<line>"|--body-file <file> [--thread <conversation_id>] [--task <slug>]`
)

func newCoordinatorsPostCommand() *cobra.Command {
	var flags lineFlags
	var done bool
	var kind string
	command := &cobra.Command{
		Use:   postUse,
		Short: "Say in one line what you took, what you no longer hold (--done), or what the others need (--kind)",
		Args:  oneLineArg(postUse),
		RunE: func(cmd *cobra.Command, args []string) error {
			if done {
				if cmd.Flags().Changed("kind") {
					return usage("--done is a kind of its own: give --done or --kind, not both")
				}
				kind = kindDone
			}
			c, err := selectedCoordinator(cmd)
			if err != nil {
				return err
			}
			raw, err := flags.line(cmd, args)
			if err != nil {
				return err
			}
			line, err := c.post(kind, raw, flags)
			if err != nil {
				return err
			}
			if jsonOutput(cmd) {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"posted": line})
			}
			return writePosted(cmd.OutOrStdout(), line)
		},
	}
	flags.add(command)
	command.Flags().BoolVar(&done, "done", false, "You no longer hold that thread or Task")
	command.Flags().StringVar(&kind, "kind", kindTook, "What the line is: took or done (at most 200 characters), or update, decision or question (at most 500)")
	return command
}

func jsonOutput(cmd *cobra.Command) bool {
	asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
	return asJSON
}

func writePosted(out io.Writer, line coordinatorLine) error {
	_, err := fmt.Fprintf(out, "Posted: %s\n", line.text())
	return err
}

// post checks and appends one line of the agent.
func (c *coordinator) post(kind, raw string, flags lineFlags) (coordinatorLine, error) {
	if !c.mayPost() {
		return coordinatorLine{}, refuse(codeNotACoordinator, "%s may not post: only an agent whose soul holds top-level threads (threads: { topLevel: true } in its soul.yaml) writes in the coordinators' channel; nothing was posted", c.record.Instance)
	}
	most, known := coordinatorLineMax[kind]
	if !known {
		return coordinatorLine{}, refuse(codeLineKindInvalid, "--kind is took, done, update, decision or question, not %q; nothing was posted", kind)
	}
	text, err := coordinatorText(raw, most)
	if err != nil {
		return coordinatorLine{}, err
	}
	line := coordinatorLine{V: coordinatorsVersion, At: coordinatorsNow().UTC().Truncate(time.Second).Format(time.RFC3339),
		Agent: c.record.Instance, Soul: c.record.Agent, Kind: kind, Text: text}
	if thread := strings.TrimSpace(flags.thread); flags.thread != "" {
		if !conversationUUID.MatchString(thread) {
			return coordinatorLine{}, refuse(codeLineThreadInvalid, "--thread must be a lowercase conversation UUID, not %q; nothing was posted", flags.thread)
		}
		line.Thread = &thread
	}
	if task := strings.TrimSpace(flags.task); flags.task != "" {
		if !taskSlug.MatchString(task) {
			return coordinatorLine{}, refuse(codeTaskInvalid, "--task must be a Task's slug (lowercase letters, digits and dashes, at most 64, not a dash first), not %q; nothing was posted", flags.task)
		}
		line.Task = &task
	}
	if err := line.check(); err != nil {
		return coordinatorLine{}, fmt.Errorf("the line of %s cannot be posted: %w", c.record.Instance, err)
	}
	if kind == kindQuestion {
		if err := c.mayAsk(); err != nil {
			return coordinatorLine{}, err
		}
	}
	if err := c.store.Append(line); err != nil {
		return coordinatorLine{}, fmt.Errorf("the line was not posted: %w", err)
	}
	return line, nil
}

// mayPost tells whether the agent is a coordinator: its soul may hold top-level
// threads.
func (c *coordinator) mayPost() bool {
	return c.record.TopLevelThreads != nil && *c.record.TopLevelThreads
}

// row is a line as a list prints it: when, who, and text.
func (l coordinatorLine) row() string { return l.when() + "  " + l.Agent + "  " + l.text() + "\n" }

// text is a line's kind, text, thread and Task as they are printed. The text
// is another agent's: it is in quotes, with its own quotes and every
// character that a terminal may act on escaped, so that no line can look
// like the command's own words.
func (l coordinatorLine) text() string {
	fields := []string{l.Kind, strconv.Quote(l.Text)}
	if l.Thread != nil {
		fields = append(fields, "thread "+*l.Thread)
	}
	if l.Task != nil {
		fields = append(fields, "task "+*l.Task)
	}
	return strings.Join(fields, "  ")
}

// when is a line's time as it is printed, in UTC.
func (l coordinatorLine) when() string {
	at, err := time.Parse(time.RFC3339, l.At)
	if err != nil {
		return l.At
	}
	return at.UTC().Format("2006-01-02 15:04Z")
}

func newCoordinatorsReadCommand() *cobra.Command {
	var all bool
	var limit int
	var soul soulFlag
	command := &cobra.Command{
		Use:   "read [--all] [--limit n] [--soul <soul>]",
		Short: "The lines that you did not read yet, the oldest first; with --all every line",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 1 {
				return usage("--limit is at least 1, not %d", limit)
			}
			c, err := selectedCoordinator(cmd)
			if err != nil {
				return err
			}
			c.named = soul.named(cmd)
			ch, err := c.channel(cmd.Context())
			if err != nil {
				return err
			}
			read, err := c.read(ch, all, limit)
			if err != nil {
				return err
			}
			if err := read.write(cmd.OutOrStdout(), jsonOutput(cmd)); err != nil {
				return err
			}
			// Only what was shown is read: a cursor that cannot be kept
			// shows it again.
			if all {
				return nil
			}
			return writeCoordinatorCursor(coordinatorCursorFile(c.home, ch.other), read.next)
		},
	}
	command.Flags().BoolVar(&all, "all", false, "Every line, also what you read: the newest --limit of them")
	command.Flags().IntVar(&limit, "limit", coordinatorReadDefault, "At most this many lines")
	soul.add(command)
	return command
}

// coordinatorRead is what a read shows, and the cursor after it.
type coordinatorRead struct {
	Lines []coordinatorLine `json:"lines"`
	// Older is how many lines before these are not shown, and More how many
	// new ones after them are left for the next read.
	Older      int `json:"older"`
	More       int `json:"more"`
	Unreadable int `json:"unreadable"`
	next       string
	all        bool
	// other is the soul whose channel it is, when it is not the agent's own.
	other string
}

// read is every line of the channel ch (all), or its lines of the other
// agents after this agent's cursor: its own count as read. A first read, of an
// agent with no cursor, shows the newest limit and is then at the end; a later
// one shows the oldest limit and leaves the rest unread.
func (c *coordinator) read(ch channel, all bool, limit int) (coordinatorRead, error) {
	cursor, later := "", false
	if !all {
		var err error
		if cursor, later, err = readCoordinatorCursor(coordinatorCursorFile(c.home, ch.other)); err != nil {
			return coordinatorRead{}, err
		}
	}
	page, known, err := c.store.After(cursor)
	if err != nil {
		return coordinatorRead{}, fmt.Errorf("read the coordinators' channel: %w", err)
	}
	later = later && known
	read := coordinatorRead{Lines: []coordinatorLine{}, Unreadable: page.Unreadable, next: page.End, all: all, other: ch.other}
	var lines []storedLine
	for _, line := range page.Lines {
		if ch.has(line.coordinatorLine) && (all || line.Agent != c.record.Instance) {
			lines = append(lines, line)
		}
	}
	if over := len(lines) - limit; over > 0 {
		if later {
			read.More, lines = over, lines[:limit]
			read.next = lines[limit-1].After
		} else {
			read.Older, lines = over, lines[over:]
		}
	}
	for _, line := range lines {
		read.Lines = append(read.Lines, line.coordinatorLine)
	}
	return read, nil
}

func (r coordinatorRead) write(out io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(out).Encode(r)
	}
	var text strings.Builder
	if r.Older > 0 {
		soul := ""
		if r.other != "" {
			soul = " --soul " + r.other
		}
		fmt.Fprintf(&text, "%s not shown: aweb coordinators read --all --limit %d%s shows them.\n", howMany(r.Older, "older line"), r.Older+len(r.Lines), soul)
	}
	for _, line := range r.Lines {
		text.WriteString(line.row())
	}
	switch {
	case len(r.Lines) == 0 && r.all:
		text.WriteString("No lines yet.\n")
	case len(r.Lines) == 0:
		text.WriteString("No new lines (--all shows every line).\n")
	case r.More > 0:
		fmt.Fprintf(&text, "%s: run it again.\n", howMany(r.More, "more new line"))
	}
	text.WriteString(unreadableSaid(r.Unreadable))
	_, err := io.WriteString(out, text.String())
	return err
}

func unreadableSaid(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%s could not be read, and %s skipped.\n", howMany(n, "line"), plural(n, "is", "are"))
}

func newCoordinatorsHoldsCommand() *cobra.Command {
	var soul soulFlag
	command := &cobra.Command{
		Use:   "holds [--soul <soul>]",
		Short: "Who holds what now, from the channel alone",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := selectedCoordinator(cmd)
			if err != nil {
				return err
			}
			c.named = soul.named(cmd)
			ch, err := c.channel(cmd.Context())
			if err != nil {
				return err
			}
			page, _, err := c.store.After("")
			if err != nil {
				return fmt.Errorf("read the coordinators' channel: %w", err)
			}
			lines := slices.DeleteFunc(page.Lines, func(line storedLine) bool { return !ch.has(line.coordinatorLine) })
			rows, err := agentsNow(cmd.Context(), c.folder)
			if err != nil {
				return &refusal{code: codeAgentsCheckUnavailable, exit: exitParentCheckUnavailable,
					message: "which agents still exist could not be read now (" + err.Error() + "); run the command again"}
			}
			holds := holdsOf(lines, rows)
			holds.Unreadable = page.Unreadable
			return holds.write(cmd.OutOrStdout(), jsonOutput(cmd))
		},
	}
	soul.add(command)
	return command
}

// coordinatorHolds is who holds what: the agents that exist, in the order of
// their first lines.
type coordinatorHolds struct {
	Holds []agentHolds `json:"holds"`
	// Ended is how many agents that no longer exist, or that are being
	// retired, still had something that they never said done.
	Ended      int `json:"ended"`
	Unreadable int `json:"unreadable"`
}

type agentHolds struct {
	Agent string            `json:"agent"`
	Soul  string            `json:"soul"`
	State *string           `json:"state"`
	Lines []coordinatorLine `json:"lines"`
}

// holdsOf is, of lines, what each agent of rows took and did not say done
// after it. A line of another kind says nothing of it.
func holdsOf(lines []storedLine, rows []statusRow) coordinatorHolds {
	lines = slices.DeleteFunc(slices.Clone(lines), func(line storedLine) bool { return line.Kind != kindTook && line.Kind != kindDone })
	open := openOf(lines)
	exists := map[string]statusRow{}
	for _, row := range rows {
		if !row.retiring() {
			exists[row.Instance] = row
		}
	}
	holds := coordinatorHolds{Holds: []agentHolds{}}
	for _, line := range lines {
		took := open[line.Agent]
		if len(took) == 0 {
			continue
		}
		delete(open, line.Agent)
		row, there := exists[line.Agent]
		if !there {
			holds.Ended++
			continue
		}
		holds.Holds = append(holds.Holds, agentHolds{Agent: line.Agent, Soul: line.Soul, State: liveStateSaid(row), Lines: took})
	}
	return holds
}

// openOf is, for each agent of lines, what it took and did not say done after
// it.
func openOf(lines []storedLine) map[string][]coordinatorLine {
	open := map[string][]coordinatorLine{}
	for _, line := range lines {
		switch line.Kind {
		case kindTook:
			open[line.Agent] = append(open[line.Agent], line.coordinatorLine)
		case kindDone:
			open[line.Agent] = slices.DeleteFunc(open[line.Agent], line.ends)
		}
	}
	return open
}

// ends tells whether l, a done line, ends what its agent took in took: the
// same thread, or the same Task. One that names neither ends what named
// neither.
func (l coordinatorLine) ends(took coordinatorLine) bool {
	same := func(a, b *string) bool { return a != nil && b != nil && *a == *b }
	if l.Thread == nil && l.Task == nil {
		return took.Thread == nil && took.Task == nil
	}
	return same(l.Thread, took.Thread) || same(l.Task, took.Task)
}

// liveStateSaid is a row's live state, or nil when it is not known, or when
// the agent's start is still on its way.
func liveStateSaid(row statusRow) *string {
	if row.LiveState == "" || row.SpawnInProgress {
		return nil
	}
	return &row.LiveState
}

// stateWord is a live state in the text of a command.
func stateWord(state *string) string {
	if state == nil {
		return "state not known"
	}
	return *state
}

func (h coordinatorHolds) write(out io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(out).Encode(h)
	}
	var text strings.Builder
	for _, agent := range h.Holds {
		fmt.Fprintf(&text, "%s (%s)\n", agent.Agent, stateWord(agent.State))
		for _, line := range agent.Lines {
			fmt.Fprintf(&text, "  %s  %s\n", line.when(), line.text())
		}
	}
	if len(h.Holds) == 0 {
		text.WriteString("No coordinator holds anything.\n")
	}
	if h.Ended > 0 {
		fmt.Fprintf(&text, "%s that ended %s not shown.\n", howMany(h.Ended, "agent"), plural(h.Ended, "is", "are"))
	}
	text.WriteString(unreadableSaid(h.Unreadable))
	_, err := io.WriteString(out, text.String())
	return err
}
