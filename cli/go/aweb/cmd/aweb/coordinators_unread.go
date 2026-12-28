package main

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// `aweb coordinators unread` is what the stream bridge runs, so that a new line
// reaches a coordinator by itself (docs/coordinators.md, "How a line reaches an
// agent"). The bridge puts the answer's text at the top of the agent's next
// turn, and hands the answer's mark back once that turn had a result. For a
// question it starts a turn. It reads no file of the channel: it only looks
// whether the answer's watch changed.
//
// Only an agent that coordinates gets lines so: one whose soul the team's
// warm-coordinator names, or one that holds something (`holds`). Another agent
// that may post, such as one that only passes the person's messages on, reads
// them with `read`.

const (
	// unreadMax is how many lines the top of one turn has.
	unreadMax = 20
	// questionWakes is how long after its post a question stands first and
	// starts a turn. An older one is a line like the others, so that an agent
	// that starts, or runs again after days, has no turn for an old matter.
	questionWakes = 24 * time.Hour
	// questionsMax is how many questions an agent posts in questionsWithin,
	// since each can start a turn of every other coordinator.
	questionsMax        = 3
	questionsWithin     = time.Hour
	codeQuestionLimit   = "question_limit"
	unreadUse           = "unread [--given <mark>]"
	coordinatorsReadAll = "aweb coordinators read --all --limit %d"
)

func newCoordinatorsUnreadCommand() *cobra.Command {
	var given string
	command := &cobra.Command{
		Use:   unreadUse,
		Short: "For the stream bridge: the lines that the agent did not read yet; it marks them only with --given",
		// An agent runs read, which marks what it shows.
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := selectedCoordinator(cmd)
			if err != nil {
				return err
			}
			if !c.mayPost() {
				return refuse(codeNotACoordinator, "%s gets no lines by itself: its soul holds no top-level threads", c.record.Instance)
			}
			ch, err := c.channel(cmd.Context())
			if err != nil {
				return err
			}
			if err := c.markGiven(given); err != nil {
				return err
			}
			unread, err := c.unread(ch)
			if err != nil {
				return err
			}
			if jsonOutput(cmd) {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(unread)
			}
			_, err = io.WriteString(cmd.OutOrStdout(), unread.said())
			return err
		},
	}
	command.Flags().StringVar(&given, "given", "", "First mark as read what an earlier answer had: its mark")
	return command
}

// coordinatorUnread is what the bridge puts at the top of a turn.
type coordinatorUnread struct {
	// Lines is the newest unread ones, at most unreadMax: the questions that
	// wake first, then the others, each from old to new. Text is the same, as
	// `read` prints them.
	Lines []coordinatorLine `json:"lines"`
	Text  string            `json:"text"`
	// Older is how many more unread lines there are, and Rest the command that
	// shows them, "" for none. Mark counts them as read too.
	Older int    `json:"older"`
	Rest  string `json:"rest"`
	// Questions is how many unread questions wake the agent.
	Questions int `json:"questions"`
	// Unreadable is how many lines this client cannot read, of a later client's
	// kind for example. Mark counts them as read too.
	Unreadable int    `json:"unreadable"`
	Mark       string `json:"mark"`
	Watch      string `json:"watch"`
}

// unread is the lines of the other agents in the channel ch, the agent's own,
// after its cursor, which stays where it is. An agent that does not coordinate
// now has none, and a later answer has them when it does.
func (c *coordinator) unread(ch channel) (coordinatorUnread, error) {
	unread := coordinatorUnread{Lines: []coordinatorLine{}, Watch: c.store.Watch()}
	if coordinates, err := c.coordinates(ch); err != nil || !coordinates {
		return unread, err
	}
	cursor, _, err := readCoordinatorCursor(coordinatorCursorFile(c.home, ""))
	if err != nil {
		return coordinatorUnread{}, err
	}
	page, _, err := c.store.After(cursor)
	if err != nil {
		return coordinatorUnread{}, fmt.Errorf("read the coordinators' channel: %w", err)
	}
	unread.Unreadable, unread.Mark = page.Unreadable, page.End
	since := coordinatorsNow().Add(-questionWakes)
	var questions, others []coordinatorLine
	all := 0
	for _, line := range page.Lines {
		if !ch.has(line.coordinatorLine) {
			continue
		}
		all++
		switch {
		case line.Agent == c.record.Instance:
		case line.askedAfter(since):
			questions = append(questions, line.coordinatorLine)
		default:
			others = append(others, line.coordinatorLine)
		}
	}
	unread.Questions = len(questions)
	first := newest(questions, unreadMax)
	unread.Lines = append(append(unread.Lines, first...), newest(others, unreadMax-len(first))...)
	if unread.Older = len(questions) + len(others) - len(unread.Lines); unread.Older > 0 {
		unread.Rest = fmt.Sprintf(coordinatorsReadAll, all)
	}
	var text strings.Builder
	for _, line := range unread.Lines {
		text.WriteString(line.row())
	}
	unread.Text = text.String()
	return unread, nil
}

// coordinates tells whether the agent coordinates now: the team's file names
// its own soul for the warm coordinators, or it holds something in the channel.
func (c *coordinator) coordinates(ch channel) (bool, error) {
	if slices.ContainsFunc(ch.souls, func(soul string) bool { return isNameOf(c.record.Agent, soul) }) {
		return true, nil
	}
	page, _, err := c.store.After("")
	if err != nil {
		return false, fmt.Errorf("read the coordinators' channel: %w", err)
	}
	return len(openOf(page.Lines)[c.record.Instance]) > 0, nil
}

func newest(lines []coordinatorLine, most int) []coordinatorLine {
	return lines[max(0, len(lines)-most):]
}

// askedAfter tells whether l is a question that was posted after since.
func (l coordinatorLine) askedAfter(since time.Time) bool {
	at, err := time.Parse(time.RFC3339, l.At)
	return l.Kind == kindQuestion && err == nil && at.After(since)
}

func (u coordinatorUnread) said() string {
	said := u.Text
	if len(u.Lines) == 0 {
		said = "No new lines.\n"
	}
	if u.Older > 0 {
		said += fmt.Sprintf("%s not shown: %s shows them.\n", howMany(u.Older, "older line"), u.Rest)
	}
	return said + unreadableSaid(u.Unreadable)
}

// markGiven moves the agent's cursor in its own channel to mark, the mark of an
// earlier answer. The agent can have read more since: the cursor never goes
// back. A mark that the store does not know (the channel began again) changes
// nothing.
func (c *coordinator) markGiven(mark string) error {
	if mark == "" {
		return nil
	}
	path := coordinatorCursorFile(c.home, "")
	cursor, _, err := readCoordinatorCursor(path)
	if err != nil {
		return err
	}
	_, known, err := c.store.After(mark)
	if err != nil {
		return fmt.Errorf("read the coordinators' channel: %w", err)
	}
	// A cursor that does not fit the file any more is before every mark.
	if _, fits, err := c.store.After(cursor); err != nil {
		return fmt.Errorf("read the coordinators' channel: %w", err)
	} else if !fits {
		cursor = ""
	}
	if !known || !c.store.Later(mark, cursor) {
		return nil
	}
	return writeCoordinatorCursor(path, mark)
}

// mayAsk refuses the next question of an agent that asked questionsMax in the
// last questionsWithin. It is a guard, not a wall, as mayPost is.
func (c *coordinator) mayAsk() error {
	page, _, err := c.store.After("")
	if err != nil {
		return fmt.Errorf("read the coordinators' channel: %w; nothing was posted", err)
	}
	now := coordinatorsNow()
	var asked []coordinatorLine
	for _, line := range page.Lines {
		if line.Agent == c.record.Instance && line.askedAfter(now.Add(-questionsWithin)) {
			asked = append(asked, line.coordinatorLine)
		}
	}
	if len(asked) < questionsMax {
		return nil
	}
	first, err := time.Parse(time.RFC3339, asked[len(asked)-questionsMax].At)
	if err != nil {
		return err
	}
	return refuse(codeQuestionLimit, "%s asked %d questions in the last %d minutes, and each one starts a turn of every other coordinator: the next one can go at %s. Write a mail to the agent that knows it, or post an update; nothing was posted",
		c.record.Instance, len(asked), int(questionsWithin/time.Minute), first.Add(questionsWithin).UTC().Format("15:04:05Z"))
}
