package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"html"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// The verbs with which an agent talks to its person in a thread
// (docs/mail-and-chat.md, "The verbs of a thread"). Each writes the right mail
// and the right lines by itself, and refuses a wrong use before anything is
// sent.

const (
	codeTitleInvalid       = "title_invalid"
	codePointInvalid       = "point_invalid"
	codePointsInTask       = "points_in_task"
	codeTitleLineByHand    = "title_line_by_hand"
	codePointsLineByHand   = "points_line_by_hand"
	maxPointsShown         = 40
	threadConversationFlag = "The thread, with the person you answer to"
)

// questionFlags are --question and --choice, given in order: each choice is
// one of the question before it.
type questionFlags struct{ asked []awid.ThreadQuestion }

func (f *questionFlags) add(cmd *cobra.Command) {
	cmd.Flags().Var(orderedFlag(func(text string) error {
		f.asked = append(f.asked, awid.ThreadQuestion{Text: strings.TrimSpace(text)})
		return nil
	}), "question", "A question, one line of at most 500 characters; its choices follow it. Repeat both, up to five questions")
	cmd.Flags().Var(orderedFlag(func(text string) error {
		if len(f.asked) == 0 {
			return errors.New("give the --question before its choices")
		}
		last := &f.asked[len(f.asked)-1]
		last.Choices = append(last.Choices, text)
		return nil
	}), "choice", "A choice of the question before it, one line of at most 200 characters; repeat it, up to five times")
}

// orderedFlag is a flag that takes each of its values as it is given.
type orderedFlag func(string) error

func (f orderedFlag) Set(value string) error { return f(value) }
func (orderedFlag) String() string           { return "" }
func (orderedFlag) Type() string             { return "string" }

// ask puts the questions into mail, after its text: one question as the ask
// that each client knows, and more as one ask of several.
func (f *questionFlags) ask(mail *personMail) error {
	for i, question := range f.asked {
		if !question.Valid() {
			return usage("question %d: give one line of at most 500 characters, and one to five choices after it with --choice, each one line of at most 200 characters, no two the same", i+1)
		}
	}
	mail.asked, mail.noText = f.asked, mail.text == ""
	if len(f.asked) == 1 {
		if mail.text != "" {
			mail.text += "\n\n"
		}
		mail.text += f.asked[0].Text
		mail.after = "\n\n" + numberedChoices(f.asked[0].Choices)
		mail.act = &awid.ThreadAct{Act: awid.ThreadAsk, Choices: f.asked[0].Choices, V: awid.ThreadAskV2}
		return nil
	}
	if mail.text != "" {
		mail.after = "\n\n"
	}
	mail.after += numberedQuestions(f.asked)
	mail.act = &awid.ThreadAct{Act: awid.ThreadAsk, Questions: f.asked, V: awid.ThreadAskV3}
	if !mail.act.Valid() {
		return usage("one ask has at most five questions: ask the ones that come first, and the others after their answer")
	}
	return nil
}

// textFlags are --body and --body-file.
type textFlags struct{ body, file string }

func (f *textFlags) add(cmd *cobra.Command, what string) {
	cmd.Flags().StringVar(&f.body, "body", "", what+" (inline; prefer --body-file)")
	cmd.Flags().StringVar(&f.file, "body-file", "", "Read it from this file")
}

func (f *textFlags) given() bool { return f.body != "" || f.file != "" }

// read is the text, or "" when none was given.
func (f *textFlags) read() (string, error) {
	if !f.given() {
		return "", nil
	}
	return resolveMailBody(f.body, f.file)
}

// existingThread is --conversation-id's value.
func existingThread(conversationID string) (string, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return "", usage("give the thread: --conversation-id <id>. For a new thread: aweb thread open")
	}
	if !conversationUUID.MatchString(conversationID) {
		return "", notConversationID(conversationID)
	}
	return conversationID, nil
}

func newThreadAskCommand() *cobra.Command {
	var conversationID string
	var text textFlags
	var questions questionFlags
	command := &cobra.Command{
		Use:   `ask --conversation-id <id> --question "<question>" --choice "<choice>" ...`,
		Short: "Ask the person one to five questions at one time",
		Long: "Ask the person one to five questions at one time, each with one to five choices.\n\n" +
			"Give each question with --question and its choices after it with --choice. What led to\n" +
			"them goes before them, with --body-file. The person answers each one, with a choice or in\n" +
			"words, and the answers come in one mail.\n\n" +
			"A thread has one open ask at a time. When the person's words in the thread answer it, close\n" +
			"it with aweb mail answered <message-id> --by <their message>; when it is no longer needed,\n" +
			"aweb mail withdraw <message-id>.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			thread, err := existingThread(conversationID)
			if err != nil {
				return err
			}
			if len(questions.asked) == 0 {
				return usage("give a question, --question, and its choices, --choice. For news that needs no answer: aweb thread update")
			}
			mail := personMail{what: "the question", conversationID: thread, check: checkAsk}
			if mail.text, err = text.read(); err != nil {
				return err
			}
			if err := questions.ask(&mail); err != nil {
				return err
			}
			return printSent(cmd, mail)
		},
	}
	command.Flags().StringVar(&conversationID, "conversation-id", "", threadConversationFlag)
	text.add(command, "What led to the questions, in Markdown")
	questions.add(command)
	addMessageIDFlag(command, new(string))
	return command
}

func newThreadOpenCommand() *cobra.Command {
	var title, parent, task string
	var text textFlags
	var questions questionFlags
	command := &cobra.Command{
		Use:   `open --title "<title>" --parent <id|none> --task <slug|none> --body-file <file>`,
		Short: "Open a new thread with the person",
		Long: "Open a new thread with the person, with a message, with questions, or with both.\n\n" +
			"--parent names the thread that this one is under, or none. --task names the Task that is its\n" +
			"matter, or none. Say both: the thread then has its place and its Task from its first mail.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			title, err := threadTitleOf(title)
			if err != nil {
				return err
			}
			if parent == "" || task == "" {
				return usage("say where the thread belongs: --parent <conversation_id|none> and --task <slug|none>")
			}
			mail := personMail{what: "the mail", subject: title}
			if mail.parent, err = parentFlag(parent); err != nil {
				return err
			}
			if mail.task, err = taskFlag(task); err != nil {
				return err
			}
			if !text.given() && len(questions.asked) == 0 {
				return usage("a new thread needs a message, --body-file, or a question, --question with --choice")
			}
			if mail.text, err = text.read(); err != nil {
				return err
			}
			if len(questions.asked) > 0 {
				if err := questions.ask(&mail); err != nil {
					return err
				}
			}
			return printSent(cmd, mail)
		},
	}
	command.Flags().StringVar(&title, "title", "", "The thread's title, one line of at most 60 characters")
	command.Flags().StringVar(&parent, "parent", "", "The conversation ID of the thread that it is under, or none")
	command.Flags().StringVar(&task, "task", "", "The slug of its Task, or none")
	text.add(command, "The message, in Markdown")
	questions.add(command)
	addMessageIDFlag(command, new(string))
	return command
}

// pointFlags are --point and --done, given in the order of the list.
type pointFlags struct{ points []threadPoint }

func (f *pointFlags) add(cmd *cobra.Command) {
	point := func(done bool) orderedFlag {
		return func(name string) error {
			f.points = append(f.points, threadPoint{Name: strings.TrimSpace(name), Done: done})
			return nil
		}
	}
	cmd.Flags().Var(point(false), "point", "An open point of the thread's list; repeat it. Give the whole list, in its order")
	cmd.Flags().Var(point(true), "done", "A point of the list that is done; repeat it")
}

// pointsLine is the points update that says points, the whole list of a
// thread. What it says is read back as each reader reads it.
func pointsLine(points []threadPoint) (threadLine, error) {
	if len(points) > maxPointsShown {
		return threadLine{}, refuse(codePointInvalid, "a list has at most %d points, and this one has %d; nothing was sent", maxPointsShown, len(points))
	}
	var body strings.Builder
	body.WriteString("points: \n<items boxes>\n")
	for _, point := range points {
		done := ""
		if point.Done {
			done = ` done tone="ok"`
		}
		fmt.Fprintf(&body, "  <item%s>%s</item>\n", done, html.EscapeString(point.Name))
	}
	body.WriteString("</items>")
	empty := slices.ContainsFunc(points, func(point threadPoint) bool { return point.Name == "" })
	if read, _ := updateListOf(body.String()); empty || !slices.Equal(read, points) {
		return threadLine{}, refuse(codePointInvalid, "a point is one line of plain text that is not empty; nothing was sent")
	}
	return threadLine{name: "points", body: body.String()}, nil
}

func newThreadUpdateCommand() *cobra.Command {
	var conversationID string
	var text textFlags
	var list pointFlags
	command := &cobra.Command{
		Use:   "update --conversation-id <id> --body-file <file>",
		Short: "Give the person news that needs no answer",
		Long: "Give the person news that needs no answer, in a thread that exists.\n\n" +
			"It answers nothing and asks nothing: a message of the person that waits still waits. For a\n" +
			"question: aweb thread ask.\n\n" +
			"--point and --done set the thread's list of points, with the news or alone. Give the whole\n" +
			"list, in its order. In a thread with a Task they are refused: its points are the Task's steps.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			thread, err := existingThread(conversationID)
			if err != nil {
				return err
			}
			if !text.given() && len(list.points) == 0 {
				return usage("give the news, --body-file, or the thread's points, --point and --done")
			}
			mail := personMail{what: "the update", conversationID: thread, check: checkUpdate}
			if text.given() {
				mail.act = &awid.ThreadAct{Act: awid.ThreadUpdate}
			}
			if mail.text, err = text.read(); err != nil {
				return err
			}
			if len(list.points) > 0 {
				if mail.line, err = pointsLine(list.points); err != nil {
					return err
				}
				mail.check = func(ctx context.Context, thread personThread) error {
					if err := checkUpdate(ctx, thread); err != nil {
						return err
					}
					return checkPoints(ctx, thread)
				}
			}
			return printSent(cmd, mail)
		},
	}
	command.Flags().StringVar(&conversationID, "conversation-id", "", threadConversationFlag)
	text.add(command, "The news, in Markdown")
	list.add(command)
	addMessageIDFlag(command, new(string))
	return command
}

// checkUpdate refuses news in a thread where the person would not see it.
func checkUpdate(ctx context.Context, thread personThread) error {
	return cmp.Or(thread.checkPerson(), thread.checkStands(ctx, "news"))
}

// checkPoints refuses a list of points in a thread whose Task is read: its
// steps are the points that the person sees.
func checkPoints(ctx context.Context, thread personThread) error {
	matter := thread.matter()
	if !matter.hasTask() {
		return nil
	}
	folder, err := cardFolder(agentRecordOf(thread.c.Home))
	if err != nil {
		return nil
	}
	task := readCardTask(ctx, func() (*orgDefinition, error) { return organisationOf(ctx, folder) }, matter.task)
	if task.Read != taskRead {
		return nil
	}
	r := refuse(codePointsInTask, "the Task of this thread is %s, and the person sees its steps as the thread's points. Change the steps in the Task; nothing was sent", task.said())
	r.fields = map[string]any{"task": matter.task}
	return r
}

// matter is what the thread's own mail says of its points and its Task.
func (t personThread) matter() threadMatter {
	return matterOf(t.conversationID, t.rows, t.person, t.state.partyPair(), t.c.identity())
}

// What a plan asks the person, before the sign-off and for it.
var (
	planFeedback = awid.ThreadQuestion{Text: "Feedback?", Choices: []string{"Looks right", "I have changes"}}
	planSignOff  = awid.ThreadQuestion{Text: "Do you sign off this plan?", Choices: []string{"Sign off", "Change it"}}
)

func newThreadPlanCommand() *cobra.Command {
	var conversationID string
	var signOff bool
	var text textFlags
	command := &cobra.Command{
		Use:   "plan --conversation-id <id> --body-file <file> [--sign-off]",
		Short: "Show the person a plan, and ask for feedback or for the sign-off",
		Long: "Show the person a plan, and ask \"Feedback?\" under it, with \"Looks right\" and \"I have changes\".\n\n" +
			"With --sign-off it asks for the sign-off, with \"Sign off\" and \"Change it\". Ask for it when\n" +
			"nothing is open: it is refused while a question or a point of the thread is.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			thread, err := existingThread(conversationID)
			if err != nil {
				return err
			}
			mail := personMail{what: "the plan", conversationID: thread, check: checkAsk}
			if mail.text, err = text.read(); err != nil {
				return err
			}
			if mail.text == "" {
				return usage("give the plan: --body-file <file>")
			}
			question := planFeedback
			if signOff {
				question = planSignOff
				mail.check = func(ctx context.Context, thread personThread) error {
					return cmp.Or(checkAsk(ctx, thread), checkNoOpenPoint(thread.matter()))
				}
			}
			if err := (&questionFlags{asked: []awid.ThreadQuestion{question}}).ask(&mail); err != nil {
				return err
			}
			return printSent(cmd, mail)
		},
	}
	command.Flags().StringVar(&conversationID, "conversation-id", "", threadConversationFlag)
	command.Flags().BoolVar(&signOff, "sign-off", false, "Ask for the sign-off, not for feedback")
	text.add(command, "The plan, in Markdown")
	addMessageIDFlag(command, new(string))
	return command
}

// checkNoOpenPoint refuses a sign-off while the thread's own list has an open
// point. A Task's steps are the plan itself, so they do not count.
func checkNoOpenPoint(matter threadMatter) error {
	open := matter.openPoints()
	if matter.hasTask() || len(open) == 0 {
		return nil
	}
	r := refuse(codeOpenPoints, "%d %s in this thread: %s. Settle them before the sign-off, and say so with aweb thread update --point and --done. For feedback now, leave --sign-off out; nothing was sent",
		len(open), plural(len(open), "open point", "open points"), strings.Join(open, ", "))
	r.fields = map[string]any{"points": open}
	return r
}

func newThreadTitleCommand() *cobra.Command {
	var conversationID, title string
	command := &cobra.Command{
		Use:   `title --conversation-id <id> --title "<title>"`,
		Short: "Give a thread another title",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			thread, err := existingThread(conversationID)
			if err != nil {
				return err
			}
			if title, err = threadTitleOf(title); err != nil {
				return err
			}
			return printSent(cmd, personMail{what: "the title", conversationID: thread, line: threadLine{name: "title", body: "title: " + title},
				check: func(_ context.Context, thread personThread) error { return thread.checkPerson() }})
		},
	}
	command.Flags().StringVar(&conversationID, "conversation-id", "", threadConversationFlag)
	command.Flags().StringVar(&title, "title", "", "The new title, one line of at most 60 characters")
	addMessageIDFlag(command, new(string))
	return command
}

// threadTitleOf is --title's value, when a title line can carry it.
func threadTitleOf(raw string) (string, error) {
	title := strings.TrimSpace(raw)
	if title == "" {
		return "", usage("give the thread's title: --title \"<title>\"")
	}
	if line := (awid.ThreadLine{Key: awid.LineTitle, Value: &title}); !line.Valid() {
		return "", refuse(codeTitleInvalid, "a title is one line of at most %d characters; nothing was sent", titleMax)
	}
	return title, nil
}

// printSent sends mail, under the verb's --message-id when it was given, and
// prints the answer.
func printSent(cmd *cobra.Command, mail personMail) error {
	chosen, err := cmd.Flags().GetString("message-id")
	if err != nil {
		return err
	}
	if mail.messageID, err = chosenMessageID(cmd, chosen); err != nil {
		return err
	}
	answer, err := sendToPerson(cmd, mail)
	if err != nil {
		return err
	}
	return printOutput(cmd, answer, formatThreadAct)
}

// checkVerbLine refuses body, a mail that an agent writes to its person into
// conversationID, when it is a line that a verb writes (handLines) and threads
// close by themselves. withPerson says whether the mail goes to the person. It
// is asked only then.
func checkVerbLine(ctx context.Context, c messaging, body, conversationID string, withPerson func() (bool, error)) error {
	key := handLineKey(body)
	line := handLines[key]
	if line.verbCode == "" || c.person != nil || !agentThreadsClose(ctx, c.Home) {
		return nil
	}
	if person, err := withPerson(); err != nil || !person {
		return err
	}
	return refuse(line.verbCode, "this mail is a line of the thread (%s:), which a command writes: %s; nothing was sent", key, strings.ReplaceAll(line.way, "<id>", conversationID))
}

// checkVerbLineIn is checkVerbLine of a mail into a thread that exists.
func checkVerbLineIn(ctx context.Context, c messaging, body, conversationID string) error {
	return checkVerbLine(ctx, c, body, conversationID, func() (bool, error) {
		rows, _, err := readThread(ctx, c, conversationID, nil)
		return err == nil && agentThreadWithPerson(c, rows, resolveThreadPersonID(rows, c.threadPersonID(ctx))), err
	})
}
