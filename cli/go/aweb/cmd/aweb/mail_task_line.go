package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// A thread's Task line (`task: <slug|none>`; the app's document
// docs/mail-forms-v1.md of github.com/awebai/aweb-ui, branch reyero, "Three
// quiet lines, v1") is written by `mail send --task` and `mail ask --task`,
// never by hand (mail_hand_lines.go). The lines that a send writes beside its
// mail go in one order: the parent line, then the task line.
//
//   - A new thread with --parent (not none): the parent line opens it, then
//     the task line, then the mail.
//   - A new thread without it: the mail opens it, then the parent line
//     (--parent none), then the task line.
//   - A thread that exists, with --task: the parent line, the task line, then
//     the mail. Without --task the mail goes first and its parent line after
//     it, as before (sendMailAndParent).
//   - With no body (`mail send --conversation-id <id>` and --parent or
//     --task alone), the last line is the mail itself.
//
// Under a chosen message ID each line gets the ID derived from the mail's
// (parentLineMessageID, taskLineMessageID), so that a retry of the command
// writes no line twice and opens no second thread.

const codeTaskInvalid = "task_invalid"

// taskFlag is --task's value: a Task's slug or none.
func taskFlag(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "none" || taskSlug.MatchString(value) {
		return value, nil
	}
	return "", refuse(codeTaskInvalid, "--task must be a Task's slug (lowercase letters, digits and dashes, at most 64, not a dash first) or none, not %q; nothing was sent", raw)
}

// threadLine is one line that a send writes beside its mail.
type threadLine struct {
	name, body, messageID string
}

// threadLinesOf are the lines of a send with parent and task, in their order,
// under the IDs derived from messageID when it is chosen.
func threadLinesOf(parent, task, messageID string, chosen bool) []threadLine {
	var lines []threadLine
	if parent != "" {
		lines = append(lines, threadLine{name: "parent", body: parentLinePrefix + parent})
	}
	if task != "" {
		lines = append(lines, threadLine{name: "task", body: taskLinePrefix + task})
	}
	if chosen {
		for i := range lines {
			lines[i].messageID = lineMessageID(messageID, lines[i].name)
		}
	}
	return lines
}

// lineNames are the names of lines, as `--json` gives them (lines_sent).
func lineNames(lines []threadLine) []string {
	if len(lines) == 0 {
		return nil
	}
	names := make([]string, len(lines))
	for i, line := range lines {
		names[i] = line.name
	}
	return names
}

// sendMailWithLines sends req with its parent and task lines (either may be
// ""), and says which lines went. bodyless: the command has no body, and the
// last line is req itself (its Body is set here). Without task, it is
// sendMailWithParent, unchanged. A chosen ID's conflict or unknown outcome
// is the command's result, named by the mail's own ID. A command that sends
// more than one mail chooses the ID itself when its caller did not, so that
// what it says of a lost answer is never of a line's ID. again is for
// a command that sends the rest (halfSentError).
func sendMailWithLines(c messaging, send mailRequestSender, req *awid.SendMessageRequest, parent, task string, bodyless bool, again sendAgain) (_ *awid.SendMessageResponse, _ []string, err error) {
	defer func() {
		var half *halfSentError
		if errors.As(err, &half) {
			half.again = again
		}
	}()
	mails := 0
	for _, given := range []bool{parent != "", task != "", !bodyless} {
		if given {
			mails++
		}
	}
	all := func() (*awid.SendMessageResponse, []string, error) {
		return sendMailAndItsLines(send, req, parent, task, bodyless)
	}
	if mails > 1 {
		return sendUnderOneID(c, req, all)
	}
	return all()
}

// sendMailAfterLine is sendMailWithLines for a line of a thread's own command,
// which goes before req into a thread that exists.
func sendMailAfterLine(c messaging, send mailRequestSender, req *awid.SendMessageRequest, line threadLine, again sendAgain) (*awid.SendMessageResponse, []string, error) {
	resp, names, err := sendUnderOneID(c, req, func() (*awid.SendMessageResponse, []string, error) {
		if req.SettleByMessageID {
			line.messageID = lineMessageID(req.MessageID, line.name)
		}
		resp, err := sendMailAndLines(send, req, []threadLine{line})
		return resp, []string{line.name}, err
	})
	if err != nil {
		var half *halfSentError
		if errors.As(err, &half) {
			half.again = again
		}
		return nil, nil, chosenSendError(err)
	}
	return resp, names, nil
}

// sendUnderOneID is all, which sends more than one mail for req, under an ID
// chosen here when the caller of the command chose none.
func sendUnderOneID(c messaging, req *awid.SendMessageRequest, all func() (*awid.SendMessageResponse, []string, error)) (*awid.SendMessageResponse, []string, error) {
	if req.MessageID != "" || !req.EncryptE2EE && !c.SignsMail() {
		return all()
	}
	id, err := awid.GenerateUUID4()
	if err != nil {
		return nil, nil, err
	}
	chooseMessageID(req, id)
	resp, names, err := all()
	if resp != nil && resp.Result == resultSent {
		resp.Result = "" // It is said of an ID that the caller chose.
	}
	return resp, names, err
}

func sendMailAndItsLines(send mailRequestSender, req *awid.SendMessageRequest, parent, task string, bodyless bool) (*awid.SendMessageResponse, []string, error) {
	if task == "" {
		resp, err := sendMailWithParent(send, req, parent, bodyless && parent != "")
		if err != nil {
			return nil, nil, err
		}
		if parent == "" {
			return resp, nil, nil
		}
		return resp, []string{"parent"}, nil
	}
	lines := threadLinesOf(parent, task, req.MessageID, req.SettleByMessageID)
	names := lineNames(lines)
	var last threadLine
	if bodyless {
		last = lines[len(lines)-1]
		req.Body = last.body
		lines = lines[:len(lines)-1]
	}
	resp, err := sendMailAndLines(send, req, lines)
	if err != nil {
		// The mail of a command with no body is its last line.
		var half *halfSentError
		if errors.As(err, &half) && bodyless && half.mail {
			last.messageID = "" // It is the command's own mail, under its ID.
			if req.SettleByMessageID {
				last.messageID = req.MessageID
			}
			half.missing, half.mail = append(slices.Clone(half.missing), last), false
		}
		if req.SettleByMessageID {
			return nil, nil, chosenSendError(err)
		}
		return nil, nil, err
	}
	return resp, names, nil
}

func sendMailAndLines(send mailRequestSender, req *awid.SendMessageRequest, lines []threadLine) (*awid.SendMessageResponse, error) {
	// lineReq is line as a mail into conversationID: in a thread that exists,
	// addressed as req is (as a parent line is, sendMailAndParent); after a
	// new thread's opening, as a mail that continues the stored thread, whose
	// recipients stay with the opening.
	lineReq := func(line threadLine, conversationID string) *awid.SendMessageRequest {
		r := *req
		r.Body, r.Priority, r.ThreadAct, r.MessageID = line.body, awid.PriorityNormal, nil, line.messageID
		if r.NewConversation {
			r.NewConversation, r.ConversationID = false, conversationID
			r.Subject = replySubject("", req.Subject)
			r.ToAlias, r.ToAddress, r.ToAgentID, r.ToDID, r.ToStableID = "", "", "", "", ""
			r.ConfirmedRecipient = nil
		}
		return &r
	}
	// rest sends the lines and then, when mail, req into conversationID, a
	// thread that exists; opened says what opened it, for a new one.
	rest := func(conversationID, opened string, lines []threadLine, mail bool) (*awid.SendMessageResponse, error) {
		went := ""
		if opened != "" {
			went = fmt.Sprintf("thread %s exists (%s opened it)", conversationID, opened)
		}
		for i, line := range lines {
			if _, err := send(lineReq(line, conversationID)); err != nil {
				return nil, linesNotSent(err, req, conversationID, went, lines[i:], mail)
			}
			if went == "" {
				went = fmt.Sprintf("the %s line is in thread %s", line.name, conversationID)
			} else {
				went += fmt.Sprintf(", with its %s line", line.name)
			}
		}
		if !mail {
			return nil, nil
		}
		if req.NewConversation {
			req.NewConversation, req.ConversationID = false, conversationID
			req.Subject = replySubject("", req.Subject)
			req.ToAlias, req.ToAddress, req.ToAgentID, req.ToDID, req.ToStableID = "", "", "", "", ""
			req.ConfirmedRecipient = nil
		}
		resp, err := send(req)
		if err != nil {
			return nil, linesNotSent(err, req, conversationID, went, nil, true)
		}
		if resp.ConversationID == "" {
			resp.ConversationID = conversationID
		}
		if resp.ConversationID != conversationID {
			return nil, fmt.Errorf("the mail was answered in another conversation than %s; verify delivery in %s before sending again", conversationID, conversationID)
		}
		return resp, nil
	}
	if !req.NewConversation {
		return rest(req.ConversationID, "", lines, true)
	}
	if len(lines) > 0 && lines[0].name == "parent" && lines[0].body != parentLinePrefix+"none" {
		// The parent line opens the thread, under the mail's recipients and
		// title, so that the thread is a child from its first mail.
		opening := *req
		opening.Body, opening.Priority, opening.ThreadAct, opening.MessageID = lines[0].body, awid.PriorityNormal, nil, lines[0].messageID
		answer, err := send(&opening)
		if err != nil {
			if req.SettleByMessageID && isChosenSendOutcome(err) {
				return nil, chosenSendResultError(err, req.MessageID, "", "the parent line that opens the thread")
			}
			return nil, err
		}
		if err := newThreadAnswered(&opening, answer); err != nil {
			return nil, err
		}
		return rest(answer.ConversationID, "its parent line", lines[1:], true)
	}
	resp, err := send(req)
	if err != nil {
		return nil, err
	}
	if err := newThreadAnswered(req, resp); err != nil {
		return nil, err
	}
	if _, err := rest(resp.ConversationID, "the mail", lines, false); err != nil {
		return nil, err
	}
	return resp, nil
}

// linesNotSent is the error of a send that failed after some of its mails
// went: which went and into which thread, what did not (missing, then the mail
// when mail), and the command that sends only that (halfSentError). went says
// what is in the thread by this command, "" for nothing, where err stands as
// it is when it says that nothing was sent. A chosen ID's conflict or unknown
// outcome stays the command's result, named by the mail's own ID.
func linesNotSent(err error, req *awid.SendMessageRequest, conversationID, went string, missing []threadLine, mail bool) error {
	half := &halfSentError{err: err, req: *req, conversationID: conversationID, went: went, missing: missing, mail: mail}
	if req.SettleByMessageID && isChosenSendOutcome(err) {
		return chosenSendResultError(err, req.MessageID, conversationID, fmt.Sprintf("thread %s: %s", conversationID, half.what()))
	}
	if went == "" && awid.RecipientRegistryUnavailable(err) {
		return err
	}
	return half
}

// halfSentError is a command that sends more than one mail and was stopped
// between them. It gives err's cause as text only: err's class is that of a
// send of its own.
type halfSentError struct {
	err            error
	req            awid.SendMessageRequest
	conversationID string
	went           string
	missing        []threadLine
	mail           bool
	again          sendAgain
}

// sendAgain is what a command that sends the rest of another repeats of it:
// the mailbox that it was given, as its flags, and --plaintext.
type sendAgain struct {
	mailbox   string
	plaintext bool
	// asked are the questions that --question gave (questionFlags), and noText
	// whether nothing was said before them.
	asked  []awid.ThreadQuestion
	noText bool
}

func (e *halfSentError) what() string {
	names := make([]string, 0, len(e.missing)+1)
	for _, line := range e.missing {
		names = append(names, "the "+line.name+" line")
	}
	if e.mail {
		names = append(names, "the mail")
	}
	return strings.Join(names, ", ")
}

func (e *halfSentError) Error() string {
	unknown := "not sent, or not known to be sent: " + e.what() + ". See what the thread holds:\n\n  aweb mail show" + e.again.mailbox + " --conversation-id " + e.conversationID + "\n\nThen send"
	went := e.went
	switch {
	case went == "":
		went = "thread " + e.conversationID
	case awid.RecipientRegistryUnavailable(e.err):
		unknown = "not sent: " + e.what() + ". Send"
	}
	return went + "; " + unknown + " only what is missing, into that thread:\n\n  " + e.rest() + "\n\nDetail: " + halfSentCause(e.err)
}

// rest is the command that sends what is missing as the first command would
// have: from its mailbox, encrypted when it was, the mail with its priority,
// and each under the ID that it had, so that the first command run again
// writes nothing twice. Lines alone whose IDs one command cannot give have a
// command each.
func (e *halfSentError) rest() string {
	if commands := e.threadCommands(); commands != nil {
		return strings.Join(commands, "\n  ")
	}
	if e.mail || len(e.missing) == 1 {
		return e.command(e.missing)
	}
	last := e.missing[len(e.missing)-1].messageID
	for _, line := range e.missing[:len(e.missing)-1] {
		if last != "" && line.messageID != lineMessageID(last, line.name) {
			commands := make([]string, len(e.missing))
			for i := range e.missing {
				commands[i] = e.command(e.missing[i : i+1])
			}
			return strings.Join(commands, "\n  ")
		}
	}
	return e.command(e.missing)
}

// command sends lines, and the mail or question itself when it is missing. The
// ID of a command is its mail's, or with no mail its last line's, and gives
// the other lines theirs (threadLinesOf).
func (e *halfSentError) command(lines []threadLine) string {
	command, id := "aweb mail send", ""
	var choices []string
	switch act := e.req.ThreadAct; {
	case !e.mail:
		id = lines[len(lines)-1].messageID
	case act != nil && act.Act == awid.ThreadAsk:
		command, choices = "aweb mail ask", act.Choices
	}
	command += e.again.mailbox + " --conversation-id " + e.conversationID
	switch {
	case e.req.EncryptE2EE:
		command += " --e2ee"
	case e.again.plaintext:
		command += " --plaintext"
	}
	for _, line := range lines {
		_, value, _ := strings.Cut(line.body, ": ")
		command += " --" + line.name + " " + shellQuoteIfNeeded(termtext.Line(value))
	}
	if e.mail && e.req.SettleByMessageID {
		id = e.req.MessageID
	}
	if id != "" {
		command += " --message-id " + id
	}
	if !e.mail {
		return command
	}
	for _, choice := range choices {
		command += " --choice " + shellQuoteIfNeeded(termtext.Line(choice))
	}
	if priority := e.req.Priority; priority != "" && priority != awid.PriorityNormal {
		command += " --priority " + shellQuoteIfNeeded(termtext.Line(string(priority)))
	}
	return command + " --body-file FILE"
}

// threadCommands are rest for a mail that only `aweb thread` sends (news, and
// questions given with --question), each as a command, or nil.
func (e *halfSentError) threadCommands() []string {
	if !e.mail || e.req.ThreadAct == nil {
		return nil
	}
	var commands []string
	command := "aweb thread "
	flag := func(name, value string) { command += " --" + name + " " + shellQuoteIfNeeded(termtext.Line(value)) }
	switch {
	case e.req.ThreadAct.Act == awid.ThreadUpdate:
		command += "update" + e.again.mailbox + " --conversation-id " + e.conversationID
		for _, line := range e.missing {
			points, _ := updateListOf(line.body)
			for _, point := range points {
				if point.Done {
					flag("done", point.Name)
				} else {
					flag("point", point.Name)
				}
			}
		}
	case len(e.again.asked) > 0:
		// The command that asks takes neither --parent nor --task.
		if len(e.missing) > 0 {
			lines := *e
			lines.mail = false
			commands = []string{lines.rest()}
		}
		command += "ask" + e.again.mailbox + " --conversation-id " + e.conversationID
		for _, question := range e.again.asked {
			flag("question", question.Text)
			for _, choice := range question.Choices {
				flag("choice", choice)
			}
		}
	default:
		return nil
	}
	if e.req.SettleByMessageID {
		command += " --message-id " + e.req.MessageID
	}
	if !e.again.noText {
		command += " --body-file FILE"
	}
	return append(commands, command)
}

// halfSentCause is what stopped the rest of a command whose first mail went.
// What err tells a person to do is of a send of its own, "Nothing was sent;
// send it again later" among it: here it would make a second thread, so only
// the cause is said, and nothing of an err that says such a thing.
func halfSentCause(err error) string {
	status := ""
	if code, ok := awid.HTTPStatusCode(err); ok {
		status = fmt.Sprintf(" (HTTP %d)", code)
	}
	if awid.RecipientRegistryUnavailable(err) {
		return "a check that the rest needs was not answered" + status
	}
	text := err.Error()
	var resolution *awid.RecipientResolutionError
	if lower := strings.ToLower(text); errors.As(err, &resolution) || strings.Contains(lower, "nothing was sent") || strings.Contains(lower, "send it again") {
		return "the rest was refused: " + awid.DescribeError(err).Code + status
	}
	return text
}
