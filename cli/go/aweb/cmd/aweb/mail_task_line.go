package main

import (
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
)

// A thread's Task line (`task: <slug|none>`, reyero.app-threads, "Three quiet
// lines, v1") is written by `mail send --task` and `mail ask --task`, never by
// hand (mail_hand_lines.go). The lines that a send writes beside its mail go
// in one order: the parent line, then the task line.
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

// taskLinePrefix starts a thread's task line.
const taskLinePrefix = "task: "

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
// what it says of a lost answer is never of a line's ID.
func sendMailWithLines(c messaging, send mailRequestSender, req *awid.SendMessageRequest, parent, task string, bodyless bool) (*awid.SendMessageResponse, []string, error) {
	mails := 0
	for _, given := range []bool{parent != "", task != "", !bodyless} {
		if given {
			mails++
		}
	}
	if mails > 1 && req.MessageID == "" && (req.EncryptE2EE || c.SignsMail()) {
		id, err := awid.GenerateUUID4()
		if err != nil {
			return nil, nil, err
		}
		chooseMessageID(req, id)
		resp, names, err := sendMailAndItsLines(send, req, parent, task, bodyless)
		if resp != nil && resp.Result == resultSent {
			resp.Result = "" // It is said of an ID that the caller chose.
		}
		return resp, names, err
	}
	return sendMailAndItsLines(send, req, parent, task, bodyless)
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
	if bodyless {
		last := lines[len(lines)-1]
		req.Body = last.body
		lines = lines[:len(lines)-1]
	}
	resp, err := sendMailAndLines(send, req, lines)
	if err != nil {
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
		for i, line := range lines {
			if _, err := send(lineReq(line, conversationID)); err != nil {
				return nil, linesNotSent(err, req, conversationID, opened, lineNames(lines[i:]), mail)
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
			return nil, linesNotSent(err, req, conversationID, opened, nil, true)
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
// went: it names the thread, and what did not go (lines, then the mail when
// mail), so that nobody opens the thread again. opened says what opened a new
// thread, "" for a thread that existed. A chosen ID's conflict or unknown
// outcome stays the command's result, named by the mail's own ID.
func linesNotSent(err error, req *awid.SendMessageRequest, conversationID, opened string, lines []string, mail bool) error {
	missing := make([]string, 0, len(lines)+1)
	for _, name := range lines {
		missing = append(missing, "the "+name+" line")
	}
	if mail {
		missing = append(missing, "the mail")
	}
	what := strings.Join(missing, ", ")
	if req.SettleByMessageID && isChosenSendOutcome(err) {
		return chosenSendResultError(err, req.MessageID, conversationID, fmt.Sprintf("thread %s: %s", conversationID, what))
	}
	if opened != "" {
		return fmt.Errorf("thread %s exists (%s opened it); not sent, or not known to be sent: %s. Read it with aweb mail show --conversation-id %s, and send what is missing with --conversation-id %s; never open the thread again: %v", conversationID, opened, what, conversationID, conversationID, err)
	}
	return fmt.Errorf("thread %s: not sent, or not known to be sent: %s. Read it with aweb mail show --conversation-id %s before you send again: %v", conversationID, what, conversationID, err)
}
