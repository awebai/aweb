package main

import (
	"cmp"
	"context"
	"fmt"
	"os"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// personMail is a mail of an agent to the person it answers to: into the
// thread conversationID, or, with none, as a new thread titled subject.
type personMail struct {
	// act is what the mail does in its thread, or nil.
	act *awid.ThreadAct
	// what names the mail in a refusal, as "the question".
	what string
	// text is what the agent wrote, and after what the command puts under it.
	text, after             string
	subject, conversationID string
	// parent and task are the thread's lines that go beside it, or "".
	parent, task string
	// line is another line of the thread, which goes before the mail. With no
	// text, it is the mail.
	line threadLine
	// asked are the questions that --question gave, which are also in act and in
	// the words, and noText whether nothing was said before them.
	asked  []awid.ThreadQuestion
	noText bool
	// messageID is the mail's chosen message ID, or "".
	messageID string
	// check refuses the mail in a thread that exists.
	check func(ctx context.Context, thread personThread) error
}

// personThread is a thread of an agent that a mail to its person goes into.
type personThread struct {
	c              messaging
	person         string
	conversationID string
	rows           []awid.InboxMessage
	state          threadState
}

// agentsPerson is the selected agent's client, and the person whom it answers
// to, whom the client then knows, for mail.
func agentsPerson(ctx context.Context, cmd *cobra.Command, mail personMail) (messaging, whoAnswer, error) {
	c, err := newMessagingClient(ctx, cmd, keysUnused)
	if err != nil {
		return messaging{}, whoAnswer{}, err
	}
	fail := func(err error) (messaging, whoAnswer, error) {
		c.Close()
		return messaging{}, whoAnswer{}, err
	}
	if err := mail.refuseActInARun(ctx, c); err != nil {
		return fail(err)
	}
	if mail.parent != "" {
		// The parent's check of the agent comes first, so that a
		// check that could not be made now refuses as that
		// (checkParentAgent), and not as no person.
		if err := checkParentAgent(ctx, c); err != nil {
			return fail(err)
		}
	}
	// The command's one check of the agent (checkSelf).
	who, err := c.parentStatus.checkSelf(ctx, c.Home)
	if err != nil {
		return fail(fmt.Errorf("find the person you answer to: %w", err))
	}
	if who.Outcome != "nearest_human" || who.HumanID == nil {
		return fail(refuse("no_person", "the person you answer to could not be established (%s), so %s was not sent", who.Reason, mail.what))
	}
	c.setPersonID(*who.HumanID)
	return c, who, nil
}

// refuseActInARun refuses mail in the session of a permanent agent when it
// carries an act.
func (mail personMail) refuseActInARun(ctx context.Context, c messaging) error {
	switch {
	case mail.act == nil:
		return nil
	case mail.act.Act == awid.ThreadUpdate:
		// No custody signs this one (awid.ThreadActSignRequest.Envelope).
		if c.Home.State != standinghome.StateGrantSeat {
			return nil
		}
		if c.readsAsPerson() {
			return errReadingSeat
		}
		return refuse("act_not_signed_in_a_run", "A permanent agent can't send news with this command yet. Send it as an ordinary mail: aweb mail send --conversation-id %s --body \"...\"", mail.conversationID)
	}
	return refuseActInARun(ctx, c, "send a question with choices", func() string {
		return "Ask in an ordinary mail: aweb mail send " + toOwnPerson(ctx, c) + ` --subject "..." --body "..."`
	})
}

// readPersonThread is the thread conversationID of c, whose person is person.
func readPersonThread(ctx context.Context, c messaging, person, conversationID string) (personThread, error) {
	rows, state, err := readThread(ctx, c, conversationID, nil)
	return personThread{c: c, person: person, conversationID: conversationID, rows: rows, state: state}, err
}

// checkPerson refuses a thread that the person is not in.
func (t personThread) checkPerson() error {
	if personInThread(t.rows, t.person) {
		return nil
	}
	return refuse("not_your_person", "this thread is not with the person you answer to, %s. To write in it: aweb mail send --conversation-id %s; nothing was sent", t.person, t.conversationID)
}

// sendToPerson sends mail, and answers with its thread as it is then.
func sendToPerson(cmd *cobra.Command, mail personMail) (threadActAnswer, error) {
	fail := func(err error) (threadActAnswer, error) { return threadActAnswer{}, err }
	if err := checkMessageText(mail.text); err != nil {
		return fail(err)
	}
	ctx := commandContext(cmd)
	c, who, err := agentsPerson(ctx, cmd, mail)
	if err != nil {
		return fail(err)
	}
	defer c.Close()
	person, into := *who.HumanID, mail.conversationID
	if into == "" {
		into = unknownConversation
	}
	if err := handLineCheck(mail.text, into, c.identity().id(), os.Getenv(streamBridgeEnv) == "1", func() (whoAnswer, error) { return who, nil }); err != nil {
		return fail(err)
	}
	var messages []awid.InboxMessage
	if mail.conversationID == "" {
		// It goes to the person: a new thread for it has its parent when the
		// agent's record says so.
		if err := checkNewThreadParent(ctx, c, mail.parent, func() (bool, error) { return true, nil }); err != nil {
			return fail(err)
		}
	} else {
		thread, err := readPersonThread(ctx, c, person, mail.conversationID)
		if err != nil {
			return fail(err)
		}
		messages = thread.rows
		// A retry finds its own mail in the thread, and a question of it open
		// or closed since: the send under its ID tells what is true, and sends
		// nothing again.
		if !inThread(messages, mail.messageID) {
			if err := mail.check(ctx, thread); err != nil {
				return fail(err)
			}
		}
	}
	body := cmp.Or(mail.text+mail.after, mail.line.body)
	req, err := threadMail(mail.conversationID, messages, mail.act, body)
	if err != nil {
		return fail(err)
	}
	chooseMessageID(req, mail.messageID)
	req.ToStableID = person
	if mail.conversationID == "" {
		if req.ToDID, err = personKey(ctx, c, person, mail.what); err != nil {
			return fail(err)
		}
		req.Subject = mail.subject
		if err := startNewThread(req); err != nil {
			return fail(err)
		}
	}
	if mail.parent != "" {
		if err := checkThreadParent(ctx, c, req.ConversationID, mail.parent); err != nil {
			return fail(err)
		}
	}
	return sendThreadActWithLines(ctx, c, req, func(send mailRequestSender) (*awid.SendMessageResponse, []string, error) {
		again := sendAgain{mailbox: mailSelectionOf(cmd).flags(), asked: mail.asked, noText: mail.noText}
		if mail.line.name != "" && body != mail.line.body {
			return sendMailAfterLine(c, send, req, mail.line, again)
		}
		resp, lines, err := sendMailWithLines(c, send, req, mail.parent, mail.task, false, again)
		if err == nil && mail.line.name != "" {
			lines = []string{mail.line.name} // It is the mail.
		}
		return resp, lines, err
	})
}

// handLines are the lines of a thread that an agent may start a mail with by
// its own hand: the right way to each, and, for a line that a verb writes, the
// code of its refusal where threads close by themselves (checkVerbLine). The
// lines that a command writes in every thread have their own refusal
// (handLineRefusal).
var handLines = map[string]struct{ way, verbCode string }{
	awid.LineTitle:    {`aweb thread title --conversation-id <id> --title "<title>"`, codeTitleLineByHand},
	awid.LinePoints:   {`aweb thread update --conversation-id <id> --point "<open point>" --done "<done point>"`, codePointsLineByHand},
	awid.LineState:    {way: "aweb mail state"},
	awid.LineMoved:    {way: "aweb mail send --conversation-id <id>, as a mail of its own"},
	awid.LineDropped:  {way: "aweb mail send --conversation-id <id>, as a mail of its own"},
	awid.LineView:     {way: "aweb mail send --conversation-id <id>, as a mail of its own"},
	awid.LineThinking: {way: "aweb mail reply <message_id>, as a mail of its own"},
}

// handLineKey is the key of the line that text is once it is sent, or "": as a
// reader takes it from the words (threadLineKey), or as the client signs it
// (awid.ThreadLineOfBody), which also knows `points:` alone.
func handLineKey(text string) string {
	if line, ok := awid.ThreadLineOfBody(text); ok {
		return line.Key
	}
	return threadLineKey(text)
}

// checkMessageText refuses text, what an agent says to its person in a message
// or a question, when it starts as a line of the thread: an app would then show
// no message.
func checkMessageText(text string) error {
	key := handLineKey(text)
	line, ok := handLines[key]
	if !ok || handLineRefusal(text, "", false) != nil {
		return nil
	}
	return refuse("line_by_hand", "the text starts with `%s:`, so it would be a line of the thread, and the person would see no message. That line is sent by %s; nothing was sent", key, line.way)
}
