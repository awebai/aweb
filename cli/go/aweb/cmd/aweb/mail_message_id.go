package main

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// --message-id: the caller chooses a mail's message ID, and a retry under
// that ID never makes a second message (docs/mail-and-chat.md, "One message
// for one message ID"). The command keeps nothing between two runs: each run
// signs or encrypts the mail again, and a run that the service refuses as a
// taken ID reads the message by its ID and says which of five things is
// true (awid.SettleByMessageID).

// The five results, in the field "result".
const (
	resultSent                       = awid.SendResultSent
	resultSentBefore                 = awid.SendResultSentBefore
	resultSentBeforeBodyNotCompared  = awid.SendResultSentBeforeBodyNotCompared
	resultConflict                   = "conflict"
	resultUnknown                    = "unknown"
	messageIDConflictCode            = "message_id_conflict"
	unknownOutcomeCode               = "unknown_outcome"
	exitUnknownOutcome               = 75 // sysexits' EX_TEMPFAIL, as parent_check_unavailable
	messageIDFlagUsage               = "Choose this mail's message ID (a lowercase UUID): run again under the same ID, it never makes a second message, and --json's result says what is true"
	parentLineMessageIDNamespaceName = "parent"
	taskLineMessageIDNamespaceName   = "task"
)

// addMessageIDFlag adds --message-id to a command that sends one mail.
func addMessageIDFlag(cmd *cobra.Command, value *string) {
	cmd.Flags().StringVar(value, "message-id", "", messageIDFlagUsage)
}

// chosenMessageID is the --message-id of cmd, "" when it was not given. An
// ID in another form than aweb prints is refused before any request.
func chosenMessageID(cmd *cobra.Command, raw string) (string, error) {
	if !cmd.Flags().Changed("message-id") {
		return "", nil
	}
	return messageIDValue(raw)
}

func messageIDValue(raw string) (string, error) {
	if !conversationUUID.MatchString(raw) {
		return "", usage("--message-id must be a lowercase UUID, as aweb prints one (8-4-4-4-12 hexadecimal digits); nothing was sent")
	}
	return raw, nil
}

// chooseMessageID gives req the chosen ID, to be settled by it. An empty ID
// leaves req as it is.
func chooseMessageID(req *awid.SendMessageRequest, messageID string) {
	if messageID == "" {
		return
	}
	req.MessageID, req.SettleByMessageID = messageID, true
}

// parentLineMessageID is the message ID of the parent line that a send with
// --parent writes beside the mail messageID: the name-based UUID (RFC 9562,
// version 5, SHA-1) of the name "parent" in the namespace messageID. It is
// fixed, so a retry of the command writes no second parent line either.
// Python: str(uuid.uuid5(uuid.UUID(message_id), "parent")).
func parentLineMessageID(messageID string) string {
	return lineMessageID(messageID, parentLineMessageIDNamespaceName)
}

// taskLineMessageID is the message ID of the task line that a send with
// --task writes beside the mail messageID, by parentLineMessageID's rule with
// the name "task". Python: str(uuid.uuid5(uuid.UUID(message_id), "task")).
func taskLineMessageID(messageID string) string {
	return lineMessageID(messageID, taskLineMessageIDNamespaceName)
}

// lineMessageID is the name-based UUID (RFC 9562, version 5, SHA-1) of name
// in the namespace messageID, or "" when messageID is no UUID.
func lineMessageID(messageID, name string) string {
	raw, err := hex.DecodeString(strings.ReplaceAll(messageID, "-", ""))
	if err != nil || len(raw) != 16 {
		return ""
	}
	sum := sha1.Sum(append(raw, name...))
	id := sum[:16]
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}

// sentBefore reports whether resp is a mail that an earlier send made.
func sentBefore(resp *awid.SendMessageResponse) bool {
	return resp != nil && (resp.Result == resultSentBefore || resp.Result == resultSentBeforeBodyNotCompared)
}

// sentBeforeLine is the one plain line of a send that an earlier send made,
// or "" for any other.
func sentBeforeLine(resp *awid.SendMessageResponse) string {
	switch {
	case resp == nil:
		return ""
	case resp.Result == resultSentBefore:
		return fmt.Sprintf("Sent before: message %s is in conversation %s already; nothing was sent again.\n", termtext.Line(resp.MessageID), termtext.Line(resp.ConversationID))
	case resp.Result == resultSentBeforeBodyNotCompared:
		return fmt.Sprintf("Sent before: encrypted message %s is in conversation %s already, from you (its body was not compared); nothing was sent again.\n", termtext.Line(resp.MessageID), termtext.Line(resp.ConversationID))
	}
	return ""
}

// warnBodyNotCompared says on stderr, in one line, that the body of a mail
// sent before was not compared with this one, and why: the result alone, on
// stdout, exits 0.
func warnBodyNotCompared(cmd *cobra.Command, resp *awid.SendMessageResponse) {
	if resp != nil && resp.Result == resultSentBeforeBodyNotCompared {
		fmt.Fprintf(cmd.ErrOrStderr(), "The body of encrypted message %s was not compared with this one: this home cannot open its own copy of it (%s).\n",
			termtext.Line(resp.MessageID), termtext.Line(resp.BodyNotCompared))
	}
}

// sendOutcome is the result of a send that is not a mail: another message
// under its ID, or an outcome that cannot be told. --json prints it beside
// its error.
type sendOutcome struct {
	Result         string `json:"result"`
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id,omitempty"`
}

// chosenSendError is err as the command reports it: a conflict or an outcome
// that cannot be told is a refusal with its result; any other error is
// itself.
func chosenSendError(err error) error {
	var conflict *awid.MessageIDConflictError
	if errors.As(err, &conflict) {
		return &refusal{
			code: messageIDConflictCode, exit: 2, message: conflict.Error(),
			outcome: &sendOutcome{Result: resultConflict, MessageID: conflict.MessageID, ConversationID: conflict.ConversationID},
		}
	}
	var unknown *awid.SendOutcomeUnknownError
	if errors.As(err, &unknown) {
		return &refusal{
			code: unknownOutcomeCode, exit: exitUnknownOutcome, message: unknown.Error(),
			outcome: &sendOutcome{Result: resultUnknown, MessageID: unknown.MessageID, ConversationID: unknown.ConversationID},
		}
	}
	return err
}

// chosenSendResultError is a send's error as chosenSendError makes it, with
// the message ID and conversation that the command reports in place of the
// ones in err: the mail's own, for an error of its parent line. The text of an
// outcome that cannot be told gives that ID too, and not the line's: the
// command chose it when its caller did not, and only the command run again
// under it writes nothing twice.
func chosenSendResultError(err error, messageID, conversationID, what string) error {
	var conflict *awid.MessageIDConflictError
	if errors.As(err, &conflict) {
		return &refusal{
			code: messageIDConflictCode, exit: 2,
			message: fmt.Sprintf("%s: %v", what, conflict),
			outcome: &sendOutcome{Result: resultConflict, MessageID: messageID, ConversationID: conversationID},
		}
	}
	var unknown *awid.SendOutcomeUnknownError
	if errors.As(err, &unknown) {
		return &refusal{
			code: unknownOutcomeCode, exit: exitUnknownOutcome,
			message: fmt.Sprintf("%s: whether it was sent cannot be told now: %v. Run the whole command again with --message-id %s: nothing is sent twice", what, unknown.Err, messageID),
			outcome: &sendOutcome{Result: resultUnknown, MessageID: messageID, ConversationID: conversationID},
		}
	}
	return err
}

// isChosenSendOutcome reports whether err already says a send's result.
func isChosenSendOutcome(err error) bool {
	var r *refusal
	if errors.As(err, &r) && r.outcome != nil {
		return true
	}
	var conflict *awid.MessageIDConflictError
	var unknown *awid.SendOutcomeUnknownError
	return errors.As(err, &conflict) || errors.As(err, &unknown)
}
