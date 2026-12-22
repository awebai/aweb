package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"unicode"

	"github.com/awebai/aw/aweb/awid"
)

// Lines that a command writes, never a body (task-d13-28, step 7: "virtually
// impossible for agents to do it wrong"). An agent's mail whose first line,
// after any white space at its start, is one of these lines is refused before
// anything is sent:
//
//   - `task: `: only --task sends a thread's Task line (mail send, mail ask);
//   - `parent: `: only --parent sends a parent line;
//   - `state: working`: mail state working sends it, and the stream bridge for
//     a turn on the person's mail;
//   - `state: read`: only the stream bridge sends it.
//
// Only the first line counts: an `agent: ` or `starting: ` line whose second
// line is `task: <slug>` is sent. The other lines (thinking, points, title,
// moved, dropped, a waiting or idle line) are not refused here; a waiting line
// that names nothing is mail state's (checkMailStateLine). A person's mail is a
// message, never a line: it is never refused.

const (
	codeTaskLineByHand    = "task_line_by_hand"
	codeParentLineByHand  = "parent_line_by_hand"
	codeWorkingLineByHand = "working_line_by_hand"
	codeReadLineByHand    = "read_line_by_hand"
)

// streamBridgeEnv is set to "1" in the environment of the stream bridge's own
// sends of its state lines (stream-bridge.mjs: sendState, sendReadLine), and of
// nothing else: with it, a body that is `state: working` or `state: read` is
// sent. The task and parent lines are refused with it too. A client that does
// not know it ignores it, so a bridge newer than the seat's pinned client
// still sends.
const streamBridgeEnv = "AWEB_STREAM_BRIDGE"

// handLineRefusal is the refusal of body, the text of an agent's mail into
// conversationID (unknownConversation for a new thread), when its first line is
// a line that a command writes; nil when it is not. bridge says that the
// stream bridge sends it (streamBridgeEnv).
func handLineRefusal(body, conversationID string, bridge bool) *refusal {
	trimmed := strings.TrimLeftFunc(body, unicode.IsSpace)
	switch {
	case strings.HasPrefix(trimmed, taskLinePrefix):
		return refuse(codeTaskLineByHand, "this mail is a task line (task: ), which only --task sends: give --task <slug|none> when you open the thread, or send it with aweb mail send --conversation-id %s --task <slug|none>; nothing was sent", conversationID)
	case strings.HasPrefix(trimmed, parentLinePrefix):
		return refuse(codeParentLineByHand, "this mail is a parent line (parent: ), which only --parent sends: give --parent <conversation_id> when you open the thread, or send it with aweb mail send --conversation-id %s --parent <conversation_id|none>; nothing was sent", conversationID)
	}
	word, _, _, ok := stateLineOf(body)
	if !ok || bridge {
		return nil
	}
	switch word {
	case "working":
		return refuse(codeWorkingLineByHand, "this mail is a working line (state: working): send it with aweb mail state working --conversation-id %s; nothing was sent", conversationID)
	case "read":
		return refuse(codeReadLineByHand, "this mail is a read line (state: read), which the stream bridge sends at the end of a turn on the person's mail, and nobody else; nothing was sent")
	}
	return nil
}

// checkHandLine refuses body, the text of a mail that `mail send`, `mail
// reply` or `mail ask` sends into conversationID, when it is a line that a
// command writes (handLineRefusal). Nothing is sent when it refuses. As for a
// waiting line (checkMailStateLine), a person's session sends the person's
// mail, which is a message, never refused.
func checkHandLine(ctx context.Context, c messaging, body, conversationID string) error {
	if c.person != nil {
		return nil
	}
	return handLineCheck(body, conversationID, c.identity().id(), os.Getenv(streamBridgeEnv) == "1", func() (whoAnswer, error) {
		if c.Home.Root == "" {
			return whoAnswer{}, errors.New("this identity has no home")
		}
		return executeWho(ctx, c.Home, "", teamServiceResolver)
	})
}

// refuseHandLines is false only in a test that writes a line by hand, as a
// client before this check did (a loop of parent lines that such a client
// stored).
var refuseHandLines = true

// handLineCheck is checkHandLine's decision. who is `aweb who` for self, read
// only when body would be refused: when self is its own person (human_id), its
// mail is a message, never refused, as mailStateLineRefusal reads it. A read
// that fails refuses.
func handLineCheck(body, conversationID, self string, bridge bool, who func() (whoAnswer, error)) error {
	refused := handLineRefusal(body, conversationID, bridge)
	if refused == nil || !refuseHandLines {
		return nil
	}
	answer, err := who()
	if err == nil && answer.Outcome == string(awid.IDChainOutcomeNearestHuman) && answer.HumanID != nil &&
		self != "" && strings.TrimSpace(*answer.HumanID) == self {
		return nil
	}
	return refused
}
