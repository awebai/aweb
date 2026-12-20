package main

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// A thread's state line (reyero.app-threads, "Three quiet lines, v1", "A
// thread's state"): an agent's mail whose body is `state: ` and one word,
// working, waiting, idle or read, and then a note. working and read are signs
// of a turn, which the stream bridge sends. waiting and idle say what is next
// in the thread when no turn runs: `mail state` sends them, and the thread
// state's field `state` gives the newest of them (foldThreadStateLine).

const (
	stateLinePrefix = "state: "
	// stateNoteMax is the longest note, in code points: an app cuts a longer
	// one.
	stateNoteMax = 120
)

// threadStateLine is a thread's newest verified state line of the words
// waiting and idle: its word, its note and the mail that says it.
type threadStateLine struct {
	Word      string `json:"word"`
	Note      string `json:"note,omitempty"`
	MessageID string `json:"message_id"`
}

// threadStateCheck says that the thread's newest state line of the words
// waiting and idle could not be verified now: its sender's evidence could not
// be got (verification_stale), so the state above it may be out of date. It
// has the shape of parent_check.
type threadStateCheck struct {
	MessageID string `json:"message_id"`
	Status    string `json:"status"`
}

// text is the line that the text of a thread's state gives it.
func (check *threadStateCheck) text() string {
	return fmt.Sprintf("State line %s could not be verified now (%s), so the state may be out of date.\n", termtext.Line(check.MessageID), termtext.Line(check.Status))
}

// stateLineOf is the word and the note of body when body is a state line by
// the wire: after the key, one of the four words, and the rest of the first
// line, with the white space at both ends taken off, cut at stateNoteMax.
// Whether the mail counts also depends on its sender (foldThreadStateLine).
func stateLineOf(body string) (word, note string, ok bool) {
	if threadLineKey(body) != "state" {
		return "", "", false
	}
	rest := strings.TrimLeftFunc(body, unicode.IsSpace)[len(stateLinePrefix):]
	first, _, _ := strings.Cut(strings.ReplaceAll(rest, "\r\n", "\n"), "\n")
	first = strings.TrimSpace(first)
	word = first
	if i := strings.IndexFunc(first, unicode.IsSpace); i >= 0 {
		word, note = first[:i], strings.TrimSpace(first[i:])
	}
	switch word {
	case "working", "waiting", "idle", "read":
	default:
		return "", "", false
	}
	if runes := []rune(note); len(runes) > stateNoteMax {
		note = strings.TrimRightFunc(string(runes[:stateNoteMax]), unicode.IsSpace)
	}
	return word, note, true
}

// foldThreadStateLine sets state.State to the newest verified state line of
// the words waiting and idle in rows, the whole mail of conversationID in the
// server's order. A line counts when its signature binds its body
// (signedParentParties) and its sender is a party of the thread that is not
// the person: the person is known as the line hiding knows it
// (resolveThreadPersonID), with no read of its own. Where the person or the
// thread's pair cannot be established, only reader's own lines count.
//
// A line that cannot be verified is not counted, so an older verified line
// holds. When the newest such line is verification_stale (its sender's
// evidence could not be got now) and would count by what it claims, it is
// state.StateCheck, status unavailable: the state may be out of date. A later
// verified line removes it. A proven failure (failed, identity_mismatch), an
// unsigned or legacy mail is never a check.
func foldThreadStateLine(conversationID string, rows []awid.InboxMessage, personID string, reader threadIdentity, state *threadState) {
	person := resolveThreadPersonID(rows, personID)
	pair := state.partyPair()
	for _, row := range rows {
		if row.ConversationID != conversationID || row.MessageID == "" {
			continue
		}
		word, note, ok := stateLineOf(row.Body)
		if !ok || (word != "waiting" && word != "idle") {
			continue
		}
		if row.VerificationStatus == awid.VerificationStale {
			// The parties that the mail claims: its structure, checked as for
			// a verified line, with no trust in its signature.
			claimed := row
			claimed.VerificationStatus = awid.Verified
			sender, recipient := signedParentParties(claimed)
			if sender != "" && !isPersonSender(row, person) && stateLineFromParty(row, sender, recipient, person, pair, reader) {
				state.StateCheck = &threadStateCheck{MessageID: row.MessageID, Status: parentCheckUnavailable}
			}
			continue
		}
		sender, recipient := signedParentParties(row)
		if sender == "" || isPersonSender(row, person) {
			continue
		}
		if !stateLineFromParty(row, sender, recipient, person, pair, reader) {
			continue
		}
		state.State, state.StateCheck = &threadStateLine{Word: word, Note: note, MessageID: row.MessageID}, nil
	}
}

// stateLineFromParty reports whether a verified line of sender to recipient
// is from a party of the thread pair, to the other party.
func stateLineFromParty(row awid.InboxMessage, sender, recipient, person string, pair [2]string, reader threadIdentity) bool {
	if person == "" || pair[0] == "" || pair[1] == "" {
		return isMessageFrom(row, reader)
	}
	for i, party := range pair {
		if sender == party {
			return recipient == "" || recipient == pair[1-i]
		}
	}
	return false
}

// stateLineBody is the body that `mail state` sends for args: `waiting` and
// one note, or `idle` alone. working and read are the bridge's.
func stateLineBody(args []string) (string, error) {
	if len(args) == 0 {
		return "", usage(`mail state takes waiting "<for what>" or idle`)
	}
	switch word := args[0]; word {
	case "waiting":
		if len(args) != 2 {
			return "", usage(`mail state waiting takes one note, in quotes: what the thread waits for`)
		}
		note, err := stateNote(args[1])
		if err != nil {
			return "", err
		}
		return stateLinePrefix + "waiting " + note, nil
	case "idle":
		if len(args) != 1 {
			return "", usage("mail state idle takes no note")
		}
		return stateLinePrefix + "idle", nil
	case "working", "read":
		return "", usage("%s is a sign of a turn, which the bridge sends: mail state takes waiting or idle", word)
	default:
		return "", usage("mail state takes waiting or idle, not %q", word)
	}
}

// stateNote is a waiting line's note: one line of text, at most stateNoteMax
// code points, with the white space at both ends taken off.
func stateNote(raw string) (string, error) {
	note := strings.TrimSpace(raw)
	switch {
	case note == "":
		return "", usage("mail state waiting needs a note: what the thread waits for")
	case !utf8.ValidString(note):
		return "", usage("the note is not UTF-8 text")
	case strings.IndexFunc(note, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) >= 0:
		return "", usage("the note is one line of text, with no control character")
	}
	if n := utf8.RuneCountInString(note); n > stateNoteMax {
		return "", usage("the note has %d characters; at most %d", n, stateNoteMax)
	}
	return note, nil
}

// mailStateAnswer is what `mail state` answers: the line's mail.
type mailStateAnswer struct {
	MessageID      string `json:"message_id"`
	ConversationID string `json:"conversation_id"`
}

// newMailStateCmd is `mail state`: it sends a thread's state line, `state:
// waiting <for what>` or `state: idle`, into the conversation, as `mail send
// --conversation-id` sends a mail (continueMailConversation). Only an
// agent's mail is a state line, so the command has no person flags.
func newMailStateCmd() *cobra.Command {
	var conversationID string
	cmd := &cobra.Command{
		Use:   `state (waiting "<for what>" | idle) --conversation-id <id>`,
		Short: "Say what a thread waits for, or that nothing follows in it",
		Long: "Send a thread's state line into its conversation: `state: waiting <for what>` when the\n" +
			"thread's work goes on without you (a reviewer reads, a build runs), or `state: idle` when\n" +
			"nothing follows from you. The note is one line of at most 120 characters. working and\n" +
			"read are signs of a turn, which the stream bridge sends. The thread's state (mail show\n" +
			"--json) gives the newest waiting or idle line as `state`.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			body, err := stateLineBody(args)
			if err != nil {
				return err
			}
			id := strings.TrimSpace(conversationID)
			if id == "" {
				return usage("mail state needs --conversation-id: the thread whose state it says")
			}
			if !conversationUUID.MatchString(id) {
				return usage("%q is not a conversation ID", id)
			}
			ctx := commandContext(cmd)
			c, err := newContinuationClient(ctx, cmd, keysForReading)
			if err != nil {
				return err
			}
			defer c.Close()
			c.WarmRequestCompression(ctx)
			req := &awid.SendMessageRequest{Body: body, Priority: awid.PriorityNormal, ConversationID: id}
			encrypt, inherited, err := continueMailConversation(ctx, cmd, c, req, awid.E2EEInherit)
			if err != nil {
				return err
			}
			if encrypt {
				if err := c.prepareToEncrypt(ctx); err != nil {
					return err
				}
			}
			req.EncryptE2EE, req.E2EEInherited = encrypt, inherited
			resp, err := c.SendMessageByIdentity(ctx, req)
			if err != nil {
				return err
			}
			answer := mailStateAnswer{MessageID: resp.MessageID, ConversationID: firstNonEmpty(resp.ConversationID, id)}
			return printOutput(cmd, answer, func(any) string {
				return fmt.Sprintf("Sent %s in conversation %s (message_id=%s)\n", termtext.Line(body), termtext.Line(answer.ConversationID), termtext.Line(answer.MessageID))
			})
		},
	}
	cmd.Flags().StringVar(&conversationID, "conversation-id", "", "The conversation whose state this says (required)")
	return cmd
}
