package main

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// A thread's state line (reyero.app-threads, "Three quiet lines, v1", "A
// thread's state"): an agent's mail whose body is `state: ` and one word,
// working, waiting, idle or read, and then a note. working says that the agent
// works on the thread's matter now: the stream bridge sends it while a turn
// that the person's mail started runs, and `mail state working` sends it for
// any other work on the matter. read is the bridge's alone. waiting and idle
// say what is next in the thread when no turn runs: `mail state` sends them,
// and the thread state's field `state` gives the newest of them
// (foldThreadStateLine).
//
// A waiting line names what it waits for in its second line, `on: <kind>:<id>`
// (waitOn): a thread, an agent or a Task. Readers that know only the first
// line drop every later one, so the second line is additive.

const (
	stateLinePrefix = "state: "
	// onLinePrefix starts the second line of a waiting line.
	onLinePrefix = "on: "
	// stateNoteMax is the longest note, in code points: an app cuts a longer
	// one.
	stateNoteMax = 120
)

// waitOnName is the form of an agent's name and of a Task's slug in a
// waiting line's `on:` (the `task: ` line's form).
var waitOnName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// waitOnForms are the kinds of thing that a waiting line may wait for, and
// the form of each one's ID.
var waitOnForms = map[string]*regexp.Regexp{
	"thread": conversationUUID,
	"agent":  waitOnName,
	"task":   waitOnName,
}

// waitOn is what a waiting line waits for: a thread (its conversation ID), an
// agent (its name) or a Task (its slug).
type waitOn struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

func (on waitOn) String() string { return on.Kind + ":" + on.ID }

// noTask is the `on:` value that names no Task: `none` is the word for "no
// Task" in a `task: ` line, so a wait on it names nothing.
const noTask = "task:none"

// parseWaitOn is the thing that value names, `<kind>:<id>`, when it has one of
// the forms of waitOnForms and is not noTask.
func parseWaitOn(value string) (waitOn, bool) {
	kind, id, found := strings.Cut(value, ":")
	form := waitOnForms[kind]
	if !found || form == nil || !form.MatchString(id) || value == noTask {
		return waitOn{}, false
	}
	return waitOn{Kind: kind, ID: id}, true
}

// threadStateLine is a thread's newest verified state line of the words
// waiting and idle: its word, its note, what a waiting line waits for (null
// for idle, and for a waiting line that names nothing in the form), and the
// mail that says it.
type threadStateLine struct {
	Word      string  `json:"word"`
	Note      string  `json:"note,omitempty"`
	MessageID string  `json:"message_id"`
	On        *waitOn `json:"on"`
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
// line, with the white space at both ends taken off, cut at stateNoteMax. For
// a waiting line, on is what its second line names: that line, with the white
// space at both ends taken off, is `on: ` and a thing of the forms of
// waitOnForms; else on is nil. Every later line is dropped. Whether the mail
// counts also depends on its sender (foldThreadStateLine).
func stateLineOf(body string) (word, note string, on *waitOn, ok bool) {
	first, more, ok := stateLineText(body)
	if !ok {
		return "", "", nil, false
	}
	first = strings.TrimSpace(first)
	word = first
	if i := strings.IndexFunc(first, unicode.IsSpace); i >= 0 {
		word, note = first[:i], strings.TrimSpace(first[i:])
	}
	switch word {
	case "working", "waiting", "idle", "read":
	default:
		return "", "", nil, false
	}
	if runes := []rune(note); len(runes) > stateNoteMax {
		note = strings.TrimRightFunc(string(runes[:stateNoteMax]), unicode.IsSpace)
	}
	if word == "waiting" {
		if value, named := waitingOnValue(more); named {
			if thing, valid := parseWaitOn(value); valid {
				on = &thing
			}
		}
	}
	return word, note, on, true
}

// stateLineText is the first line of body after the key, and the lines after
// it, when body is a state line's mail: after any white space at its start,
// `state: `. A line break is LF; CRLF counts as LF.
func stateLineText(body string) (first, more string, ok bool) {
	if threadLineKey(body) != "state" {
		return "", "", false
	}
	rest := strings.TrimLeftFunc(body, unicode.IsSpace)[len(stateLinePrefix):]
	first, more, _ = strings.Cut(strings.ReplaceAll(rest, "\r\n", "\n"), "\n")
	return first, more, true
}

// waitingOnValue is what the second line of a waiting line gives after `on: `
// (more is the line's text after its first line): that line, with the white
// space at both ends taken off, when it starts with `on: `.
func waitingOnValue(more string) (value string, named bool) {
	second, _, _ := strings.Cut(more, "\n")
	return strings.CutPrefix(strings.TrimSpace(second), onLinePrefix)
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
		word, note, on, ok := stateLineOf(row.Body)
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
		state.State, state.StateCheck = &threadStateLine{Word: word, Note: note, MessageID: row.MessageID, On: on}, nil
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
