package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// A thread's state line (the app's document docs/mail-forms-v1.md of
// github.com/awebai/aweb-ui, branch reyero, "Three quiet lines, v1", "A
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
		if !ok || (word != "waiting" && word != "idle") || rowLineKey(row) != "state" {
			continue
		}
		if line, source := typedThreadLine(row); source == lineTyped && line.On == "" {
			// The field says what the state waits on, and not the body.
			on = nil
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

// The refusals of a waiting line that names nothing, or the wrong thing.
const (
	codeWaitingNamesNothing = "waiting_names_nothing"
	codeWaitingOnInvalid    = "waiting_on_invalid"
	codeWaitingOnItself     = "waiting_on_itself"
	codeWaitingOnPerson     = "waiting_on_person"
	codeIdleNamesNothing    = "idle_names_nothing"
)

// waitOnForm says the forms of --on, for a refusal.
const waitOnForm = "thread:<conversation_id>, agent:<name> or task:<slug>"

// stateLine is a line that `mail state` sends: its body, and for a waiting
// line the thing it waits for. personCheck is set when the thing is an agent
// whose name is not of the form but may be the person's ID: only the person's
// ID tells (waitsOnPerson).
type stateLine struct {
	body        string
	on          *waitOn
	personCheck string
}

// stateLineBody is the line that `mail state` sends for args and --on (onSet:
// whether --on was given) into conversationID: `waiting` with an optional
// note and what it waits for, or `working` or `idle` alone. read is the
// bridge's. It reads nothing; a thing that names the person is refused by
// waitsOnPerson, which reads.
func stateLineBody(args []string, onValue string, onSet bool, conversationID string) (stateLine, error) {
	if len(args) == 0 {
		return stateLine{}, usage(`mail state takes waiting ["<note>"] --on <thing>, working, or idle`)
	}
	switch word := args[0]; word {
	case "waiting":
		if len(args) > 2 {
			return stateLine{}, usage(`mail state waiting takes at most one note, in quotes`)
		}
		note := ""
		if len(args) == 2 {
			var err error
			if note, err = stateNote(args[1]); err != nil {
				return stateLine{}, err
			}
		}
		value := strings.TrimSpace(onValue)
		if value == "" {
			return stateLine{}, refuse(codeWaitingNamesNothing, "mail state waiting needs --on: what the thread waits for, as %s. To wait for the person, ask a question instead: aweb mail ask --conversation-id %s", waitOnForm, conversationID)
		}
		if value == noTask {
			return stateLine{}, refuse(codeWaitingNamesNothing, "--on %s names no Task: name the thread, the agent or the Task that the thread waits for, as %s", noTask, waitOnForm)
		}
		first := stateLinePrefix + "waiting"
		if note != "" {
			first += " " + note
		}
		on, valid := parseWaitOn(value)
		if !valid {
			// An agent is named by its name; a stable ID there may be the
			// person's, which only a read tells.
			if kind, id, _ := strings.Cut(value, ":"); kind == "agent" && strings.HasPrefix(id, "did:aw:") {
				return stateLine{personCheck: id}, nil
			}
			return stateLine{}, refuse(codeWaitingOnInvalid, "--on %q is not %s: a lowercase conversation ID, or a name or slug of lowercase letters, digits and dashes, at most 64", value, waitOnForm)
		}
		if on.Kind == "thread" && strings.EqualFold(on.ID, conversationID) {
			return stateLine{}, refuse(codeWaitingOnItself, "--on %s is this thread: name the other thread, the agent or the Task that it waits for", on)
		}
		return stateLine{body: first + "\n" + onLinePrefix + on.String(), on: &on}, nil
	case "idle":
		if len(args) != 1 {
			return stateLine{}, usage("mail state idle takes no note")
		}
		if onSet {
			return stateLine{}, refuse(codeIdleNamesNothing, "mail state idle takes no --on: nothing follows in the thread, so it waits for nothing")
		}
		return stateLine{body: stateLinePrefix + "idle"}, nil
	case "working":
		if len(args) != 1 {
			return stateLine{}, usage("mail state working takes no note")
		}
		if onSet {
			return stateLine{}, usage("mail state working takes no --on: it says that you work on the thread's matter now, and waits for nothing")
		}
		return stateLine{body: stateLinePrefix + "working"}, nil
	case "read":
		return stateLine{}, usage("read is the stream bridge's line, which nobody else sends: mail state takes waiting, working or idle")
	default:
		return stateLine{}, usage("mail state takes waiting, working or idle, not %q", word)
	}
}

// waitsOnPerson refuses a waiting line whose agent is the person: a thread
// never waits for the person, it asks them a question. The person is
// personID, the ID that `aweb who --json` gives as human_id ("" when it gives
// none). An agent names the person when the name is that ID, or when the
// team's member of that name (owner: its stable ID, or "" when no member has
// the name) is the person. With no person known, nothing is refused.
func waitsOnPerson(ctx context.Context, line stateLine, conversationID, personID string, owner func(context.Context, string) (string, error)) error {
	refused := func(name string) error {
		return refuse(codeWaitingOnPerson, "--on agent:%s names the person: a thread never waits for the person. Ask a question instead: aweb mail ask --conversation-id %s", name, conversationID)
	}
	if line.personCheck != "" {
		if personID != "" && line.personCheck == personID {
			return refused(line.personCheck)
		}
		return refuse(codeWaitingOnInvalid, "--on %q is not %s: an agent is named by its name", "agent:"+line.personCheck, waitOnForm)
	}
	if line.on == nil || line.on.Kind != "agent" || personID == "" {
		return nil
	}
	stableID, err := owner(ctx, line.on.ID)
	if err != nil {
		return err
	}
	if stableID != "" && stableID == personID {
		return refused(line.on.ID)
	}
	return nil
}

// checkWaitingOn refuses line, a waiting line into conversationID, when the
// agent it waits for is its sender, alias (the name of the sending identity
// in its team, "" when it has none): a wait on yourself never ends. It is
// compared exactly, as an `on: agent:` value is parsed. It also refuses an
// agent that is the person (waitsOnPerson). Only an agent needs the checks,
// and only then is who, the answer of `aweb who` for this agent, read.
func checkWaitingOn(ctx context.Context, line stateLine, conversationID, alias string, who func() (whoAnswer, error), owner func(context.Context, string) (string, error)) error {
	if line.personCheck == "" && (line.on == nil || line.on.Kind != "agent") {
		return nil
	}
	if line.on != nil && alias != "" && line.on.ID == alias {
		return refuse(codeWaitingOnItself, "--on %s is you, the agent that sends it: a wait on yourself never ends. Name the agent, the thread or the Task that the thread waits for", line.on)
	}
	person, err := statePerson(who())
	if err != nil {
		return err
	}
	return waitsOnPerson(ctx, line, conversationID, person, owner)
}

// unknownConversation stands for the conversation of a new thread, which a
// mail's checks run before: it is no conversation ID, so no waiting line
// waits on it.
const unknownConversation = "<conversation_id>"

// checkMailStateLine refuses body, the text of a mail that `mail send` or
// `mail reply` sends into conversationID (unknownConversation for a new
// thread), when it is a waiting line by the wire that `mail state waiting`
// would refuse (mailStateLineRefusal). Nothing is sent when it refuses. A
// person's session sends the person's mail, which is a message, never a
// line: it is never refused.
func checkMailStateLine(ctx context.Context, c messaging, body, conversationID string) error {
	if c.person != nil {
		return nil
	}
	return mailStateLineRefusal(ctx, body, conversationID, c.identity().id(), strings.TrimSpace(c.Service.Alias), func() (whoAnswer, error) {
		if c.Home.Root == "" {
			return whoAnswer{}, errors.New("this identity has no home")
		}
		return executeWho(ctx, c.Home, "", teamServiceResolver)
	}, teamMemberStableID(c))
}

// mailStateLineRefusal is the refusal of body, a mail of self into
// conversationID, when it is a waiting line by the wire (stateLineOf) that
// `mail state waiting` would refuse: it names nothing, or the wrong thing. The
// checks are mail state's own (stateLineBody, checkWaitingOn), with their
// codes and exits, and the refusal names the command that sends a waiting
// line. A value of the second line that is the thing only once trimmed is
// read as naming nothing, so it is refused as waiting_on_invalid. Any other
// word, and a body whose first line is not a state line, is not checked. who
// is `aweb who` for self, read only when the line is refused or waits on an
// agent: when self is its own person (human_id), its mail is a message, never
// refused. alias is self's name in its team (checkWaitingOn), and owner is
// the team's member of a name (waitsOnPerson).
func mailStateLineRefusal(ctx context.Context, body, conversationID, self, alias string, who func() (whoAnswer, error), owner func(context.Context, string) (string, error)) error {
	word, note, readOn, ok := stateLineOf(body)
	if !ok || word != "waiting" {
		return nil
	}
	_, more, _ := stateLineText(body)
	value, named := waitingOnValue(more)
	if !named {
		value = ""
	}
	line, err := stateLineBody([]string{"waiting"}, value, true, conversationID)
	// A value that a reader reads as a thing is the thing that the line names:
	// it has no white space to trim.
	read := err != nil || line.personCheck != "" || readOn != nil
	if err == nil && read && line.personCheck == "" && line.on.Kind != "agent" {
		return nil
	}
	answer, whoErr := who()
	if whoErr == nil && answer.Outcome == string(awid.IDChainOutcomeNearestHuman) && answer.HumanID != nil &&
		self != "" && strings.TrimSpace(*answer.HumanID) == self {
		return nil
	}
	if err == nil && !read {
		err = refuse(codeWaitingOnInvalid, "the second line %q is not %q and %s", onLinePrefix+value, onLinePrefix, waitOnForm)
	}
	if err == nil {
		err = checkWaitingOn(ctx, line, conversationID, alias, func() (whoAnswer, error) { return answer, whoErr }, owner)
	}
	var refused *refusal
	if !errors.As(err, &refused) {
		return err
	}
	shown := `["<note>"]`
	if note != "" {
		shown = strconv.Quote(note)
	}
	return &refusal{code: refused.code, exit: refused.exit, message: fmt.Sprintf(
		"this mail is a waiting line (state: waiting): %s. Send a waiting line with: aweb mail state waiting %s --on thread:<id>|agent:<name>|task:<slug> --conversation-id %s; nothing was sent",
		refused.message, shown, conversationID)}
}

// codePersonCheckUnavailable refuses a waiting line on an agent when the
// person whom the agent answers to cannot be told now: the check that --on
// never names them cannot be made, so nothing is sent. It can be run again.
const codePersonCheckUnavailable = "person_check_unavailable"

// statePerson is the person whom a waiting line must not name: the human_id
// of who, the answer of `aweb who` for this agent (err: its read failed). Only
// an answer of no person (no_human) refuses nothing, with "". A read that
// fails, and an answer that cannot tell, refuse with
// person_check_unavailable, and nothing is sent.
func statePerson(who whoAnswer, err error) (string, error) {
	unavailable := func(why string) error {
		return &refusal{code: codePersonCheckUnavailable, exit: exitParentCheckUnavailable,
			message: "the person you answer to could not be found now (" + why + "), so --on cannot be checked against them; nothing was sent; run the command again"}
	}
	if err != nil {
		return "", unavailable(err.Error())
	}
	switch who.Outcome {
	case string(awid.IDChainOutcomeNearestHuman):
		if who.HumanID != nil && strings.TrimSpace(*who.HumanID) != "" {
			return strings.TrimSpace(*who.HumanID), nil
		}
	case string(awid.IDChainOutcomeNoHuman):
		return "", nil
	}
	return "", unavailable(strings.TrimSpace(who.Outcome + " " + who.Reason))
}

// teamMemberStableID is the stable ID of the team's member called name, or ""
// when no member has the name (confirmTeamAlias).
func teamMemberStableID(c messaging) func(context.Context, string) (string, error) {
	return func(ctx context.Context, name string) (string, error) {
		confirmed, err := confirmTeamAlias(ctx, c, name, true)
		if err != nil {
			return "", err
		}
		switch confirmed.source {
		case teamAliasFromAgentList:
			return strings.TrimSpace(confirmed.recipient.StableID), nil
		case teamAliasFromLiveRoster:
			return strings.TrimSpace(confirmed.live.DIDAW), nil
		}
		return "", nil
	}
}

// stateNote is a waiting line's note: one line of text, at most stateNoteMax
// code points, with the white space at both ends taken off. An empty note is
// no note.
func stateNote(raw string) (string, error) {
	note := strings.TrimSpace(raw)
	switch {
	case note == "":
		return "", nil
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
// waiting [<note>]` and `on: <kind>:<id>`, `state: working` or `state: idle`,
// into the conversation, as `mail send --conversation-id` sends a mail
// (continueMailConversation). Only an agent's mail is a state line, so the
// command has no person flags.
func newMailStateCmd() *cobra.Command {
	var conversationID, on string
	cmd := &cobra.Command{
		Use:   `state (waiting ["<note>"] --on <thing> | working | idle) --conversation-id <id>`,
		Short: "Say what a thread waits for, that you work on it, or that nothing follows in it",
		Long: "Send a thread's state line into its conversation: `state: waiting` when the thread's\n" +
			"work goes on without you, with --on naming what it waits for; `state: working` when you\n" +
			"work on the thread's matter now; or `state: idle` when nothing follows from you.\n\n" +
			"--on is thread:<conversation_id> (another thread), agent:<name> (an agent that has the\n" +
			"work) or task:<slug> (a Task). It is never the person: to wait for the person, ask a\n" +
			"question (aweb mail ask). It is never you, nor this thread: such a wait never ends. The note is optional: one line of at most 120 characters.\n" +
			"The line is `state: waiting <note>`, then a second line `on: <kind>:<id>`.\n\n" +
			"The stream bridge sends working, and read, only for a turn that the person's mail\n" +
			"started. For other work on the thread's matter (a timer, another agent's mail), send\n" +
			"mail state working yourself, and again about every 2 minutes in a long job: the app\n" +
			"stops showing working 3 minutes after the last sign. It takes no note and no --on.\n" +
			"Nobody sends read but the bridge.\n\n" +
			"The thread's state (mail show --json) gives the newest waiting or idle line as `state`,\n" +
			"with `on`.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.TrimSpace(conversationID)
			line, lineErr := stateLineBody(args, on, cmd.Flags().Changed("on"), id)
			if lineErr != nil && !(len(args) > 0 && closesThread(args[0]) && conversationUUID.MatchString(id)) {
				return lineErr
			}
			if id == "" {
				return usage("mail state needs --conversation-id: the thread whose state it says")
			}
			if !conversationUUID.MatchString(id) {
				return usage("%q is not a conversation ID", id)
			}
			ctx := commandContext(cmd)
			if lineErr != nil {
				// Where threads close by themselves, no --on makes the line right.
				if home, err := selectedMessagingHome(cmd); err != nil || !agentMayCloseThreads(home) {
					return lineErr
				}
			}
			c, err := newContinuationClient(ctx, cmd, keysForReading)
			if err != nil {
				return err
			}
			defer c.Close()
			if err := checkWordCloses(ctx, c, args[0], id); err != nil {
				return err
			}
			if lineErr != nil {
				return lineErr
			}
			if err := checkWaitingOn(ctx, line, id, strings.TrimSpace(c.Service.Alias), func() (whoAnswer, error) {
				return executeWho(ctx, c.Home, "", teamServiceResolver)
			}, teamMemberStableID(c)); err != nil {
				return err
			}
			// This command writes after its reads: whether the service takes gzip is
			// asked beside them, not after them.
			c.WarmRequestCompression(ctx)
			req := &awid.SendMessageRequest{Body: line.body, Priority: awid.PriorityNormal, ConversationID: id}
			encrypt, inherited, err := continueMailConversation(ctx, cmd, c, req, awid.E2EEInherit)
			if err != nil {
				return err
			}
			if encrypt {
				if err := c.prepareToContinue(ctx, inherited); err != nil {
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
				return fmt.Sprintf("Sent %s in conversation %s (message_id=%s)\n", termtext.Line(strings.ReplaceAll(line.body, "\n", " / ")), termtext.Line(answer.ConversationID), termtext.Line(answer.MessageID))
			})
		},
	}
	cmd.Flags().StringVar(&conversationID, "conversation-id", "", "The conversation whose state this says (required)")
	cmd.Flags().StringVar(&on, "on", "", "What a waiting thread waits for: thread:<conversation_id>, agent:<name> or task:<slug> (required with waiting; never the person)")
	return cmd
}
