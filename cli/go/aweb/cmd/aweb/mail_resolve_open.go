package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/awid"
<<<<<<< HEAD
	"github.com/awebai/aw/aweb/internal/termtext"
=======
>>>>>>> origin/one-organisation
	"github.com/spf13/cobra"
)

// Done is really done: in a thread with the person, `mail resolve` is
// refused while threads under it or its points are open (docs/mail-and-chat.md,
// "A resolve while its matter is open"). A thread whose matter was dropped or
// moved says so in a quiet line of its agent, newer than the person's newest
// message, and then resolves over what is open: `dropped: <why>`, which
// `mail resolve --dropped` sends, or `moved: <conversation_id>`.

const (
	droppedLinePrefix = "dropped: "
	// droppedReasonMax is the longest reason, in code points.
	droppedReasonMax = 120

	codeOpenChildren         = "open_children"
	codeOpenPoints           = "open_points"
	codeDroppedReasonInvalid = "dropped_reason_invalid"
)

// taskSlug is the form of a `task: ` line's slug.
var taskSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// threadDropped is a thread's newest counted dropped line: why its matter was
// dropped, and the mail that says it.
type threadDropped struct {
	Reason    string `json:"reason"`
	MessageID string `json:"message_id"`
}

// droppedLineOf is the reason of body when body is a dropped line by the wire:
// after the key, the rest of the first line, with the white space at both
// ends taken off, cut at droppedReasonMax. A line with no reason is no line.
// Whether the mail counts also depends on its sender (agentLineCounts).
func droppedLineOf(body string) (string, bool) {
	if threadLineKey(body) != "dropped" {
		return "", false
	}
	reason := lineValue(body, "dropped")
	if runes := []rune(reason); len(runes) > droppedReasonMax {
		reason = strings.TrimRightFunc(string(runes[:droppedReasonMax]), unicode.IsSpace)
	}
	return reason, reason != ""
}

// droppedReason is the reason that `mail resolve --dropped` sends: one line
// of text, at most droppedReasonMax code points, with the white space at both
// ends taken off.
func droppedReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	switch {
	case reason == "":
		return "", refuse(codeDroppedReasonInvalid, "--dropped needs a reason: one line that says why the matter was dropped")
	case !utf8.ValidString(reason):
		return "", refuse(codeDroppedReasonInvalid, "the reason is not UTF-8 text")
	case strings.IndexFunc(reason, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) >= 0:
		return "", refuse(codeDroppedReasonInvalid, "the reason is one line of text, with no control character")
	}
	if n := utf8.RuneCountInString(reason); n > droppedReasonMax {
		return "", refuse(codeDroppedReasonInvalid, "the reason has %d characters; at most %d", n, droppedReasonMax)
	}
	return reason, nil
}

// lineValue is the value of a line of key: the rest of body's first line
// after the key, with the white space at both ends taken off. The caller has
// checked that body is a line of key (threadLineKey).
func lineValue(body, key string) string {
	rest := strings.TrimLeftFunc(body, unicode.IsSpace)[len(key)+len(": "):]
	first, _, _ := strings.Cut(strings.ReplaceAll(rest, "\r\n", "\n"), "\n")
	return strings.TrimSpace(first)
}

// movedLineOf is the target of body when body is a moved line by the wire
<<<<<<< HEAD
// (the app's document docs/mail-forms-v1.md of github.com/awebai/aweb-ui,
// branch reyero, "A thread that moved, v1"): after the key, the rest of the
// first line, with the white space at both ends taken off, a conversation ID.
=======
// (reyero.app-threads, "A thread that moved, v1"): after the key, the rest of
// the first line, with the white space at both ends taken off, a conversation
// ID.
>>>>>>> origin/one-organisation
func movedLineOf(body string) (string, bool) {
	if threadLineKey(body) != "moved" {
		return "", false
	}
	target := lineValue(body, "moved")
	return target, conversationUUID.MatchString(target)
}

// taskLineOf is the value of body when body is a task line by the wire
// ("Three quiet lines, v1", "The Task of a thread"): a slug, or `none`. Any
// other value is no line.
func taskLineOf(body string) (string, bool) {
	if threadLineKey(body) != "task" {
		return "", false
	}
	value := lineValue(body, "task")
	return value, value == "none" || taskSlug.MatchString(value)
}

// agentLineCounts reports whether row, a mail of the thread, is a verified
// mail of the thread's agent: its signature binds its body
// (signedParentParties), and its sender is a party of the thread that is not
// the person, to the other party (stateLineFromParty). Where the person or the
// thread's pair cannot be established, only reader's own mail counts.
func agentLineCounts(row awid.InboxMessage, person string, pair [2]string, reader threadIdentity) bool {
	sender, recipient := signedParentParties(row)
	if sender == "" || isPersonSender(row, person) {
		return false
	}
	return stateLineFromParty(row, sender, recipient, person, pair, reader)
}

// foldThreadDropped sets state.Dropped to the newest counted dropped line of
// rows, the whole mail of conversationID in the server's order.
func foldThreadDropped(conversationID string, rows []awid.InboxMessage, personID string, reader threadIdentity, state *threadState) {
	person := resolveThreadPersonID(rows, personID)
	pair := state.partyPair()
	for _, row := range rows {
		if row.ConversationID != conversationID || row.MessageID == "" {
			continue
		}
		reason, ok := droppedLineOf(row.Body)
<<<<<<< HEAD
		if !ok || !agentLineCounts(row, person, pair, reader) {
=======
		if !ok || rowLineKey(row) != "dropped" || !agentLineCounts(row, person, pair, reader) {
>>>>>>> origin/one-organisation
			continue
		}
		state.Dropped = &threadDropped{Reason: reason, MessageID: row.MessageID}
	}
}

// threadMatter is what a resolve of a thread with the person checks in the
// thread's own mail: its newest list of points, whether it has a Task, and
// whether a dropped or moved line of its agent is newer than the person's
// newest message.
type threadMatter struct {
	points  []threadPoint
	task    string
	escaped bool
}

// matterOf reads rows, the whole mail of conversationID in the server's order,
// as reader. The list is the one the app's pin shows (pinList): of the
// thread's agent (agentLineCounts), the newest message with a list
// (messageListOf) or the newest `points:` update with a list (updateListOf).
// The Task is the newest task line of the agent. The escape is the agent's
// newest dropped line, or moved line to another thread, when no message of
// the person came after it.
func matterOf(conversationID string, rows []awid.InboxMessage, personID string, pair [2]string, reader threadIdentity) threadMatter {
	person := resolveThreadPersonID(rows, personID)
	var matter threadMatter
	var message, update *listAt
	escape, personSaid := -1, -1
	for i, row := range rows {
		if row.ConversationID != conversationID || row.MessageID == "" {
			continue
		}
		if isPersonSender(row, person) {
			// A message of the person that this reader cannot decrypt still
			// came after the agent's escape line: it counts.
			if row.DecryptError != "" || (row.ThreadAct() == nil && !isPersonRename(row.Body)) {
				personSaid = i
			}
			continue
		}
		if row.DecryptError != "" || !agentLineCounts(row, person, pair, reader) {
			continue
		}
<<<<<<< HEAD
		switch threadLineKey(row.Body) {
=======
		switch rowLineKey(row) {
>>>>>>> origin/one-organisation
		case "points":
			if points, ok := updateListOf(row.Body); ok {
				update = &listAt{points: points, at: row.CreatedAt}
			}
		case "task":
			if value, ok := taskLineOf(row.Body); ok {
				matter.task = value
			}
		case "dropped":
			if _, ok := droppedLineOf(row.Body); ok {
				escape = i
			}
		case "moved":
			if target, ok := movedLineOf(row.Body); ok && target != conversationID {
				escape = i
			}
		case "":
			if points, ok := messageListOf(row.Body); ok {
				message = &listAt{points: points, at: row.CreatedAt}
			}
		}
	}
	matter.points, _ = pinList(message, update)
	matter.escaped = escape >= 0 && escape > personSaid
	return matter
}

// openPoints are the names of the points that are not done.
func (m threadMatter) openPoints() []string {
	var open []string
	for _, point := range m.points {
		if !point.Done {
			open = append(open, point.Name)
		}
	}
	return open
}

// hasTask reports whether the thread's newest task line names a slug: then
// the Task holds its points, which this client does not read.
func (m threadMatter) hasTask() bool { return m.task != "" && m.task != "none" }

// openChild is a thread under this one that is not resolved.
type openChild struct {
	ConversationID string `json:"conversation_id"`
	Title          string `json:"title"`
}

// childPages bounds the walk of the client's threads for children: 20 pages
// of 100.
const (
	childPages    = 20
	childPageSize = 100
)

// openChildrenOf are the threads that this client sees, are not resolved, and
// whose parent is conversationID (walkChildren).
func openChildrenOf(ctx context.Context, c messaging, conversationID string, since time.Time) ([]openChild, error) {
	list := func(cursor string) (*awid.ConversationsResponse, error) {
		return listMailThreads(ctx, c, childPageSize, cursor)
	}
	read := func(page *awid.ConversationsResponse) (mailThreadsAnswer, error) {
		return readThreads(ctx, c, page)
	}
	children, err := walkChildren(conversationID, since, list, read)
	if err != nil {
		return nil, fmt.Errorf("reading the threads under this one: %w", err)
	}
	return children, nil
}

// walkChildren walks the client's threads, newest activity first, page by
// page (list), reads each page's threads (read), and keeps the open ones whose
// parent is conversationID. A child starts after its parent, so the walk stops
// at the first thread whose last mail is older than since (the parent's first
// mail), when both times can be read, and after childPages pages.
func walkChildren(conversationID string, since time.Time, list func(cursor string) (*awid.ConversationsResponse, error), read func(*awid.ConversationsResponse) (mailThreadsAnswer, error)) ([]openChild, error) {
	children := []openChild{}
	cursor := ""
	for page := 0; page < childPages; page++ {
		resp, err := list(cursor)
		if err != nil {
			return nil, err
		}
		var newer []awid.ConversationItem
		older := false
		for _, item := range resp.Conversations {
			if item.ConversationID == conversationID {
				continue
			}
			if last, err := time.Parse(time.RFC3339Nano, item.LastMessageAt); err == nil && !since.IsZero() && last.Before(since) {
				older = true
				break
			}
			newer = append(newer, item)
		}
		if len(newer) > 0 {
			answer, err := read(&awid.ConversationsResponse{Conversations: newer})
			if err != nil {
				return nil, err
			}
			children = append(children, childrenIn(conversationID, answer.Conversations)...)
		}
		if older || resp.NextCursor == "" {
			return children, nil
		}
		cursor = resp.NextCursor
	}
	return children, nil
}

// childrenIn are the threads of items whose parent is conversationID and that
// are not resolved.
func childrenIn(conversationID string, items []mailThreadItem) []openChild {
	var children []openChild
	for _, item := range items {
		if item.ConversationID == conversationID || item.Thread.ParentConversationID != conversationID || item.Thread.Resolved {
			continue
		}
		children = append(children, openChild{ConversationID: item.ConversationID, Title: item.Title})
	}
	return children
}

// openChildrenRefusal refuses a resolve over children, and lists them.
func openChildrenRefusal(children []openChild) error {
	named := make([]string, 0, len(children))
	for _, child := range children {
		named = append(named, fmt.Sprintf("%s (%s)", strings.TrimSpace(child.Title), child.ConversationID))
	}
	r := refuse(codeOpenChildren, "%d open %s under this one: %s. Resolve %s first, or, when the matter was dropped: aweb mail resolve <id> --dropped \"<why>\"",
		len(children), plural(len(children), "thread", "threads"), strings.Join(named, ", "), plural(len(children), "it", "them"))
	r.fields = map[string]any{"children": children}
	return r
}

// openPointsRefusal refuses a resolve over open points, and lists them.
func openPointsRefusal(open []string) error {
	r := refuse(codeOpenPoints, "%d open %s: %s. Tick %s done first, or, when the matter was dropped: aweb mail resolve <id> --dropped \"<why>\"",
		len(open), plural(len(open), "point", "points"), strings.Join(open, ", "), plural(len(open), "it", "them"))
	r.fields = map[string]any{"points": open}
	return r
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// firstMailTime is the time of the thread's first mail, or zero.
func firstMailTime(rows []awid.InboxMessage) time.Time {
	for _, row := range rows {
		if t, err := time.Parse(time.RFC3339Nano, row.CreatedAt); err == nil {
			return t
		}
	}
	return time.Time{}
}

// checkResolveMatter refuses a resolve of a thread with the person while its
// matter is open (matterRefusal). It asks nothing in a thread that the person
// is not in, and nothing of the person's own resolve: the app checks the
// person's resolve, and the client does not.
func checkResolveMatter(ctx context.Context, c messaging, conversationID string, rows []awid.InboxMessage, state threadState, personID string) error {
	person := resolveThreadPersonID(rows, personID)
	self := c.identity()
	if person == "" || self.stableID == person || self.did == person || !personInThread(rows, person) {
		return nil
	}
	matter := matterOf(conversationID, rows, person, state.partyPair(), self)
	return matterRefusal(matter, func() ([]openChild, error) {
		return openChildrenOf(ctx, c, conversationID, firstMailTime(rows))
	}, func() ([]tiedAgent, error) {
		return tiedAgentsOf(ctx, c.Home, conversationID)
	})
}

// matterRefusal refuses a resolve over matter: threads under it first
// (children), then the agents that still work for it (agents: an agent tied
// to the thread, docs/mail-and-chat.md), then, when it names no Task, its
// open points. Nothing is refused, and nothing is read, when the thread's
// agent dropped or moved the matter after the person's newest message.
func matterRefusal(matter threadMatter, children func() ([]openChild, error), agents func() ([]tiedAgent, error)) error {
	if matter.escaped {
		return nil
	}
	open, err := children()
	if err != nil {
		return err
	}
	if len(open) > 0 {
		return openChildrenRefusal(open)
	}
	working, err := agents()
	if err != nil {
		return err
	}
	if len(working) > 0 {
		return openAgentsRefusal(working)
	}
	if matter.hasTask() {
		return nil
	}
	if points := matter.openPoints(); len(points) > 0 {
		return openPointsRefusal(points)
	}
	return nil
}

// droppedByPerson is the refusal of a reason that a person gives.
func droppedByPerson() *refusal {
	return usage("--dropped is a line of the thread's agent; the person resolves with no reason")
}

// checkDroppedSender refuses --dropped when c acts as a person, before the
// thread is read: a mail of theirs that starts with `dropped: ` is a message.
// The flags do not tell it: with none, the person signed in on this machine
// acts where no home is selected (actingPerson).
func checkDroppedSender(c messaging) error {
	if c.person != nil {
		return droppedByPerson()
	}
	return nil
}

// beforeResolve is what a resolve does before its act. With a reason
// (--dropped), it sends the dropped line, and a line that was not sent stops
// the resolve: a resolve with no line would close a matter that no line says
// was dropped. With none, it checks the matter (checkResolveMatter).
func beforeResolve(reason string, sendLine func(body string) error, check func() error) error {
	if reason == "" {
		return check()
	}
	if err := sendLine(droppedLinePrefix + reason); err != nil {
		return fmt.Errorf("the dropped line was not sent, so the thread was not resolved: %w", err)
	}
	return nil
}

<<<<<<< HEAD
// formatDroppedOnResolved is the text of a dropped line that was sent into a
// thread that is resolved already.
func formatDroppedOnResolved(v any) string {
	answer := v.(threadActAnswer)
	return fmt.Sprintf("Sent dropped line in conversation %s (message_id=%s); the thread stays resolved.\n", termtext.Line(answer.ConversationID), termtext.Line(answer.MessageID)) +
		formatThreadState(answer.Thread)
}

// sendThreadLine sends body, a quiet line, into the conversation, as `mail
// state` sends its line (continueMailConversation): a line in an encrypted
// conversation is encrypted. An error means the line may not have been sent.
func sendThreadLine(ctx context.Context, cmd *cobra.Command, c messaging, conversationID, body string) (*awid.SendMessageResponse, error) {
	req := &awid.SendMessageRequest{Body: body, Priority: awid.PriorityNormal, ConversationID: conversationID}
	encrypt, inherited, err := continueMailConversation(ctx, cmd, c, req, awid.E2EEInherit)
	if err != nil {
		return nil, err
	}
	if encrypt {
		if err := c.prepareToEncrypt(ctx); err != nil {
			return nil, err
		}
	}
	req.EncryptE2EE, req.E2EEInherited = encrypt, inherited
	return c.SendMessageByIdentity(ctx, req)
=======
// sendThreadLine sends body, a quiet line, into the conversation, as `mail
// state` sends its line (continueMailConversation): a line in an encrypted
// conversation is encrypted. An error means the line may not have been sent.
func sendThreadLine(ctx context.Context, cmd *cobra.Command, c messaging, conversationID, body string) error {
	req := &awid.SendMessageRequest{Body: body, Priority: awid.PriorityNormal, ConversationID: conversationID}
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
	_, err = c.SendMessageByIdentity(ctx, req)
	return err
>>>>>>> origin/one-organisation
}
