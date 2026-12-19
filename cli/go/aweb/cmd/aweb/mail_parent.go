package main

import (
	"context"
	"fmt"
	"strings"
	"unicode"

	"github.com/awebai/aw/aweb/awid"
)

const parentLinePrefix = "parent: "

// personIDCache memoizes the resolved person ID for one messaging client so
// commands that inspect multiple threads or re-read a thread call executeWho
// at most once.
type personIDCache struct {
	done bool
	id   string
}

// validateParentFlag checks the value of --parent: it must be "none" or a
// lowercase UUID in the form the client prints a conversation ID.
func validateParentFlag(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "none" || conversationUUID.MatchString(v) {
		return v, nil
	}
	return "", usage("--parent must be a lowercase conversation UUID or \"none\", got %q", raw)
}

// parentLineBody formats the wire body of a parent line.
func parentLineBody(parent string) string {
	return parentLinePrefix + parent
}

// parseParentLine parses a mail body according to "The parent of a thread, v1":
// after any leading whitespace, the body must begin with the exact eight
// characters "parent: ". The value is the rest of the first line (CRLF treated
// as LF) with whitespace trimmed at both ends; later lines are dropped.
//
// isParentLine reports whether the body is a parent line at all (and therefore
// hidden as a non-message when sent by an agent). valid reports whether value
// is "none" or a lowercase conversation UUID; an invalid value sets nothing
// while the line remains hidden.
func parseParentLine(body string) (value string, valid bool, isParentLine bool) {
	trimmed := strings.TrimLeftFunc(body, unicode.IsSpace)
	rest, ok := strings.CutPrefix(trimmed, parentLinePrefix)
	if !ok {
		return "", false, false
	}
	rest = strings.ReplaceAll(rest, "\r\n", "\n")
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	}
	v := strings.TrimSpace(rest)
	if v == "none" || conversationUUID.MatchString(v) {
		return v, true, true
	}
	return "", false, true
}

// resolveThreadPersonID returns personID when known, or else the addressee of
// any verified ThreadAsk in messages (which is always the person). Returns ""
// when the person cannot be established.
func resolveThreadPersonID(messages []awid.InboxMessage, personID string) string {
	if personID != "" {
		return personID
	}
	for _, msg := range messages {
		if msg.VerificationStatus != awid.Verified && msg.VerificationStatus != awid.VerifiedCustodial {
			continue
		}
		if act := msg.ThreadAct(); act != nil && act.Act == awid.ThreadAsk && act.ToStableID != "" {
			return act.ToStableID
		}
	}
	return ""
}

// isPersonSender reports whether msg was sent by personID.
func isPersonSender(msg awid.InboxMessage, personID string) bool {
	if personID == "" {
		return false
	}
	if msg.FromStableID == personID || msg.FromDID == personID {
		return true
	}
	if sender, _ := msg.SignedMailParties(); sender != "" && sender == personID {
		return true
	}
	return false
}

// isMessageFrom reports whether msg was sent by id.
func isMessageFrom(msg awid.InboxMessage, id threadIdentity) bool {
	if id.id() == "" {
		return false
	}
	if id.is(threadIdentity{msg.FromDID, msg.FromStableID}) {
		return true
	}
	if sender, _ := msg.SignedMailParties(); sender != "" && sender == id.id() {
		return true
	}
	return false
}

// isAgentParentLine reports whether msg is a hidden parent line sent by an
// agent. A person's mail starting with "parent: " is a normal message. When
// personID is empty (the person could not be established), this fails visible
// and returns false so a person's message is never hidden or taken as a parent.
func isAgentParentLine(msg awid.InboxMessage, personID string) bool {
	if personID == "" {
		return false
	}
	if msg.DecryptError != "" || msg.ThreadAct() != nil {
		return false
	}
	if isPersonSender(msg, personID) {
		return false
	}
	_, _, ok := parseParentLine(msg.Body)
	return ok
}

// filterVisibleMessages returns messages with their lines (isThreadLine)
// omitted, preserving order. oneThread says that messages are one thread's,
// so a line in it is hidden also when it is not the person's own mail
// (personInThread); an inbox's messages are of many threads.
func filterVisibleMessages(messages []awid.InboxMessage, personID string, oneThread bool) []awid.InboxMessage {
	personID = resolveThreadPersonID(messages, personID)
	inThread := oneThread && personInThread(messages, personID)
	out := make([]awid.InboxMessage, 0, len(messages))
	for _, msg := range messages {
		if isThreadLine(msg, personID, inThread) {
			continue
		}
		out = append(out, msg)
	}
	return out
}

// setPersonID seeds the cached person ID when a command already resolved it
// (for example, mail ask after executeWho).
func (m messaging) setPersonID(id string) {
	if m.personCache != nil {
		m.personCache.done = true
		m.personCache.id = strings.TrimSpace(id)
	}
}

// threadPersonID returns the stable ID (or DID) of the person associated with
// this messaging client, or "" when none can be established. The result is
// cached for the lifetime of m so executeWho runs at most once per command.
func (m messaging) threadPersonID(ctx context.Context) string {
	if m.person != nil {
		return m.identity().id()
	}
	if m.personCache != nil && m.personCache.done {
		return m.personCache.id
	}
	id := ""
	if m.Home.Root != "" {
		if who, err := executeWho(ctx, m.Home, "", teamServiceResolver); err == nil && who.Outcome == "nearest_human" && who.HumanID != nil {
			id = strings.TrimSpace(*who.HumanID)
		}
	}
	if m.personCache != nil {
		m.personCache.done = true
		m.personCache.id = id
	}
	return id
}

// applyVisibleThreadSummary adjusts a conversation's unread count and last
// message summary when its full message list contains lines (isThreadLine).
// Only incoming unread lines (not sent by reader) are subtracted from
// item.UnreadCount, because the server's unread_count counts only incoming
// unread mail.
func applyVisibleThreadSummary(item *awid.ConversationItem, messages []awid.InboxMessage, personID string, reader threadIdentity) {
	if len(messages) == 0 {
		return
	}
	personID = resolveThreadPersonID(messages, personID)
	if personID == "" {
		return
	}
	inThread := personInThread(messages, personID)
	unreadHidden := 0
	for _, msg := range messages {
		if msg.ReadAt == nil && !isMessageFrom(msg, reader) && isThreadLine(msg, personID, inThread) {
			unreadHidden++
		}
	}
	if unreadHidden > 0 {
		if item.UnreadCount > unreadHidden {
			item.UnreadCount -= unreadHidden
		} else {
			item.UnreadCount = 0
		}
	}
	if !isThreadLine(messages[len(messages)-1], personID, inThread) {
		return
	}
	for i := len(messages) - 1; i >= 0; i-- {
		if isThreadLine(messages[i], personID, inThread) {
			continue
		}
		last := messages[i]
		item.LastMessageAt = last.CreatedAt
		item.LastMessageFrom = firstNonEmpty(last.FromAlias, last.FromAddress, last.FromStableID, last.FromDID)
		if last.DecryptError != "" {
			item.LastMessagePreview = ""
		} else {
			item.LastMessagePreview = strings.TrimSpace(last.Body)
		}
		return
	}
	item.LastMessagePreview = ""
}

// maxParentWalk bounds a walk up a chain of parents: a chain that is longer
// than this is taken as one with no loop.
const maxParentWalk = 32

// storedParentOf is the parent that the newest parent line of conversationID
// names, as this identity reads it, with no check for a loop. The error is the
// service's own, so a caller can tell a conversation that it cannot read.
func storedParentOf(ctx context.Context, c messaging, conversationID string) (string, error) {
	messages, err := readConversation(ctx, c, conversationID)
	if err != nil {
		return "", err
	}
	personID := ""
	if hasAnyThreadLine(messages) {
		personID = c.threadPersonID(ctx)
	}
	return threadStateOfForPerson(conversationID, messages, [2]string{}, personID).ParentConversationID, nil
}

// checkParent refuses, before any mail is sent, a --parent value that cannot
// be the parent of the thread conversationID ("" for a thread that is not
// opened yet): the thread itself, or a thread whose own chain of parents
// leads back to conversationID (a loop). "none" and "" pass. A parent that
// this identity cannot read passes too, with no walk: it is most often
// another agent's thread with the person (a lead's thread under the
// coordinator's), and the service answers 404 to a reader that is not in a
// conversation, also when it exists. So nothing is known of its chain, and a
// reader drops a loop that it can see (settleParent). A parent further up the
// chain that cannot be read ends the walk the same way.
func checkParent(ctx context.Context, c messaging, conversationID, parent string) error {
	if parent == "" || parent == "none" {
		return nil
	}
	if parent == conversationID {
		return refuse("parent_is_thread", "--parent %s is this thread itself, and a thread cannot be its own parent; nothing was sent", parent)
	}
	next, err := storedParentOf(ctx, c, parent)
	if err != nil {
		if code, ok := awid.HTTPStatusCode(err); ok && (code == 403 || code == 404) {
			return nil
		}
		return fmt.Errorf("read the parent thread %s: %w; nothing was sent", parent, err)
	}
	if conversationID == "" {
		// A thread that is not opened yet is no thread's parent: no loop.
		return nil
	}
	seen := map[string]bool{parent: true}
	for hops := 0; next != "" && hops < maxParentWalk; hops++ {
		if next == conversationID {
			return refuse("parent_loop", "--parent %s would make a loop: its own chain of parents leads back to this thread; nothing was sent", parent)
		}
		if seen[next] {
			// A loop further up, which this thread is not in.
			return nil
		}
		seen[next] = true
		if next, err = storedParentOf(ctx, c, next); err != nil {
			return ctx.Err()
		}
	}
	return nil
}

// settleParent takes the parent away from state when the chain of parents
// that starts at it comes back to conversationID: such a thread reads as a
// top thread ("The parent of a thread": no thread becomes its own parent,
// directly or through others). A thread that only points into a loop keeps
// its parent. known holds the stored parents already read (conversation ID to
// parent), and gets each one that this reads; it may be nil. A thread that
// cannot be read ends the walk, and the parent stays.
func settleParent(ctx context.Context, c messaging, conversationID string, state *threadState, known map[string]string) {
	next := state.ParentConversationID
	seen := map[string]bool{}
	for hops := 0; next != "" && hops < maxParentWalk; hops++ {
		if next == conversationID {
			state.ParentConversationID = ""
			return
		}
		if seen[next] {
			return
		}
		seen[next] = true
		parent, ok := known[next]
		if !ok {
			read, err := storedParentOf(ctx, c, next)
			if err != nil {
				return
			}
			parent = read
			if known != nil {
				known[next] = read
			}
		}
		next = parent
	}
}
